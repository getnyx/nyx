//! Control flow for HTTP requests that can run on consecutive Python iterations.

use super::{Index, MAX_DEPTH, Resolved, children, unwrap_parentheses};
use crate::advisory::query_loops::can_repeat_at;
use tree_sitter::Node;

const MAX_LOOP_NODES: usize = 2_048;

impl<'tree> Index<'_, 'tree> {
    pub(super) fn repeated_request_loop(
        &self,
        call: Node<'tree>,
        scope: usize,
    ) -> Option<Node<'tree>> {
        let mut child = call;
        let mut repeating = None;
        for _ in 0..MAX_DEPTH {
            let Some(parent) = child.parent() else {
                return repeating;
            };
            match parent.kind() {
                "function_definition" | "class_definition" => return repeating,
                "while_statement" | "lambda" | "generator_expression" => return None,
                "for_statement" => {
                    if self.retry_iterator(parent, scope) {
                        return None;
                    }
                    if parent.child_by_field_name("body") == Some(child) {
                        match self.for_iterations(parent, scope) {
                            Some(0) => return None,
                            Some(1) => {}
                            _ if repeating.is_none() => {
                                if !can_repeat_at(parent, call)
                                    || !self.request_runs_again(parent, child, call, scope)
                                {
                                    return None;
                                }
                                repeating = Some(parent);
                            }
                            _ => {}
                        }
                    } else if repeating.is_none()
                        && parent.child_by_field_name("right") != Some(child)
                    {
                        return None;
                    }
                }
                _ if repeating.is_none() && !evaluated_each_time(parent, child) => return None,
                _ => {}
            }
            child = parent;
        }
        None
    }

    fn request_runs_again(
        &self,
        loop_node: Node<'tree>,
        body: Node<'tree>,
        call: Node<'tree>,
        scope: usize,
    ) -> bool {
        let mut pending = vec![(body, loop_node)];
        for remaining in (0..MAX_LOOP_NODES).rev() {
            let Some((node, target_loop)) = pending.pop() else {
                return true;
            };
            match node.kind() {
                "function_definition" | "class_definition" | "lambda" | "generator_expression" => {
                    continue;
                }
                "while_statement" | "return_statement" | "raise_statement" | "yield" => {
                    return false;
                }
                "break_statement" if target_loop == loop_node => return false,
                "break_statement" | "continue_statement"
                    if node.end_byte() <= call.start_byte() && encloses(target_loop, call) =>
                {
                    return false;
                }
                "call" if self.wait_or_poll(node, scope) => return false,
                "for_statement" if self.retry_iterator(node, scope) => return false,
                _ => {}
            }
            let nested_body = (node.kind() == "for_statement")
                .then(|| node.child_by_field_name("body"))
                .flatten();
            let empty = nested_body.is_some() && self.for_iterations(node, scope) == Some(0);
            for child in children(node).filter(|child| !child.is_extra()) {
                let child_loop = if nested_body != Some(child) {
                    target_loop
                } else if empty {
                    continue;
                } else {
                    node
                };
                if pending.len() == remaining {
                    return false;
                }
                pending.push((child, child_loop));
            }
        }
        pending.is_empty()
    }

    fn retry_iterator(&self, for_node: Node<'tree>, scope: usize) -> bool {
        for_node
            .child_by_field_name("right")
            .and_then(unwrap_parentheses)
            .filter(|value| value.kind() == "call")
            .and_then(|call| call.child_by_field_name("function"))
            .and_then(|function| self.resolve(function, scope, 0))
            .is_some_and(|target| {
                matches!(target, Resolved::Qualified(name) if matches!(name.as_str(),
                    "tenacity.Retrying" | "tenacity.AsyncRetrying" | "tenacity.asyncio.AsyncRetrying"
                    | "stamina.retry_context" | "itertools.count" | "itertools.cycle"))
            })
    }

    fn wait_or_poll(&self, call: Node<'tree>, scope: usize) -> bool {
        let Some(function) = call.child_by_field_name("function") else {
            return false;
        };
        let Some(Resolved::Qualified(name)) = self.resolve(function, scope, 0) else {
            return false;
        };
        matches!(
            name.as_str(),
            "time.sleep"
                | "asyncio.sleep"
                | "asyncio.tasks.sleep"
                | "anyio.sleep"
                | "anyio.sleep_until"
                | "trio.sleep"
                | "trio.sleep_until"
                | "curio.sleep"
                | "gevent.sleep"
                | "eventlet.sleep"
                | "tenacity.nap.sleep"
                | "polling.poll"
                | "polling2.poll"
        )
    }
}

fn encloses(ancestor: Node<'_>, node: Node<'_>) -> bool {
    ancestor.start_byte() <= node.start_byte() && node.end_byte() <= ancestor.end_byte()
}

fn evaluated_each_time(parent: Node<'_>, child: Node<'_>) -> bool {
    let field = |name| parent.child_by_field_name(name) == Some(child);
    match parent.kind() {
        "assignment" | "augmented_assignment" => field("right"),
        "keyword_argument" | "named_expression" | "with_item" => field("value"),
        "boolean_operator" => field("left"),
        "if_statement" => field("condition"),
        "match_statement" => field("subject"),
        // Python evaluates the condition before either alternative.
        "conditional_expression" => {
            children(parent).filter(|node| !node.is_extra()).nth(1) == Some(child)
        }
        // Later operands in a comparison chain are short-circuited.
        "comparison_operator" => children(parent)
            .filter(|node| !node.is_extra())
            .take(2)
            .any(|node| node == child),
        "as_pattern" => children(parent).find(|node| !node.is_extra()) == Some(child),
        "argument_list"
        | "attribute"
        | "await"
        | "binary_operator"
        | "block"
        | "call"
        | "dictionary"
        | "dictionary_splat"
        | "expression_list"
        | "expression_statement"
        | "list"
        | "list_splat"
        | "not_operator"
        | "pair"
        | "parenthesized_expression"
        | "parenthesized_list_splat"
        | "set"
        | "slice"
        | "subscript"
        | "tuple"
        | "unary_operator"
        | "with_clause"
        | "with_statement" => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Scope, ScopeKind};
    use super::*;

    fn repeating_loops(source: &str) -> Vec<(usize, Option<usize>)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "invalid test fixture");
        let mut index = Index {
            bytes: source.as_bytes(),
            scopes: vec![Scope::new(None, ScopeKind::Module)],
            scope_ids: Default::default(),
            mutations: Vec::new(),
            http_client_references: Default::default(),
            http_namespace_mutations: 0,
        };
        index.index(root, 0, true, 0);
        index.invalidate_mutations();
        let mut calls = Vec::new();
        let mut pending = vec![(root, 0)];
        while let Some((node, scope)) = pending.pop() {
            let scope = index.scope_ids.get(&node.id()).copied().unwrap_or(scope);
            if node.kind() == "call"
                && node
                    .child_by_field_name("function")
                    .is_some_and(|function| index.text(function) == "fetch")
            {
                calls.push((
                    node.start_position().row + 1,
                    index
                        .repeated_request_loop(node, scope)
                        .map(|node| node.start_position().row + 1),
                ));
            }
            pending.extend(children(node).map(|child| (child, scope)));
        }
        calls.sort_unstable();
        calls
    }

    #[test]
    fn uses_ordinary_iteration_and_the_correct_enclosing_loop() {
        let source = "\
async def run(items):
    for item in items:
        response = await (fetch())
        consume((fetch()).body)
        with resource() as value:
            value.write(fetch())
        for only in range(1):
            fetch()
            break
        for never in []:
            fetch()
        for inner in range(2):
            fetch()
    for only in [1]:
        fetch()
    for never in range(0):
        fetch()
";
        assert_eq!(
            repeating_loops(source),
            [
                (3, Some(2)),
                (4, Some(2)),
                (6, Some(2)),
                (8, Some(2)),
                (11, None),
                (13, Some(12)),
                (15, None),
                (17, None),
            ]
        );
    }

    #[test]
    fn distinguishes_eager_expressions_from_conditional_and_deferred_sites() {
        let source = "\
for item in items:
    if item:
        fetch()
    a = ok and fetch()
    b = fetch() or default
    c = yes if fetch() else no
    d = yes if ok else fetch()
    e = start < fetch() < end
    f = start < middle < fetch()
    if fetch():
        consume(item)
    consume(lambda: fetch())
    consume(fetch() for x in xs)
    consume([fetch() for x in xs])
    def callback():
        fetch()
";
        assert_eq!(
            repeating_loops(source),
            [
                (3, None),
                (4, None),
                (5, Some(1)),
                (6, Some(1)),
                (7, None),
                (8, Some(1)),
                (9, None),
                (10, Some(1)),
                (12, None),
                (13, None),
                (14, None),
                (16, None),
            ]
        );
    }

    #[test]
    fn excludes_polling_retries_and_control_that_can_prevent_repetition() {
        let source = "\
from tenacity import Retrying as attempts
from asyncio import sleep as delay
async def run(items):
    while active:
        fetch()
        for item in items:
            fetch()
    for item in items:
        while active:
            fetch()
    for item in items:
        response = fetch()
        if response.status == 200:
            break
    for item in items:
        if item.skip:
            continue
        fetch()
    for item in items:
        fetch()
        if item.skip:
            continue
    for item in items:
        fetch()
        await delay(1)
    for item in items:
        try:
            fetch()
        except TimeoutError:
            continue
    for attempt in attempts():
        with attempt:
            fetch()
";
        assert_eq!(
            repeating_loops(source),
            [
                (5, None),
                (7, None),
                (10, None),
                (12, None),
                (18, None),
                (20, Some(19)),
                (24, None),
                (28, None),
                (33, None),
            ]
        );
    }

    #[test]
    fn declines_a_loop_beyond_the_control_walk_budget() {
        let source = format!(
            "for item in items:\n    fetch()\n{}",
            "    pass\n".repeat(MAX_LOOP_NODES),
        );
        assert_eq!(repeating_loops(&source), [(2, None)]);
    }
}
