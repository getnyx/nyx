//! Identities are scoped to a declaration, including a block's arguments.
//! A Ruby for-loop, unlike an iterator block, writes the surrounding scope.
use super::*;
use std::collections::HashMap;

#[derive(Default)]
struct Entry {
    formal: Option<u32>,
    writes: usize,
    init: Option<(usize, Span)>,
    block_inits: HashMap<usize, Span>,
    iteration: Option<usize>,
}

pub(super) struct Bindings<'a> {
    pub(super) names: &'a project::RubyBindings,
    pub(super) bytes: &'a [u8],
    variables: HashMap<&'a str, Entry>,
    items: HashMap<usize, u16>,
    arrays: Vec<(Value, usize, usize)>,
    pub(super) complete: bool,
    pub(super) escaped: Vec<Value>,
    pub(super) mutated: Vec<Value>,
}

fn scope(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "body_statement" | "block_body" | "do" | "then" | "else"
    )
}

fn element_escapes(n: Node<'_>) -> bool {
    n.parent().is_some_and(|p| {
        matches!(
            p.kind(),
            "assignment"
                | "operator_assignment"
                | "argument_list"
                | "element_reference"
                | "array"
                | "pair"
        ) || p.child_by_field_name("receiver") == Some(n)
            || (p.kind() == "binary" && has(p, "<<") && p.child_by_field_name("left") == Some(n))
    })
}

impl<'a> Bindings<'a> {
    pub(super) fn new(
        function: Node<'_>,
        bytes: &'a [u8],
        imports: &'a Imports<'_>,
        summary: &FuncSummary,
    ) -> Self {
        let mut b = Self {
            names: project::RubyBindings::get(imports, function, bytes),
            bytes,
            variables: HashMap::new(),
            items: HashMap::new(),
            arrays: vec![],
            complete: false,
            escaped: vec![],
            mutated: vec![],
        };
        b.complete = b.collect(function, summary).is_some();
        b
    }

    fn collect(&mut self, function: Node<'_>, summary: &FuncSummary) -> Option<()> {
        let body = function.child_by_field_name("body")?;
        if body.descendant_count() > MAX_NODES || !self.names.unique(function, self.bytes) {
            return None;
        }
        for (i, p) in children(function.child_by_field_name("parameters")?).enumerate() {
            let name = text(p, self.bytes);
            if p.kind() != "identifier" || name.len() > 256 || name != summary.param_names.get(i)? {
                return None;
            }
            self.variables.entry(name).or_default().formal = Some(i as u32);
        }
        if self.variables.len() != summary.param_names.len() {
            return None;
        }
        let mut nodes = vec![];
        let mut pending = vec![(body, 0)];
        while let Some((n, depth)) = pending.pop() {
            if depth >= MAX_DEPTH {
                return None;
            }
            match n.kind() {
                "method"
                | "singleton_method"
                | "class"
                | "module"
                | "singleton_class"
                | "alias"
                | "undef"
                | "retry"
                | "redo"
                | "rescue"
                | "ensure"
                | "yield"
                | "left_assignment_list"
                | "case_match"
                | "match_pattern"
                | "test_pattern"
                | "destructured_left_assignment" => return None,
                "pattern" if n.parent()?.kind() != "when" => return None,
                "call"
                    if matches!(
                        method(n, self.bytes),
                        Some(
                            "eval"
                                | "binding"
                                | "local_variable_set"
                                | "instance_eval"
                                | "class_eval"
                                | "define_singleton_method"
                        )
                    ) =>
                {
                    return None;
                }
                "block_parameters" | "lambda_parameters" => {
                    if n.named_child_count() > MAX_ARGUMENTS
                        || children(n).any(|p| p.kind() != "identifier")
                    {
                        return None;
                    }
                }
                // Ruby 3.1 can forward a local through {keys:} or f(keys:).
                // No explicit value node exists to carry the identity.
                "pair" if n.child_by_field_name("value").is_none() => return None,
                "for" => {
                    let p = n.child_by_field_name("pattern")?;
                    if p.kind() != "identifier" {
                        return None;
                    }
                    let e = self.variables.entry(text(p, self.bytes)).or_default();
                    e.writes += 1;
                    e.iteration = Some(n.id());
                }
                "assignment" | "operator_assignment" => {
                    let lhs = n.child_by_field_name("left")?;
                    if lhs.kind() == "identifier" {
                        let e = self.variables.entry(text(lhs, self.bytes)).or_default();
                        e.writes += 1;
                        if n.kind() == "assignment" && scope(n.parent()?) {
                            let list = n.parent()?;
                            let value = n.child_by_field_name("right")?.into();
                            e.init = Some((list.id(), value));
                            // Sibling iterator bodies can independently bind
                            // the same fresh name. Require every write to be
                            // the sole assignment in one such body.
                            if let Some(block) = list.parent()
                                && matches!(block.kind(), "block" | "do_block")
                                && block.parent().and_then(|v| v.parent()) == Some(body)
                            {
                                e.block_inits.insert(list.id(), value);
                            }
                        }
                    }
                }
                _ => {}
            }
            nodes.push(n);
            pending.extend(children(n).map(|v| (v, depth + 1)));
        }
        for e in self.variables.values() {
            if let Some(i) = e.formal
                && e.writes > 0
            {
                self.mutated.push(Value::Param(i));
            }
        }
        for n in nodes {
            if let Some((var, start, end)) = guards::array_region(n, self) {
                let id = self.value(var);
                if matches!(id, Value::Param(_)) && self.arrays.len() < MAX_OPERATIONS {
                    self.arrays.push((id, start, end));
                }
            }
            if n.kind() != "identifier" {
                continue;
            }
            let id = self.value(n);
            if let Some(scope) = self.shadow(n)
                && let Some(parent) = n.parent()
                && ((parent.child_by_field_name("receiver") == Some(n)
                    && method(parent, self.bytes).is_some_and(|method| {
                        method.ends_with('!')
                            || matches!(
                                method,
                                "replace"
                                    | "clear"
                                    | "concat"
                                    | "push"
                                    | "delete"
                                    | "shift"
                                    | "pop"
                                    | "unshift"
                            )
                    }))
                    || (parent.kind() == "element_reference"
                        && parent.child_by_field_name("object") == Some(n)
                        && parent.parent().is_some_and(|v| {
                            v.child_by_field_name("left") == Some(parent)
                                || v.child_by_field_name("receiver") == Some(parent)
                        }))
                    || (parent.child_by_field_name("left") == Some(n) && has(parent, "<<")))
                && let Some(block) =
                    std::iter::successors(n.parent(), Node::parent).find(|v| v.id() == scope)
                && let Some(source) = block
                    .parent()
                    .and_then(|v| v.child_by_field_name("receiver"))
                && let id @ Value::Param(_) = self.value(source)
            {
                self.mutated.push(id);
            }
            if !matches!(id, Value::Param(_)) {
                continue;
            }
            let p = n.parent()?;
            match p.kind() {
                "call" if p.child_by_field_name("receiver") == Some(n) => {
                    let name = method(p, self.bytes);
                    // each returns its receiver. Assignment or chaining can
                    // expose the same object under a different spelling.
                    if p.child_by_field_name("arguments")
                        .is_some_and(|list| children(list).any(|v| v.kind() == "block_argument"))
                        || (matches!(name, Some("first" | "last")) && element_escapes(p))
                        || (matches!(name, Some("each" | "each_with_index"))
                            && !scope(p.parent()?)
                            && p.parent()?.kind() != "return"
                            && !(p.parent()?.kind() == "argument_list"
                                && p.parent()?.parent()?.kind() == "return"))
                        || !matches!(
                            name,
                            Some(
                                "is_a?"
                                    | "kind_of?"
                                    | "instance_of?"
                                    | "include?"
                                    | "index"
                                    | "find_index"
                                    | "rindex"
                                    | "sum"
                                    | "min"
                                    | "max"
                                    | "reverse"
                                    | "rotate"
                                    | "any?"
                                    | "each"
                                    | "each_with_index"
                                    | "map"
                                    | "collect"
                                    | "select"
                                    | "reject"
                                    | "filter_map"
                                    | "length"
                                    | "size"
                                    | "empty?"
                                    | "first"
                                    | "last"
                                    | "to_s"
                            )
                        )
                    {
                        self.mutated.push(id);
                    }
                }
                "argument_list" if p.parent()?.kind() == "call" => self.escaped.push(id),
                "assignment" if p.child_by_field_name("right") == Some(n) => {
                    let lhs = p.child_by_field_name("left")?;
                    if lhs.kind() != "identifier"
                        || !matches!(p.parent()?.kind(), "body_statement" | "block_body" | "do")
                        || self
                            .variables
                            .get(text(lhs, self.bytes))
                            .is_none_or(|e| e.writes != 1 || e.formal.is_some())
                    {
                        self.mutated.push(id);
                    }
                }
                "binary" if ["<<", "||", "&&", "or", "and"].iter().any(|op| has(p, op)) => {
                    self.mutated.push(id)
                }
                "block_body" => self.mutated.push(id),
                // Returning a value as a base case does not mutate the
                // parameter. A branch can still expose a writable alias.
                "conditional" | "then" | "else"
                    if std::iter::successors(p.parent(), Node::parent)
                        .take_while(|v| !matches!(v.kind(), "method" | "singleton_method"))
                        .any(|v| {
                            matches!(
                                v.kind(),
                                "assignment"
                                    | "operator_assignment"
                                    | "call"
                                    | "element_reference"
                                    | "array"
                                    | "pair"
                            )
                        }) =>
                {
                    self.mutated.push(id)
                }
                "element_reference" if p.child_by_field_name("object") == Some(n) => {
                    if element_escapes(p) {
                        self.mutated.push(id);
                    }
                }
                "array"
                | "pair"
                | "splat_argument"
                | "hash_splat_argument"
                | "parenthesized_statements"
                | "operator_assignment"
                | "block_argument" => self.mutated.push(id),
                _ => {}
            }
        }
        Some(())
    }

    pub(super) fn bind(&mut self, n: Node<'_>, index: u16) {
        self.items
            .insert(n.child_by_field_name("block").unwrap_or(n).id(), index);
    }

    fn shadow(&self, n: Node<'_>) -> Option<usize> {
        let name = text(n, self.bytes);
        for p in std::iter::successors(n.parent(), Node::parent) {
            match p.kind() {
                "method" | "singleton_method" => break,
                "block" | "do_block" | "lambda"
                    if p.child_by_field_name("parameters")
                        .is_some_and(|ps| children(ps).any(|v| text(v, self.bytes) == name)) =>
                {
                    return Some(p.id());
                }
                _ => {}
            }
        }
        None
    }

    pub(super) fn initializer<'t>(&self, n: Node<'t>) -> Option<Node<'t>> {
        if n.kind() != "identifier" || self.shadow(n).is_some() {
            return None;
        }
        let entry = self.variables.get(text(n, self.bytes))?;
        if entry.formal.is_some() {
            return None;
        }
        let (scope, init) = if entry.writes == 1 {
            entry.init?
        } else if entry.writes > 1 && entry.writes == entry.block_inits.len() {
            std::iter::successors(n.parent(), Node::parent)
                .find_map(|v| entry.block_inits.get(&v.id()).map(|&span| (v.id(), span)))?
        } else {
            return None;
        };
        if init.end as usize > n.start_byte() {
            return None;
        }
        let owner = std::iter::successors(n.parent(), Node::parent).find(|p| p.id() == scope)?;
        exact(owner, init)
    }

    pub(super) fn value(&self, mut n: Node<'_>) -> Value {
        for _ in 0..12 {
            if n.kind() != "identifier" {
                break;
            }
            let entry = self.variables.get(text(n, self.bytes));
            if let Some(scope) = self.shadow(n) {
                if entry.is_some_and(|e| e.writes > 0) {
                    break;
                }
                return self
                    .items
                    .get(&scope)
                    .map_or(Value::Unknown, |i| Value::Item(*i));
            }
            let Some(e) = entry else { break };
            if let Some(i) = e.formal {
                return if e.writes == 0 {
                    Value::Param(i)
                } else {
                    Value::Unknown
                };
            }
            if e.writes == 1
                && let Some(scope) = e.iteration
                && std::iter::successors(n.parent(), Node::parent).any(|p| p.id() == scope)
            {
                return self
                    .items
                    .get(&scope)
                    .map_or(Value::Unknown, |i| Value::Item(*i));
            }
            let Some(init) = self.initializer(n) else {
                break;
            };
            if init.kind() != "identifier" {
                return Value::Local(init.start_byte() as u32);
            }
            n = init;
        }
        Value::Unknown
    }

    pub(super) fn bare_exit(&self, n: Node<'_>) -> bool {
        let name = text(n, self.bytes);
        matches!(name, "raise" | "fail" | "abort" | "exit")
            && self.names.builtin(name)
            && !self.variables.contains_key(name)
            && self.shadow(n).is_none()
    }

    pub(super) fn guarded_variable(&self, n: Node<'_>) -> bool {
        let name = text(n, self.bytes);
        if self.variables.get(name).is_some_and(|v| v.writes != 0) {
            return true;
        }
        // A guard on the index may select a single iteration. Keep it
        // distinct from a predicate on the element itself.
        std::iter::successors(n.parent(), Node::parent)
            .take_while(|p| !matches!(p.kind(), "method" | "singleton_method"))
            .filter(|p| matches!(p.kind(), "block" | "do_block"))
            .any(|block| {
                block.parent().and_then(|p| method(p, self.bytes)) == Some("each_with_index")
                    && block
                        .child_by_field_name("parameters")
                        .and_then(|params| children(params).nth(1))
                        .is_some_and(|v| text(v, self.bytes) == name)
            })
    }

    pub(super) fn array(&self, n: Node<'_>) -> Option<Value> {
        let id = self.value(n);
        self.arrays
            .iter()
            .any(|&(v, start, end)| id == v && start <= n.start_byte() && n.end_byte() <= end)
            .then_some(id)
    }
}
