//! Flask views that only a fixed rule can reach.
//!
//! Werkzeug calls a view only when the request path matches one of its rules.
//! A rule without a `<converter:name>` part matches one path text, so inside a
//! view whose every registration is such a rule, `request.path` is that text
//! and not attacker input. The proof is made from the file alone and fails on
//! anything it cannot see: the rule must be a plain string literal passed to
//! `route` (or a method shortcut) on an application built by `flask.Flask` in
//! the same file, with no option that changes how paths match; the view takes
//! no parameters, so a variable rule reaching it elsewhere would fail before
//! the body runs; and its name is used only by zero-argument calls from other
//! such views. Blueprints, `add_url_rule`, URL value preprocessors, request
//! hooks and helpers called from views keep the source.

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use super::python_bindings::{BINDINGS, PythonBindings, unparen};

const ROUTE_METHODS: &[&str] = &["route", "get", "post", "put", "delete", "patch"];

/// Options that leave the matched path text alone. Everything else
/// (`strict_slashes`, `merge_slashes`, `redirect_to`, `subdomain`, `host`,
/// `defaults`, ...) fails the proof.
const PATH_NEUTRAL_OPTIONS: &[&str] = &["methods", "endpoint"];

/// Names whose use anywhere in the file can add a rule, rewrite a view or
/// change how a rule matches outside the decorators read here.
const ROUTING_HOOKS: &[&str] = &[
    "add_url_rule",
    "url_value_preprocessor",
    "url_value_preprocessors",
    "url_map",
    "url_map_class",
    "url_rule_class",
    "view_functions",
];

/// True when `member` is `request.path` on the Flask request global, read
/// directly inside a view that only fixed rules reach.
pub(super) fn is_fixed_route_path_read(member: Node, code: &[u8]) -> bool {
    let member = unparen(member);
    if member.kind() != "attribute"
        || member
            .child_by_field_name("attribute")
            .and_then(|name| name.utf8_text(code).ok())
            != Some("path")
    {
        return false;
    }
    BINDINGS.with_borrow(|bindings| {
        let Some(bindings) = bindings.as_ref().filter(|b| b.imports_module("flask")) else {
            return false;
        };
        bindings
            .fixed_route_path_reads
            .get_or_init(|| fixed_route_path_reads(root(member), code, bindings))
            .contains(&member.id())
            && member
                .child_by_field_name("object")
                .and_then(|object| bindings.qualify_imported_alias(object, code))
                .is_some_and(|qualified| {
                    matches!(
                        qualified.as_str(),
                        "flask.request" | "flask.globals.request"
                    )
                })
    })
}

fn root(mut node: Node) -> Node {
    while let Some(parent) = node.parent() {
        node = parent;
    }
    node
}

/// The function whose own body holds the children of `node`, given the one
/// that holds `node`. A lambda, class or decorator runs at another time, so
/// its children have none.
fn inner_scope(node: Node, scope: Option<usize>) -> Option<usize> {
    match node.kind() {
        "function_definition" => Some(node.id()),
        "lambda" | "class_definition" | "decorator" => None,
        _ => scope,
    }
}

struct Candidate<'tree> {
    function: Node<'tree>,
    name: Node<'tree>,
}

/// Node ids of the `.path` attributes read directly in the body of a view
/// proven to run only for fixed rules. Two walks over the tree, so the cost
/// stays linear in the file however many views call each other.
fn fixed_route_path_reads(root: Node, code: &[u8], bindings: &PythonBindings) -> BTreeSet<usize> {
    let mut reads = BTreeSet::new();
    if bindings.attributes_may_be_written(&["path", "request", "Flask"])
        || bindings.attributes_may_be_written(ROUTE_METHODS)
        || bindings.attributes_may_be_written(&["strict_slashes", "merge_slashes"])
    {
        return reads;
    }
    let mut candidates = Vec::new();
    let mut work = vec![root];
    while let Some(node) = work.pop() {
        match node.kind() {
            "attribute" => {
                let hook = node
                    .child_by_field_name("attribute")
                    .and_then(|name| name.utf8_text(code).ok())
                    .is_some_and(|name| ROUTING_HOOKS.contains(&name));
                if hook {
                    return reads;
                }
            }
            "decorated_definition" => {
                if let Some(candidate) = fixed_view(node, code, bindings) {
                    candidates.push(candidate);
                }
            }
            _ => {}
        }
        work.extend(node.named_children(&mut node.walk()));
    }
    if candidates.is_empty() {
        return reads;
    }

    // Every use of a view's name, in any scope, with the function whose own
    // body holds it and whether it is the callee of a call without
    // arguments; and every `.path` read with its function.
    let mut uses: BTreeMap<&[u8], Vec<(usize, Option<usize>)>> = candidates
        .iter()
        .filter_map(|c| code.get(c.name.byte_range()))
        .map(|name| (name, Vec::new()))
        .collect();
    let mut zero_argument_callees = BTreeSet::new();
    let mut path_reads = Vec::new();
    let mut work = vec![(root, None)];
    while let Some((node, scope)) = work.pop() {
        match node.kind() {
            "identifier" => {
                if let Some(found) = code
                    .get(node.byte_range())
                    .and_then(|name| uses.get_mut(name))
                {
                    found.push((node.id(), scope));
                }
                continue;
            }
            "call" => {
                if let Some(callee) = zero_argument_callee(node) {
                    zero_argument_callees.insert(callee.id());
                }
            }
            "attribute" => {
                if let Some(function) = scope
                    && node
                        .child_by_field_name("attribute")
                        .and_then(|name| name.utf8_text(code).ok())
                        == Some("path")
                {
                    path_reads.push((node.id(), function));
                }
            }
            _ => {}
        }
        let inner = inner_scope(node, scope);
        work.extend(
            node.named_children(&mut node.walk())
                .map(|child| (child, inner)),
        );
    }

    // A view stays only while its name is used by nothing but zero-argument
    // calls from other remaining views. Drop the others and, from each
    // dropped view, the views it calls.
    let mut alive: BTreeSet<usize> = candidates.iter().map(|c| c.function.id()).collect();
    let mut called_from: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut dropped = Vec::new();
    for candidate in &candidates {
        let view = candidate.function.id();
        let references = code
            .get(candidate.name.byte_range())
            .and_then(|name| uses.get(name))
            .map(Vec::as_slice)
            .unwrap_or_default();
        for &(reference, caller) in references {
            if reference == candidate.name.id() {
                continue;
            }
            match caller.filter(|caller| alive.contains(caller)) {
                Some(caller) if zero_argument_callees.contains(&reference) => {
                    called_from.entry(caller).or_default().push(view);
                }
                _ => dropped.push(view),
            }
        }
    }
    while let Some(view) = dropped.pop() {
        if alive.remove(&view) {
            dropped.extend(called_from.get(&view).into_iter().flatten().copied());
        }
    }
    reads.extend(
        path_reads
            .into_iter()
            .filter(|(_, function)| alive.contains(function))
            .map(|(read, _)| read),
    );
    reads
}

/// The identifier called by `call` when the call passes no arguments.
fn zero_argument_callee(call: Node) -> Option<Node> {
    let function = call.child_by_field_name("function")?;
    let arguments = call.child_by_field_name("arguments")?;
    (function.kind() == "identifier"
        && arguments.kind() == "argument_list"
        && arguments.named_child_count() == 0)
        .then_some(function)
}

/// A decorated definition whose decorators are all fixed Flask rules.
fn fixed_view<'tree>(
    decorated: Node<'tree>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<Candidate<'tree>> {
    let function = decorated.child_by_field_name("definition")?;
    if function.kind() != "function_definition"
        || function
            .child_by_field_name("parameters")?
            .named_child_count()
            != 0
    {
        return None;
    }
    let mut cursor = decorated.walk();
    let mut decorators = decorated
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "decorator")
        .peekable();
    decorators.peek()?;
    decorators
        .all(|decorator| fixed_rule_decorator(decorator, code, bindings).is_some())
        .then(|| {
            Some(Candidate {
                function,
                name: function.child_by_field_name("name")?,
            })
        })
        .flatten()
}

/// `@app.route("/literal", methods=[...])` on a `flask.Flask` application.
fn fixed_rule_decorator(decorator: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
    let mut cursor = decorator.walk();
    let mut parts = decorator
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let call = unparen(parts.next()?);
    if parts.next().is_some() || call.kind() != "call" {
        return None;
    }
    let function = unparen(call.child_by_field_name("function")?);
    let method = function
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    if function.kind() != "attribute" || !ROUTE_METHODS.contains(&method) {
        return None;
    }
    flask_application(function.child_by_field_name("object")?, code, bindings)?;
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.kind() != "argument_list" {
        return None;
    }
    let mut rule = None;
    for argument in arguments
        .named_children(&mut arguments.walk())
        .filter(|node| !node.is_extra())
    {
        if argument.kind() == "keyword_argument" {
            let name = argument.child_by_field_name("name")?.utf8_text(code).ok()?;
            if !PATH_NEUTRAL_OPTIONS.contains(&name) {
                return None;
            }
        } else if rule.replace(argument).is_some() {
            return None;
        }
    }
    let body = fixed_rule_text(rule?, code)?;
    (body.starts_with('/') && !body.contains(['<', '\\'])).then_some(())
}

/// The text of a plain string literal: no prefix, interpolation or escape.
fn fixed_rule_text<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let node = unparen(node);
    if node.kind() != "string" || node.has_error() {
        return None;
    }
    let text = node.utf8_text(code).ok()?;
    let quote = text.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    text.strip_prefix(quote)?.strip_suffix(quote)
}

/// The receiver is bound to `flask.Flask(...)`, so its rules carry no prefix.
fn flask_application(receiver: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
    let value = unparen(bindings.constant_candidate(unparen(receiver), code)?);
    if value.kind() != "call" {
        return None;
    }
    let constructor = value.child_by_field_name("function")?;
    matches!(
        bindings
            .qualify_imported_alias(constructor, code)
            .as_deref(),
        Some("flask.Flask" | "flask.app.Flask")
    )
    .then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_reads(src: &str) -> usize {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let bindings = PythonBindings::build(tree.root_node(), src.as_bytes());
        fixed_route_path_reads(tree.root_node(), src.as_bytes(), &bindings).len()
    }

    /// Views that call the next one in a long chain, written so that each
    /// view is defined after the view that calls it.
    fn chain(views: usize, entry: &str) -> String {
        let mut src = String::from("from flask import Flask, request\napp = Flask(__name__)\n");
        src.push_str(entry);
        for k in 0..views {
            src.push_str(&format!("@app.route('/r{k}')\ndef view_{k}():\n"));
            if k + 1 < views {
                src.push_str(&format!("    view_{}()\n", k + 1));
            }
            src.push_str("    return request.path\n");
        }
        src
    }

    /// Runs on a stack the size of a scan worker's, as a scan would.
    #[test]
    fn a_long_member_chain_on_a_fixed_path_read_is_read_once() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let chain = ".part".repeat(2000);
                let src = format!(
                    "from flask import Flask, request\napp = Flask(__name__)\n\
                     @app.route('/deep')\ndef deep():\n    return request.path{chain}\n"
                );
                let mut parser = tree_sitter::Parser::new();
                parser
                    .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
                    .unwrap();
                let tree = parser.parse(&src, None).unwrap();
                let code = src.as_bytes();
                let mut outermost: Option<Node> = None;
                let mut work = vec![tree.root_node()];
                while let Some(node) = work.pop() {
                    if node.kind() == "attribute"
                        && outermost.is_none_or(|o| o.byte_range().len() < node.byte_range().len())
                    {
                        outermost = Some(node);
                    }
                    work.extend(node.named_children(&mut node.walk()));
                }
                let member = outermost.unwrap();
                let started = std::time::Instant::now();
                let label =
                    super::super::python_bindings::with_bindings(tree.root_node(), code, || {
                        super::super::helpers::first_member_label(member, "python", code, None)
                    });
                assert!(label.is_none(), "{label:?}");
                // Linear work takes well under a second; a walk that reads
                // every prefix again at each level takes minutes.
                assert!(started.elapsed() < std::time::Duration::from_secs(60));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn long_view_call_chains_are_resolved_in_linear_time() {
        let views = 3000;
        assert_eq!(fixed_reads(&chain(views, "")), views);
        // One call from a helper reaches every view down the chain.
        assert_eq!(fixed_reads(&chain(views, "def warm():\n    view_0()\n")), 0);
    }
}
