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
    "url_map",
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
    let Some(view) = enclosing_function(member) else {
        return false;
    };
    BINDINGS.with_borrow(|bindings| {
        let Some(bindings) = bindings.as_ref().filter(|b| b.imports_module("flask")) else {
            return false;
        };
        member
            .child_by_field_name("object")
            .and_then(|object| bindings.qualify_imported_alias(object, code))
            .is_some_and(|qualified| {
                matches!(
                    qualified.as_str(),
                    "flask.request" | "flask.globals.request"
                )
            })
            && bindings
                .fixed_route_views
                .get_or_init(|| fixed_route_views(root(member), code, bindings))
                .contains(&view.id())
    })
}

fn root(mut node: Node) -> Node {
    while let Some(parent) = node.parent() {
        node = parent;
    }
    node
}

/// The function whose own body holds `node`. A lambda, class or nested
/// definition in between runs at another time, so it has none.
fn enclosing_function(node: Node) -> Option<Node> {
    let mut current = node.parent();
    while let Some(scope) = current {
        match scope.kind() {
            "function_definition" => return Some(scope),
            "lambda" | "class_definition" | "decorator" => return None,
            _ => current = scope.parent(),
        }
    }
    None
}

struct Candidate<'tree> {
    function: Node<'tree>,
    name: Node<'tree>,
}

/// Node ids of the function definitions proven to run only for fixed rules.
pub(super) fn fixed_route_views(
    root: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> BTreeSet<usize> {
    let mut views = BTreeSet::new();
    if bindings.attributes_may_be_written(&["path", "request", "Flask"])
        || bindings.attributes_may_be_written(ROUTE_METHODS)
        || bindings.attributes_may_be_written(&["strict_slashes", "merge_slashes"])
    {
        return views;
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
                    return views;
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
        return views;
    }

    // Every other use of a view's name, in any scope.
    let mut uses: BTreeMap<&[u8], Vec<Node>> = candidates
        .iter()
        .filter_map(|c| code.get(c.name.byte_range()))
        .map(|name| (name, Vec::new()))
        .collect();
    let mut work = vec![root];
    while let Some(node) = work.pop() {
        if node.kind() == "identifier" {
            if let Some(found) = code
                .get(node.byte_range())
                .and_then(|name| uses.get_mut(name))
            {
                found.push(node);
            }
            continue;
        }
        work.extend(node.named_children(&mut node.walk()));
    }

    // Drop views whose name escapes or is called from anywhere but another
    // remaining view, until nothing changes.
    let mut alive: BTreeSet<usize> = candidates.iter().map(|c| c.function.id()).collect();
    loop {
        let before = alive.len();
        for candidate in &candidates {
            if !alive.contains(&candidate.function.id()) {
                continue;
            }
            let Some(references) = code
                .get(candidate.name.byte_range())
                .and_then(|name| uses.get(name))
            else {
                alive.remove(&candidate.function.id());
                continue;
            };
            let only_view_calls = references
                .iter()
                .filter(|reference| reference.id() != candidate.name.id())
                .all(|&reference| {
                    called_without_arguments(reference)
                        && enclosing_function(reference)
                            .is_some_and(|caller| alive.contains(&caller.id()))
                });
            if !only_view_calls {
                alive.remove(&candidate.function.id());
            }
        }
        if alive.len() == before {
            break;
        }
    }
    views.extend(alive);
    views
}

fn called_without_arguments(reference: Node) -> bool {
    reference.parent().is_some_and(|call| {
        call.kind() == "call"
            && call.child_by_field_name("function") == Some(reference)
            && call
                .child_by_field_name("arguments")
                .is_some_and(|args| args.kind() == "argument_list" && args.named_child_count() == 0)
    })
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
