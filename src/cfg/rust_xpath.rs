//! XPath expression slots in the `sxd_xpath` parser and evaluator.

use super::fast_kind::FastKind;
use super::rust_collections::statement_value;
use super::rust_receivers::{Declared, declaration};
use crate::rust_resolve::external_api_path;
use std::cell::Cell;
use tree_sitter::Node;

thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(false) };
}

pub(super) struct Scope(bool);

impl Scope {
    pub(super) fn enter(code: &[u8]) -> Self {
        Self(
            ENABLED.replace(
                code.windows(b"sxd_xpath".len())
                    .any(|word| word == b"sxd_xpath"),
            ),
        )
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        ENABLED.set(self.0);
    }
}

/// Match the call that supplies the statement's value, including `if let`
/// scrutinees whose value has already been narrowed to the condition.
pub(super) fn statement_sink<'tree>(
    root: Node<'tree>,
    code: &[u8],
) -> Option<(Node<'tree>, usize)> {
    if !ENABLED.get() {
        return None;
    }
    let value = if root.fkind() == "let_condition" {
        root.child_by_field_name("value")?
    } else {
        root
    };
    let call = statement_value(value, code)?;
    Some((call, payload_slot(call, code)?))
}

pub(super) fn nested_sinks<'tree>(root: Node<'tree>, code: &[u8]) -> Vec<Node<'tree>> {
    if !ENABLED.get() {
        return Vec::new();
    }
    fn visit<'tree>(
        node: Node<'tree>,
        primary: Option<Node<'tree>>,
        code: &[u8],
        depth: u8,
        out: &mut Vec<Node<'tree>>,
    ) {
        if depth == 0
            || matches!(
                node.fkind(),
                "block"
                    | "closure_expression"
                    | "async_block"
                    | "function_item"
                    | "if_expression"
                    | "match_expression"
                    | "loop_expression"
                    | "while_expression"
                    | "for_expression"
            )
            || node
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.fkind(), "&&" | "||"))
        {
            return;
        }
        for child in node
            .named_children(&mut node.walk())
            .filter(|node| !node.is_extra())
        {
            visit(child, primary, code, depth - 1, out);
        }
        if Some(node) != primary && payload_slot(node, code).is_some() {
            out.push(node);
        }
    }
    let mut calls = Vec::new();
    visit(
        root,
        statement_sink(root, code).map(|(call, _)| call),
        code,
        24,
        &mut calls,
    );
    calls
}

pub(super) fn payload_slot(call: Node, code: &[u8]) -> Option<usize> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    let args = call.child_by_field_name("arguments")?;
    let arity = args
        .named_children(&mut args.walk())
        .filter(|arg| !arg.is_extra())
        .count();
    if callee.fkind() == "field_expression" {
        let method = callee.child_by_field_name("field")?.utf8_text(code).ok()?;
        return (arity == 1
            && method.trim_start_matches("r#") == "build"
            && is_factory(callee.child_by_field_name("value")?, code, 0))
        .then_some(0);
    }
    if arity != 2
        || !matches!(
            external_api_path(callee, callee, code, &["sxd_xpath"]).as_deref(),
            Some("sxd_xpath::evaluate_xpath" | "sxd_xpath::Factory::build")
        )
    {
        return None;
    }
    if callee.fkind() == "identifier"
        && declaration(callee, callee.utf8_text(code).ok()?, code).is_some()
    {
        return None;
    }
    Some(1)
}

fn is_factory(value: Node, code: &[u8], depth: u8) -> bool {
    if depth >= 8 {
        return false;
    }
    match value.fkind() {
        "call_expression" => value.child_by_field_name("function").is_some_and(|callee| {
            matches!(
                external_api_path(callee, callee, code, &["sxd_xpath"]).as_deref(),
                Some("sxd_xpath::Factory::new" | "sxd_xpath::Factory::default")
            )
        }),
        "reference_expression" | "unary_expression" | "parenthesized_expression" => value
            .named_children(&mut value.walk())
            .filter(|node| !node.is_extra())
            .last()
            .is_some_and(|inner| is_factory(inner, code, depth + 1)),
        "identifier" => match value
            .utf8_text(code)
            .ok()
            .and_then(|name| declaration(value, name, code))
        {
            Some(Declared::Let {
                ty: None,
                value: Some(origin),
            }) => is_factory(origin, code, depth + 1),
            Some(Declared::Formal(Some(ty)) | Declared::Let { ty: Some(ty), .. }) => {
                is_factory_type(ty, code)
            }
            _ => false,
        },
        _ => false,
    }
}

fn is_factory_type(mut ty: Node, code: &[u8]) -> bool {
    while ty.fkind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    external_api_path(ty, ty, code, &["sxd_xpath"]).as_deref() == Some("sxd_xpath::Factory")
}
