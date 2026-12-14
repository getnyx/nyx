//! Rust query APIs with library-specific argument positions.

use super::{fast_kind::FastKind, rust_collections::statement_value, rust_ldap, rust_xpath};
use crate::labels::Cap;
use std::cell::Cell;
use tree_sitter::Node;

thread_local! {
    static ENABLED: Cell<Models> = const { Cell::new(Models { xpath: false, ldap: false }) };
}

#[derive(Clone, Copy)]
struct Models {
    xpath: bool,
    ldap: bool,
}

pub(super) struct Scope(Models);

impl Scope {
    pub(super) fn enter(code: &[u8]) -> Self {
        Self(
            ENABLED.replace(Models {
                xpath: code
                    .windows(b"sxd_xpath".len())
                    .any(|word| word == b"sxd_xpath"),
                ldap: code.windows(b"ldap3".len()).any(|word| word == b"ldap3"),
            }),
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
) -> Option<(Node<'tree>, Cap, usize)> {
    if !ENABLED.get().any() {
        return None;
    }
    let value = if root.fkind() == "let_condition" {
        root.child_by_field_name("value")?
    } else {
        root
    };
    let call = statement_value(value, code)?;
    let (cap, slot) = payload_slot(call, code)?;
    Some((call, cap, slot))
}

pub(super) fn nested_sinks<'tree>(root: Node<'tree>, code: &[u8]) -> Vec<Node<'tree>> {
    if !ENABLED.get().any() {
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
        statement_sink(root, code).map(|(call, _, _)| call),
        code,
        24,
        &mut calls,
    );
    calls
}

impl Models {
    fn any(self) -> bool {
        self.xpath || self.ldap
    }
}

fn payload_slot(call: Node, code: &[u8]) -> Option<(Cap, usize)> {
    let enabled = ENABLED.get();
    if enabled.xpath
        && let Some(slot) = rust_xpath::payload_slot(call, code)
        && !super::rust_xpath_literals::scalar_in_quoted_value(call, slot, code)
    {
        return Some((Cap::XPATH_INJECTION, slot));
    }
    if enabled.ldap
        && let Some(slot) = rust_ldap::payload_slot(call, code)
    {
        return Some((Cap::LDAP_INJECTION, slot));
    }
    None
}

pub(super) fn escapes_ldap_filter(root: Node, code: &[u8]) -> bool {
    ENABLED.get().ldap && rust_ldap::escapes_filter(root, code)
}
