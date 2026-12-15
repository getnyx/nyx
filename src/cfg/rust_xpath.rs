//! XPath expression slots in the `sxd_xpath` parser and evaluator.

use super::fast_kind::FastKind;
use super::rust_receivers::{Declared, declaration};
use crate::rust_resolve::external_api_path;
use tree_sitter::Node;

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
