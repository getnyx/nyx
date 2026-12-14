//! Filter arguments of synchronous and asynchronous `ldap3` searches.

use super::fast_kind::FastKind;
use super::rust_collections::statement_value;
use super::rust_receivers::{Declared, declaration};
use crate::rust_resolve::external_api_path;
use tree_sitter::Node;

pub(super) fn payload_slot(call: Node, code: &[u8]) -> Option<usize> {
    let (callee, args) = call_parts(call)?;
    let slot = if callee.fkind() == "field_expression" {
        let name = spelling(callee.child_by_field_name("field")?, code)?;
        let slot = search_slot(name)?;
        if !is_ldap_receiver(callee.child_by_field_name("value")?, code, 0) {
            return None;
        }
        slot
    } else {
        let qualified = path(callee, code)?;
        let (ty, name) = qualified.rsplit_once("::")?;
        if !matches!(ty, "ldap3::LdapConn" | "ldap3::Ldap") {
            return None;
        }
        search_slot(name)? + 1
    };
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let filter = args.nth(slot)?;
    if args.count() != 1 || escapes_filter(filter, code) {
        return None;
    }
    Some(slot)
}

fn search_slot(name: &str) -> Option<usize> {
    match name {
        "search" | "streaming_search" => Some(2),
        "streaming_search_with" => Some(3),
        _ => None,
    }
}

pub(super) fn escapes_filter(root: Node, code: &[u8]) -> bool {
    let Some(mut value) = statement_value(root, code) else {
        return false;
    };
    for _ in 0..6 {
        let Some((callee, args)) = call_parts(value) else {
            return false;
        };
        if callee.fkind() == "field_expression" {
            if !matches!(
                callee
                    .child_by_field_name("field")
                    .and_then(|field| spelling(field, code)),
                Some("as_ref" | "into_owned" | "to_string")
            ) || args
                .named_children(&mut args.walk())
                .any(|arg| !arg.is_extra())
            {
                return false;
            }
            let Some(receiver) = callee.child_by_field_name("value") else {
                return false;
            };
            value = receiver;
        } else {
            return path(callee, code).as_deref() == Some("ldap3::ldap_escape")
                && args
                    .named_children(&mut args.walk())
                    .filter(|arg| !arg.is_extra())
                    .count()
                    == 1;
        }
    }
    false
}

fn is_ldap_receiver(value: Node, code: &[u8], depth: u8) -> bool {
    if depth >= 10 {
        return false;
    }
    let Some(value) = statement_value(value, code) else {
        return false;
    };
    if value.fkind() == "identifier" {
        let Some(name) = spelling(value, code) else {
            return false;
        };
        return match declaration(value, name, code) {
            Some(Declared::Let {
                ty: None,
                value: Some(origin),
            }) => is_ldap_receiver(origin, code, depth + 1),
            Some(Declared::Formal(Some(ty)) | Declared::Let { ty: Some(ty), .. }) => {
                is_ldap_type(ty, code)
            }
            Some(Declared::Pattern { binding, pattern }) => {
                is_async_handle(binding, pattern, name, code)
            }
            _ => false,
        };
    }
    let Some((callee, _)) = call_parts(value) else {
        return false;
    };
    if callee.fkind() == "field_expression" {
        return matches!(
            callee
                .child_by_field_name("field")
                .and_then(|field| spelling(field, code)),
            Some("with_controls" | "with_search_options" | "with_timeout")
        ) && callee
            .child_by_field_name("value")
            .is_some_and(|receiver| is_ldap_receiver(receiver, code, depth + 1));
    }
    constructor(callee, "ldap3::LdapConn", code)
}

fn is_ldap_type(mut ty: Node, code: &[u8]) -> bool {
    while ty.fkind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    matches!(
        external_api_path(ty, ty, code, &["ldap3"]).as_deref(),
        Some("ldap3::LdapConn" | "ldap3::Ldap")
    )
}

fn is_async_handle(binding: Node, mut pattern: Node, name: &str, code: &[u8]) -> bool {
    if pattern.fkind() == "tuple_struct_pattern"
        && matches!(
            pattern
                .child_by_field_name("type")
                .and_then(|ty| spelling(ty, code)),
            Some("Ok" | "Result::Ok" | "std::result::Result::Ok" | "core::result::Result::Ok")
        )
    {
        let Some(tuple) = pattern
            .named_children(&mut pattern.walk())
            .find(|child| child.fkind() == "tuple_pattern")
        else {
            return false;
        };
        pattern = tuple;
    }
    if pattern.fkind() != "tuple_pattern" {
        return false;
    }
    let mut cursor = pattern.walk();
    let mut parts = pattern
        .children(&mut cursor)
        .filter(|node| !node.is_extra() && !matches!(node.fkind(), "(" | ")" | ","));
    let (Some(first), Some(second), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if first.fkind() == "remaining_field_pattern" {
        return false;
    }
    let handle = if second.fkind() == "mut_pattern" {
        second
            .named_children(&mut second.walk())
            .find(|node| node.fkind() == "identifier")
    } else {
        Some(second).filter(|node| node.fkind() == "identifier")
    };
    if handle.and_then(|node| spelling(node, code)) != Some(name) {
        return false;
    }
    binding
        .child_by_field_name("value")
        .and_then(|value| statement_value(value, code))
        .and_then(call_parts)
        .is_some_and(|(callee, _)| constructor(callee, "ldap3::LdapConnAsync", code))
}

fn constructor(callee: Node, ty: &str, code: &[u8]) -> bool {
    path(callee, code).is_some_and(|path| matches!(path.rsplit_once("::"),
        Some((origin, "new" | "from_url" | "with_settings" | "from_url_with_settings")) if origin == ty))
}

fn path(callee: Node, code: &[u8]) -> Option<String> {
    if callee.fkind() == "identifier"
        && declaration(callee, spelling(callee, code)?, code).is_some()
    {
        return None;
    }
    external_api_path(callee, callee, code, &["ldap3"])
}

fn call_parts(call: Node) -> Option<(Node, Node)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let mut callee = call.child_by_field_name("function")?;
    if callee.fkind() == "generic_function" {
        callee = callee.child_by_field_name("function")?;
    }
    Some((callee, call.child_by_field_name("arguments")?))
}

fn spelling<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    Some(node.utf8_text(code).ok()?.trim_start_matches("r#"))
}
