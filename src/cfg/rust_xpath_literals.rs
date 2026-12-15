//! A primitive's printed form cannot close an XPath quoted string literal.

use super::language::rust_returns::{standard_name, standard_string_type};
use super::rust_receivers::{Declared, declaration};
use super::rust_request::plain_format_macro;
use super::rust_std_names;
use crate::rust_resolve::external_api_path;
use tree_sitter::Node;

pub(super) fn scalar_in_quoted_value(call: Node, slot: usize, code: &[u8]) -> bool {
    let Some(format) = call
        .child_by_field_name("arguments")
        .and_then(|args| {
            args.named_children(&mut args.walk())
                .filter(|arg| !arg.is_extra())
                .nth(slot)
        })
        .map(peel_reference)
    else {
        return false;
    };
    if !plain_format_macro(format, code) {
        return false;
    }
    let Some(tokens) = format.named_child(1) else {
        return false;
    };
    let Some(template) = tokens
        .named_child(0)
        .and_then(|n| n.utf8_text(code).ok())
        .and_then(|raw| raw.strip_prefix('"'))
        .and_then(|raw| raw.strip_suffix('"'))
    else {
        return false;
    };
    let Some((prefix, suffix)) = template.split_once("{}") else {
        return false;
    };
    let mut quote = None;
    for ch in prefix.chars().filter(|c| matches!(c, '\'' | '"')) {
        match quote {
            None => quote = Some(ch),
            Some(open) if open == ch => quote = None,
            _ => {}
        }
    }
    quote.is_some_and(|quote| suffix.contains(quote))
        && tokens
            .named_child(1)
            .is_some_and(|value| proven_scalar_text(value, code, 0, true))
}

fn proven_scalar_text(value: Node, code: &[u8], depth: u8, allow_string: bool) -> bool {
    if depth >= 8 {
        return false;
    }
    let value = peel_reference(value);
    match value.kind() {
        "identifier" => match value
            .utf8_text(code)
            .ok()
            .and_then(|name| declaration(value, name, code))
        {
            Some(Declared::Let { ty: Some(ty), .. } | Declared::Formal(Some(ty)))
                if primitive(ty, code) =>
            {
                true
            }
            Some(Declared::Let {
                value: Some(init), ..
            }) if stable_initializer(init, code) => {
                proven_scalar_text(init, code, depth + 1, allow_string)
            }
            _ => false,
        },
        "integer_literal" | "float_literal" | "boolean_literal" => true,
        "type_cast_expression" => value
            .child_by_field_name("type")
            .is_some_and(|ty| primitive(ty, code)),
        "macro_invocation" => value.child_by_field_name("macro").is_some_and(|name| {
            (name.utf8_text(code) == Ok("matches") && standard_name("matches"))
                || matches!(
                    external_api_path(name, name, code, &["core", "std"]).as_deref(),
                    Some("core::matches" | "std::matches")
                )
        }),
        "call_expression" if rust_std_names::match_methods_available() => {
            if allow_string
                && standard_name("to_string")
                && let Some((scalar, args)) = method(value, "to_string", code)
                && args.named_child_count() == 0
            {
                return proven_scalar_text(scalar, code, depth + 1, false);
            }
            parsed_primitive(value, code, depth)
        }
        "try_expression" if rust_std_names::match_methods_available() => value
            .named_child(0)
            .is_some_and(|parse| primitive_parse(parse, code, depth)),
        _ => false,
    }
}

fn primitive(mut ty: Node, code: &[u8]) -> bool {
    while ty.kind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    !rust_std_names::scalar_names_rebound()
        && ty
            .utf8_text(code)
            .ok()
            .and_then(super::params::rust_primitive_to_kind)
            .is_some_and(|kind| {
                matches!(
                    kind,
                    crate::ssa::type_facts::TypeKind::Int | crate::ssa::type_facts::TypeKind::Bool
                )
            })
}

fn parsed_primitive(value: Node, code: &[u8], depth: u8) -> bool {
    for (name, arity) in [
        ("unwrap", 0),
        ("unwrap_or", 1),
        ("expect", 1),
        ("unwrap_or_default", 0),
    ] {
        if let Some((parse, args)) = method(value, name, code) {
            return args
                .named_children(&mut args.walk())
                .filter(|arg| !arg.is_extra())
                .count()
                == arity
                && primitive_parse(parse, code, depth);
        }
    }
    false
}

fn primitive_parse(value: Node, code: &[u8], depth: u8) -> bool {
    let Some((receiver, args)) = method(value, "parse", code) else {
        return false;
    };
    args.named_child_count() == 0
        && value
            .child_by_field_name("function")
            .and_then(|f| f.child_by_field_name("type_arguments"))
            .filter(|types| types.named_child_count() == 1)
            .and_then(|types| types.named_child(0))
            .is_some_and(|ty| primitive(ty, code))
        && string_receiver(receiver, code, depth + 1)
}

fn string_receiver(value: Node, code: &[u8], depth: u8) -> bool {
    if depth >= 8 {
        return false;
    }
    let value = peel_reference(value);
    match value.kind() {
        "string_literal" | "raw_string_literal" => true,
        "identifier" => match value
            .utf8_text(code)
            .ok()
            .and_then(|name| declaration(value, name, code))
        {
            Some(Declared::Let { ty: Some(ty), .. } | Declared::Formal(Some(ty))) => {
                string_type(ty, code)
            }
            Some(Declared::Let {
                ty: None,
                value: Some(init),
            }) if stable_initializer(init, code) => string_receiver(init, code, depth + 1),
            _ => false,
        },
        "call_expression" => value.child_by_field_name("function").is_some_and(|callee| {
            let Ok(name) = callee.utf8_text(code) else {
                return false;
            };
            if callee.kind() != "identifier" || declaration(callee, name, code).is_some() {
                return false;
            }
            std::iter::successors(callee.parent(), |n| n.parent())
                .take_while(|n| n.kind() != "declaration_list")
                .filter(|n| matches!(n.kind(), "block" | "source_file"))
                .find_map(|scope| {
                    scope.named_children(&mut scope.walk()).find(|node| {
                        node.kind() == "function_item"
                            && node
                                .child_by_field_name("name")
                                .is_some_and(|f| f.utf8_text(code) == Ok(name))
                    })
                })
                .filter(|function| !crate::rust_resolve::has_uncertain_attribute(*function, code))
                .and_then(|function| function.child_by_field_name("return_type"))
                .is_some_and(|ty| string_type(ty, code))
        }),
        _ => false,
    }
}

fn string_type(mut ty: Node, code: &[u8]) -> bool {
    while ty.kind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    ty.utf8_text(code)
        .is_ok_and(|ty| standard_string_type(ty) || (ty == "str" && standard_name("str")))
}

fn stable_initializer(value: Node, code: &[u8]) -> bool {
    value.parent().is_some_and(|binding| {
        binding.kind() == "let_declaration"
            && !crate::rust_resolve::has_uncertain_attribute(binding, code)
            && !binding
                .named_children(&mut binding.walk())
                .any(|node| node.kind() == "mutable_specifier")
    })
}

fn peel_reference(mut value: Node) -> Node {
    loop {
        let next = match value.kind() {
            "reference_expression" => value.child_by_field_name("value"),
            "parenthesized_expression" => value.named_child(0),
            _ => None,
        };
        let Some(next) = next else {
            return value;
        };
        value = next;
    }
}

fn method<'tree>(call: Node<'tree>, name: &str, code: &[u8]) -> Option<(Node<'tree>, Node<'tree>)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let mut callee = call.child_by_field_name("function")?;
    if callee.kind() == "generic_function" {
        callee = callee.child_by_field_name("function")?;
    }
    (callee.child_by_field_name("field")?.utf8_text(code).ok()? == name)
        .then(|| {
            (
                callee.child_by_field_name("value"),
                call.child_by_field_name("arguments"),
            )
        })
        .and_then(|(receiver, args)| Some((receiver?, args?)))
}
