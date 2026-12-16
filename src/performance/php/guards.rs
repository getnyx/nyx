//! Conditional work behind a cache, a first-iteration test or an
//! unavoidable exit has no proof of repetition.
use super::*;

pub(super) fn truth(mut n: Node<'_>, b: &Bindings<'_>, bytes: &[u8]) -> Option<bool> {
    let mut negated = false;
    for _ in 0..12 {
        n = peel(n);
        if n.kind() == "unary_op_expression" && has(n, "!") {
            negated = !negated;
            n = only(n)?;
        } else if n.kind() == "variable_name" && !b.exposed(n) {
            n = b.initializer(n)?;
        } else {
            return Some(patterns::boolean(n, bytes)? != negated);
        }
    }
    None
}

pub(super) fn exits(n: Node<'_>, b: &Bindings<'_>, bytes: &[u8]) -> bool {
    match n.kind() {
        "return_statement" | "break_statement" | "exit_statement" | "throw_expression" => true,
        "compound_statement" | "colon_block" => {
            for stmt in children(n) {
                if stmt.kind() == "continue_statement" {
                    return false;
                }
                if exits(stmt, b, bytes) {
                    return true;
                }
            }
            false
        }
        "expression_statement" => only(n).is_some_and(|x| x.kind() == "throw_expression"),
        "if_statement"
            if n.child_by_field_name("condition")
                .and_then(|t| truth(t, b, bytes))
                == Some(true) =>
        {
            n.child_by_field_name("body")
                .is_some_and(|s| exits(s, b, bytes))
        }
        _ => false,
    }
}

pub(super) fn stops(n: Node<'_>) -> bool {
    n.kind() == "if_statement"
        && n.child_by_field_name("body").is_some_and(|body| {
            let exit = |v: Node<'_>| {
                matches!(
                    v.kind(),
                    "break_statement"
                        | "return_statement"
                        | "continue_statement"
                        | "exit_statement"
                )
            };
            exit(body) || body.kind() == "compound_statement" && children(body).any(exit)
        })
}

pub(super) fn guarded(test: Node<'_>, b: &Bindings<'_>, bytes: &[u8]) -> bool {
    let test = peel(test);
    let mut todo = vec![test];
    while let Some(n) = todo.pop() {
        match n.kind() {
            "variable_name" if b.value(n) == Value::Unknown || b.unique_item(n) => return true,
            "scoped_property_access_expression" | "member_access_expression" => return true,
            "function_call_expression" => {
                let Some(site) = call(n, bytes) else {
                    return true;
                };
                if matches!(
                    site.leaf
                        .trim_start_matches('\\')
                        .to_ascii_lowercase()
                        .as_str(),
                    "isset"
                        | "empty"
                        | "is_null"
                        | "array_key_exists"
                        | "apcu_exists"
                        | "apcu_fetch"
                ) {
                    return true;
                }
            }
            "binary_expression"
                if children(n).any(|x| b.builtin(peel(x), "count"))
                    && children(n).any(|x| x.kind() == "integer") =>
            {
                return true;
            }
            _ => {}
        }
        todo.extend(children(n));
    }
    false
}
