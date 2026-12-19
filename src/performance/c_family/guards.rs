use super::*;

fn condition(n: Node<'_>) -> Node<'_> {
    if n.kind() == "condition_clause" {
        peel(only(n).unwrap_or(n))
    } else {
        peel(n)
    }
}

// Restrict constant folding to literal truth values and aliases of the
// same type. In particular, don't fold a narrowing cast or an octal token.
pub(in crate::performance) fn truth(n: Node<'_>, b: &impl Dialect) -> Option<bool> {
    let n = condition(n);
    match n.kind() {
        "binary_expression" if has(n, "&&") || has(n, "||") => {
            let forced = has(n, "||");
            let a = truth(n.child_by_field_name("left")?, b);
            let z = truth(n.child_by_field_name("right")?, b);
            if a == Some(forced) || z == Some(forced) {
                Some(forced)
            } else if a == z {
                a
            } else {
                None
            }
        }
        "unary_expression" if has(n, "!") => Some(!truth(n.child_by_field_name("argument")?, b)?),
        _ => b.constant(n),
    }
}

pub(in crate::performance) fn stops(n: Node<'_>, b: &impl Dialect) -> bool {
    match n.kind() {
        "throw_statement" | "return_statement" | "break_statement" | "continue_statement" => true,
        "compound_statement" => children(n).any(|p| stops(p, b)),
        "else_clause" => only(n).is_some_and(|p| stops(p, b)),
        "if_statement" => {
            let Some(test) = n.child_by_field_name("condition") else {
                return false;
            };
            let t = truth(test, b);
            (t == Some(false)
                || n.child_by_field_name("consequence")
                    .is_some_and(|p| stops(p, b)))
                && (t == Some(true)
                    || n.child_by_field_name("alternative")
                        .is_some_and(|p| stops(p, b)))
        }
        _ => false,
    }
}

// A conditional exit can make even a syntactically unconditional site
// single-use (for example, a break on index zero). Don't charge a whole
// loop for that work. An inner loop's break stays inside that inner loop.
pub(in crate::performance) fn exit_in(n: Node<'_>) -> bool {
    match n.kind() {
        "throw_statement" | "break_statement" | "return_statement" | "goto_statement" => true,
        "compound_statement" | "if_statement" | "else_clause" => children(n).any(exit_in),
        "for_range_loop" | "for_statement" | "while_statement" | "switch_statement"
        | "do_statement" => returns(n),
        _ => false,
    }
}

fn returns(n: Node<'_>) -> bool {
    n.kind() == "return_statement" || children(n).any(returns)
}

pub(in crate::performance) fn skips(n: Node<'_>) -> bool {
    match n.kind() {
        "continue_statement" => true,
        "compound_statement" | "if_statement" | "else_clause" | "switch_statement"
        | "case_statement" => children(n).any(skips),
        _ => false,
    }
}

// Track potentially capped loop inputs through branches. A guard need
// not contain a literal. A named limit or a comparison against strlen
// can also restrict an input to a single visit.
pub(in crate::performance) fn bit(v: Value) -> u32 {
    match v {
        Value::Param(i) => 1u32.checked_shl(i).unwrap_or(u32::MAX),
        _ => 0,
    }
}

fn inputs(n: Node<'_>, b: &impl Dialect) -> u32 {
    if n.kind() == "identifier" {
        return b.input_mask(n);
    }
    children(n).fold(0, |mask, part| mask | inputs(part, b))
}

pub(in crate::performance) fn limits(n: Node<'_>, b: &impl Dialect, taken: bool) -> u32 {
    let n = condition(n);
    if let Some(mask) = b.branch_limit(n, taken) {
        return mask;
    }
    if n.kind() == "unary_expression"
        && has(n, "!")
        && let Some(arg) = n.child_by_field_name("argument")
    {
        return limits(arg, b, !taken);
    }
    if n.kind() == "binary_expression"
        && let (Some(left), Some(right)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        if has(n, "&&") || has(n, "||") {
            return limits(left, b, taken) | limits(right, b, taken);
        }
        if has(n, "<") || has(n, "<=") {
            return inputs(if taken { left } else { right }, b);
        }
        if has(n, ">") || has(n, ">=") {
            return inputs(if taken { right } else { left }, b);
        }
        if has(n, "==") && !taken || has(n, "!=") && taken {
            return 0;
        }
    }
    if n.kind() == "identifier" && taken {
        return 0;
    }
    inputs(n, b)
}

pub(in crate::performance) fn after_exit(stmt: Node<'_>, b: &impl Dialect) -> u32 {
    if stmt.kind() == "if_statement"
        && let Some(test) = stmt.child_by_field_name("condition")
    {
        let mut mask = 0;
        for (field, taken) in [("consequence", false), ("alternative", true)] {
            if let Some(part) = stmt.child_by_field_name(field)
                && exit_in(part)
            {
                mask |= limits(test, b, taken);
                if !stops(part, b) {
                    mask |= inputs(part, b);
                }
            }
        }
        return mask;
    }
    inputs(stmt, b)
}
