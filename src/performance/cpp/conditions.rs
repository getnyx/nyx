//! Follow stable local definitions in loop guards. Bound expansion even
//! when many aliases refer back to the same subexpression.
use super::*;
use crate::performance::c_family::guards::bit;

pub(super) fn inputs(n: Node<'_>, b: &Bindings<'_>) -> u32 {
    let mut stack = vec![n];
    let mut mask = 0;
    for _ in 0..128 {
        let Some(part) = stack.pop() else { return mask };
        if part.kind() == "identifier" {
            mask |= bit(b.value(part));
            if let Some(init) = b.initializer(part) {
                stack.push(init);
            }
        } else {
            if part.named_child_count() + stack.len() > 128 {
                return u32::MAX;
            }
            stack.extend(children(part));
        }
    }
    u32::MAX
}

// Small nonnegative integer literals are representable even through a
// signed char. Do not infer truth through casts or user-defined literals.
fn literal(mut n: Node<'_>, b: &Bindings<'_>) -> Option<u8> {
    let mut boolean = false;
    for _ in 0..12 {
        n = peel(n);
        match n.kind() {
            "identifier" => {
                let ty = b.declared(n)?;
                if !ty.numeric() && ty != Shape::Auto {
                    return None;
                }
                boolean |= ty == Shape::Bool;
                n = b.initializer(n)?;
            }
            "initializer_list" | "argument_list" => n = only(n)?,
            "number_literal" => {
                let raw = text(n, b.bytes);
                let digits = raw.trim_end_matches(['l', 'L', 'u', 'U']);
                if digits.len() > 1 && digits.starts_with('0') {
                    return None;
                }
                let v = digits.parse::<u8>().ok().filter(|&x| x <= 127)?;
                return Some(if boolean { u8::from(v != 0) } else { v });
            }
            "true" => return Some(1),
            "false" => return Some(0),
            _ => return None,
        }
    }
    None
}

pub(super) fn constant(n: Node<'_>, b: &Bindings<'_>) -> Option<bool> {
    if n.kind() == "binary_expression" && (has(n, "==") || has(n, "!=")) {
        let left = literal(n.child_by_field_name("left")?, b)?;
        let right = literal(n.child_by_field_name("right")?, b)?;
        return Some((left == right) == has(n, "=="));
    }
    if text(n, b.bytes) == "nullptr" {
        return Some(false);
    }
    literal(n, b).map(|v| v != 0)
}
