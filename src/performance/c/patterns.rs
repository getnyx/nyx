//! Count only unit-stride loops whose induction type represents the
//! entire limit. An implicit narrowing conversion can prevent termination.
use super::*;
use bindings::{Shape, declarator, writes};

pub(super) struct Driver<'t> {
    pub input: Value,
    pub bound: Bound,
    pub kind: LoopKind,
    pub length: Option<Node<'t>>,
    counter: Node<'t>,
}

pub(super) fn number(n: Node<'_>, bytes: &[u8]) -> Option<u64> {
    let raw = text(peel(n), bytes);
    if raw.len() > 20
        || raw.len() > 1 && raw.starts_with('0')
        || !raw.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    raw.parse().ok()
}

fn same(n: Node<'_>, other: Node<'_>, bytes: &[u8]) -> bool {
    let n = peel(n);
    n.kind() == "identifier" && text(n, bytes) == text(other, bytes)
}

pub(super) fn driver<'t>(n: Node<'t>, b: &Bindings<'_>) -> Option<Driver<'t>> {
    let bytes = b.bytes;
    let init = peel(n.child_by_field_name("initializer")?);
    let (counter, ty) = match init.kind() {
        "declaration" => {
            if children(init).any(|p| p.kind() == "storage_class_specifier") {
                return None;
            }
            let mut cur = init.walk();
            let mut parts = init.children_by_field_name("declarator", &mut cur);
            let d = parts.next()?;
            if parts.next().is_some() || number(d.child_by_field_name("value")?, bytes)? != 0 {
                return None;
            }
            declarator(init, d, bytes)?
        }
        "assignment_expression"
            if has(init, "=") && number(init.child_by_field_name("right")?, bytes)? == 0 =>
        {
            let v = peel(init.child_by_field_name("left")?);
            if !b.local_counter(v) {
                return None;
            }
            (v, b.declared(v)?)
        }
        _ => return None,
    };
    if !ty.counter() {
        return None;
    }
    let update = peel(n.child_by_field_name("update")?);
    let step = match update.kind() {
        "update_expression" if has(update, "++") => update.child_by_field_name("argument")?,
        "assignment_expression"
            if has(update, "+=") && number(update.child_by_field_name("right")?, bytes)? == 1 =>
        {
            update.child_by_field_name("left")?
        }
        _ => return None,
    };
    let test = peel(n.child_by_field_name("condition")?);
    if !same(step, counter, bytes)
        || test.kind() != "binary_expression"
        || !has(test, "<")
        || !same(test.child_by_field_name("left")?, counter, bytes)
    {
        return None;
    }
    let stop = peel(test.child_by_field_name("right")?);
    let (input, bound, length) = if let Some(k) = number(stop, bytes) {
        if k > if ty.signed() { 32767 } else { 65535 } {
            return None;
        }
        (Value::Unknown, Bound::Fixed(k), None)
    } else if let Some((OperationKind::Compute, id, bound)) = operation(stop, b) {
        if ty != Shape::Size {
            return None;
        }
        (id, bound, Some(stop))
    } else {
        let id = b.value(stop);
        if b.shape(id) != ty {
            return None;
        }
        (id, Bound::Scalar(id), None)
    };
    let mut stack = vec![n.child_by_field_name("body")?];
    while let Some(p) = stack.pop() {
        if writes(p).is_some_and(|v| same(v, counter, bytes))
            || p.kind() == "declaration"
                && p.children_by_field_name("declarator", &mut p.walk())
                    .any(|d| {
                        declarator(p, d, bytes).is_some_and(|(name, _)| same(name, counter, bytes))
                    })
        {
            return None;
        }
        stack.extend(children(p));
    }
    let kind = if ty.signed() && matches!(bound, Bound::Scalar(_)) {
        LoopKind::SignedFor
    } else {
        LoopKind::For
    };
    Some(Driver {
        input,
        bound,
        kind,
        length,
        counter,
    })
}

fn scalar(n: Node<'_>, b: &Bindings<'_>) -> bool {
    let n = peel(n);
    match n.kind() {
        "char_literal" | "number_literal" => true,
        "identifier" => b.value(n) != Value::Unknown,
        "subscript_expression" => {
            n.child_by_field_name("argument")
                .is_some_and(|v| b.shape(b.value(v)).pointer())
                && n.child_by_field_name("index")
                    .is_some_and(|v| b.value(v) != Value::Unknown)
        }
        _ => false,
    }
}

pub(super) fn operation(n: Node<'_>, b: &Bindings<'_>) -> Option<(OperationKind, Value, Bound)> {
    let c = builtin(n, b)?;
    let values = args(c.args)?;
    let subject = b.value(*values.first()?);
    let ty = b.shape(subject);
    match (c.leaf, values.as_slice()) {
        ("strlen", [_]) if ty == Shape::Text => {
            Some((OperationKind::Compute, subject, Bound::Length(subject)))
        }
        ("strchr" | "strrchr", [_, ch]) if ty == Shape::Text && scalar(*ch, b) => {
            Some((OperationKind::LinearScan, subject, Bound::Length(subject)))
        }
        ("memchr", [_, ch, k])
            if matches!(ty, Shape::Text | Shape::Bytes)
                && scalar(*ch, b)
                && b.shape(b.value(*k)) == Shape::Size =>
        {
            Some((
                OperationKind::LinearScan,
                subject,
                Bound::Scalar(b.value(*k)),
            ))
        }
        _ => None,
    }
}

// An equality on the indexed byte and an immediate break distinguish
// a lookup from a reduction that needs every pair of elements.
pub(super) fn probe(n: Node<'_>, d: &Driver<'_>, b: &Bindings<'_>) -> Option<Value> {
    if !matches!(d.bound, Bound::Scalar(_)) || d.kind == LoopKind::SignedFor {
        return None;
    }
    let mut branch = n.child_by_field_name("body")?;
    if branch.kind() == "compound_statement" {
        branch = only(branch)?;
    }
    if branch.kind() != "if_statement" || branch.child_by_field_name("alternative").is_some() {
        return None;
    }
    let test = peel(branch.child_by_field_name("condition")?);
    if test.kind() != "binary_expression" || !has(test, "==") {
        return None;
    }
    let yes = branch.child_by_field_name("consequence")?;
    if yes.kind() == "compound_statement" {
        let mut parts = children(yes);
        let first = parts.next()?;
        if first.kind() == "expression_statement" {
            let increment = only(first)?;
            if increment.kind() != "update_expression"
                || !has(increment, "++")
                || !b
                    .declared(increment.child_by_field_name("argument")?)?
                    .counter()
                || parts.next()?.kind() != "break_statement"
            {
                return None;
            }
        } else if first.kind() != "break_statement" {
            return None;
        }
        if parts.next().is_some() {
            return None;
        }
    } else if yes.kind() != "break_statement" {
        return None;
    }
    let a = peel(test.child_by_field_name("left")?);
    let z = peel(test.child_by_field_name("right")?);
    for (key, ch) in [(a, z), (z, a)] {
        if key.kind() == "subscript_expression"
            && same(key.child_by_field_name("index")?, d.counter, b.bytes)
            && scalar(ch, b)
        {
            let id = b.value(key.child_by_field_name("argument")?);
            if matches!(b.shape(id), Shape::Text | Shape::Bytes) {
                return Some(id);
            }
        }
    }
    None
}
