//! Restrict copy avoidance to a single read with no competing owner,
//! mutation or escape. A by-value string loop has a different unit from
//! an entire vector copied once per iteration.
use super::*;
use bindings::name;

fn single(n: Node<'_>) -> Option<Node<'_>> {
    let body = n.child_by_field_name("body")?;
    if body.kind() == "compound_statement" {
        only(body)
    } else {
        Some(body)
    }
}

fn assignment(stmt: Node<'_>) -> Option<Node<'_>> {
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let expr = peel(only(stmt)?);
    (expr.kind() == "assignment_expression").then_some(expr)
}

fn reads_size(stmt: Node<'_>, target: Value, b: &Bindings<'_>) -> Option<()> {
    let update = assignment(stmt)?;
    if !has(update, "+=") && !has(update, "=") {
        return None;
    }
    let dst = peel(update.child_by_field_name("left")?);
    if dst.kind() != "identifier" || !b.declared(dst)?.numeric() {
        return None;
    }
    let site = call(peel(update.child_by_field_name("right")?), b.bytes)?;
    (has(site.function, ".")
        && matches!(site.leaf, "empty" | "size")
        && children(site.args).next().is_none()
        && b.value(site.receiver?) == target)
        .then_some(())
}

pub(super) fn copy<'t>(
    n: Node<'t>,
    b: &Bindings<'_>,
    input: Value,
    index: u16,
) -> Option<(Node<'t>, OperationKind, Value, Bound)> {
    if n.kind() == "for_range_loop"
        && b.shape(input) == Shape::VectorString
        && let Some(stmt) = single(n)
    {
        let d = n.child_by_field_name("declarator")?;
        if d.kind() != "identifier" {
            return None;
        }
        reads_size(stmt, Value::Item(index), b)?;
        return Some((d, OperationKind::Allocate, input, Bound::Fixed(1)));
    }
    let body = n.child_by_field_name("body")?;
    if body.kind() != "compound_statement" {
        return None;
    }
    let mut parts = children(body);
    let decl = parts.next()?;
    let read = parts.next()?;
    if parts.next().is_some()
        || decl.kind() != "declaration"
        || decl
            .children_by_field_name("declarator", &mut decl.walk())
            .count()
            != 1
    {
        return None;
    }
    let init = decl.child_by_field_name("declarator")?;
    let local = init.child_by_field_name("declarator")?;
    if local.kind() != "identifier" || init.kind() != "init_declarator" {
        return None;
    }
    let mut value = peel(init.child_by_field_name("value")?);
    if matches!(value.kind(), "argument_list" | "initializer_list") {
        value = peel(only(value)?);
    }
    let id = b.value(value);
    let ty = b.shape(id);
    if !matches!(id, Value::Param(_))
        || !matches!(
            ty,
            Shape::VectorInt
                | Shape::VectorNumber
                | Shape::VectorChar
                | Shape::VectorString
                | Shape::String
        )
        || !(b.declared(local)? == ty
            || b.declared(local)? == Shape::Auto
                && has(init, "=")
                && value == peel(init.child_by_field_name("value")?))
    {
        return None;
    }
    let copy = b.value(local);
    if !matches!(copy, Value::Local(_)) {
        return None;
    }
    reads_size(read, copy, b)?;
    Some((init, OperationKind::Copy, id, Bound::Length(id)))
}

fn width(n: Node<'_>, b: &Bindings<'_>, index: u16) -> Option<Bound> {
    let n = peel(n);
    if b.value(n) == Value::Item(index) {
        return match b.shape(Value::Item(index)) {
            Shape::Char => Some(Bound::Fixed(1)),
            Shape::String => Some(Bound::Unknown),
            _ => None,
        };
    }
    let raw = text(n, b.bytes);
    if !raw.is_ascii() || raw.contains(['\\', '\n', '\r', '\0']) {
        return None;
    }
    match n.kind() {
        "char_literal" if raw.len() == 3 && raw.starts_with('\'') => Some(Bound::Fixed(1)),
        "string_literal" if raw.len() > 2 && raw.starts_with('"') && raw.ends_with('"') => {
            Some(Bound::Fixed((raw.len() - 2) as u64))
        }
        _ => None,
    }
}

pub(super) fn growth<'t>(
    n: Node<'t>,
    b: &Bindings<'_>,
    index: u16,
) -> Option<(Node<'t>, Value, Bound)> {
    if n.parent()?.kind() != "compound_statement" {
        return None;
    }
    let decl = std::iter::successors(n.prev_named_sibling(), Node::prev_named_sibling)
        .find(|v| !v.is_extra())?;
    let d = decl.child_by_field_name("declarator")?;
    if decl.kind() != "declaration"
        || decl
            .children_by_field_name("declarator", &mut decl.walk())
            .count()
            != 1
        || !matches!(d.kind(), "identifier" | "init_declarator")
        || b.declared(name(d)?)? != Shape::String
    {
        return None;
    }
    if let Some(init) = d.child_by_field_name("value")
        && !matches!(text(init, b.bytes), "{}" | "\"\"")
    {
        return None;
    }
    let dest = name(d)?;
    let update = assignment(single(n)?)?;
    if !has(update, "=")
        || text(peel(update.child_by_field_name("left")?), b.bytes) != text(dest, b.bytes)
    {
        return None;
    }
    let rhs = peel(update.child_by_field_name("right")?);
    if rhs.kind() != "binary_expression"
        || !has(rhs, "+")
        || text(peel(rhs.child_by_field_name("left")?), b.bytes) != text(dest, b.bytes)
    {
        return None;
    }
    Some((
        rhs,
        Value::Local(dest.start_byte() as u32),
        width(rhs.child_by_field_name("right")?, b, index)?,
    ))
}
