//! Require a fresh byte buffer, a failure exit, a local use and a matching
//! release. Every successful iteration has exactly one owner until free.
use super::bindings::{Shape, declarator};
use super::*;

fn width(n: Node<'_>, b: &Bindings<'_>) -> Option<Bound> {
    match n.kind() {
        "identifier" => {
            let id = b.value(n);
            (matches!(id, Value::Param(_)) && b.shape(id) == Shape::Size)
                .then_some(Bound::Scalar(id))
        }
        "number_literal" => patterns::number(n, b.bytes)
            .filter(|&size| (32..=u64::from(u32::MAX)).contains(&size))
            .map(Bound::Fixed),
        _ => None,
    }
}

fn failure_exit(guard: Node<'_>, buf: Value, b: &Bindings<'_>) -> Option<()> {
    if guard.kind() != "if_statement" || guard.child_by_field_name("alternative").is_some() {
        return None;
    }
    let test = peel(guard.child_by_field_name("condition")?);
    let target = match test.kind() {
        "unary_expression" if has(test, "!") => test.child_by_field_name("argument")?,
        "binary_expression" if has(test, "==") => {
            let left = peel(test.child_by_field_name("left")?);
            let right = peel(test.child_by_field_name("right")?);
            match (text(left, b.bytes), text(right, b.bytes)) {
                ("0" | "NULL", _) => right,
                (_, "0" | "NULL") => left,
                _ => return None,
            }
        }
        _ => return None,
    };
    if b.value(target) != buf {
        return None;
    }
    let mut exit = guard.child_by_field_name("consequence")?;
    if exit.kind() == "compound_statement" {
        exit = only(exit)?;
    }
    match exit.kind() {
        "continue_statement" | "break_statement" => Some(()),
        "return_statement"
            if children(exit).all(|v| matches!(peel(v).kind(), "number_literal" | "null")) =>
        {
            Some(())
        }
        _ => None,
    }
}

fn expression(stmt: Node<'_>) -> Option<Node<'_>> {
    (stmt.kind() == "expression_statement").then_some(peel(only(stmt)?))
}

// Restrict writes to a scalar byte assignment. Even a call that appears
// to only inspect the buffer can keep its address or assume ownership.
fn store(stmt: Node<'_>, buf: Value, b: &Bindings<'_>) -> Option<()> {
    let assign = expression(stmt)?;
    if assign.kind() != "assignment_expression" || !has(assign, "=") {
        return None;
    }
    let dst = peel(assign.child_by_field_name("left")?);
    if dst.kind() != "subscript_expression"
        || b.value(dst.child_by_field_name("argument")?) != buf
        || text(peel(dst.child_by_field_name("index")?), b.bytes) != "0"
    {
        return None;
    }
    let mut src = peel(assign.child_by_field_name("right")?);
    if src.kind() == "cast_expression"
        && matches!(
            text(src.child_by_field_name("type")?, b.bytes),
            "char" | "unsigned char" | "signed char"
        )
    {
        src = peel(src.child_by_field_name("value")?);
    }
    match src.kind() {
        "number_literal" | "char_literal" => Some(()),
        "identifier"
            if matches!(b.value(src), Value::Item(_)) || b.shape(b.value(src)).counter() =>
        {
            Some(())
        }
        "subscript_expression"
            if matches!(
                b.shape(b.value(src.child_by_field_name("argument")?)),
                Shape::Text | Shape::Bytes
            ) && matches!(b.value(src.child_by_field_name("index")?), Value::Item(_)) =>
        {
            Some(())
        }
        _ => None,
    }
}

pub(super) fn allocation<'t>(n: Node<'t>, b: &Bindings<'_>) -> Option<(Node<'t>, Value, Bound)> {
    let body = n.child_by_field_name("body")?;
    if body.kind() != "compound_statement" {
        return None;
    }
    let mut statements = children(body);
    let decl = statements.next()?;
    let ty = decl.child_by_field_name("type")?;
    let init = decl.child_by_field_name("declarator")?;
    if decl.kind() != "declaration"
        || init.kind() != "init_declarator"
        || !children(decl).all(|n| n == ty || n == init)
        || init.child_by_field_name("declarator")?.kind() != "pointer_declarator"
    {
        return None;
    }
    let (name, shape) = declarator(decl, init, b.bytes)?;
    let buf = b.value(name);
    if !matches!(shape, Shape::Text | Shape::Bytes) || !matches!(buf, Value::Local(_)) {
        return None;
    }
    let site = peel(init.child_by_field_name("value")?);
    let alloc = builtin(site, b)?;
    let values = args(alloc.args)?;
    let size = match (alloc.leaf, values.as_slice()) {
        ("malloc", [size]) => *size,
        ("calloc", [size, one]) if text(*one, b.bytes) == "1" => *size,
        _ => return None,
    };
    let bytes = width(size, b)?;
    failure_exit(statements.next()?, buf, b)?;
    let mut use_site = statements.next()?;
    if let Some(fill) = builtin(expression(use_site)?, b) {
        let values = args(fill.args)?;
        let [dst, zero, count] = values.as_slice() else {
            return None;
        };
        if fill.leaf != "memset"
            || b.value(*dst) != buf
            || text(*zero, b.bytes) != "0"
            || width(*count, b)? != bytes
        {
            return None;
        }
        use_site = statements.next()?;
    }
    store(use_site, buf, b)?;
    let release = builtin(expression(statements.next()?)?, b)?;
    (release.leaf == "free" && b.value(only(release.args)?) == buf && statements.next().is_none())
        .then_some((site, buf, bytes))
}
