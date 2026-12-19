//! Require a straight-line driver and forwarding functions. A result may
//! be discarded or appended to a fresh local array in input order.
use super::*;

pub(super) fn check(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    op: &Operation,
    facts: &FunctionFacts,
) -> bool {
    let Some(values) = call(node, bytes).and_then(|site| args(site.args)) else {
        return false;
    };
    if op.conditional
        || values
            .into_iter()
            .any(|arg| api::input(arg, bytes, bindings, Some(node)).is_none())
    {
        return false;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    if let Some(i) = op.repeated_by {
        let region = &facts.loops[usize::from(i)];
        return region.parent.is_none()
            && !region.early_exit
            && !region.conditional
            && matches!(region.input, Value::Param(_))
            && !facts.mutated.contains(&region.input)
            && driver(body, node, bytes, bindings, region).is_some();
    }
    only(body).is_some_and(|stmt| {
        matches!(stmt.kind(), "return_statement" | "expression_statement")
            && only(stmt).map(peel) == Some(node)
    })
}

fn assignment(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let expr = peel(only(stmt)?);
    if stmt.kind() != "expression_statement" || expr.kind() != "assignment_expression" {
        return None;
    }
    Some((
        expr.child_by_field_name("left")?,
        peel(expr.child_by_field_name("right")?),
    ))
}

fn local<'a>(
    var: Node<'_>,
    bytes: &'a [u8],
    bindings: &Bindings<'_>,
    writes: u32,
) -> Option<&'a str> {
    let name = text(var, bytes);
    (bindings.local_writes(var, writes) && name != "$GLOBALS" && !name.starts_with("$_"))
        .then_some(name)
}

fn driver(
    body: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    region: &LoopFact,
) -> Option<()> {
    let mut outer = children(body);
    let first = outer.next()?;
    let (out, clause) = if Span::from(first) == region.span {
        (None, first)
    } else {
        let (var, init) = assignment(first)?;
        // The initializer and append are the only writes to the result.
        let name = local(var, bytes, bindings, 2)?;
        if init.kind() != "array_creation_expression" || children(init).next().is_some() {
            return None;
        }
        let clause = outer.next()?;
        let tail = outer.next()?;
        if tail.kind() != "return_statement" || text(peel(only(tail)?), bytes) != name {
            return None;
        }
        (Some(name), clause)
    };
    if outer.next().is_some() || Span::from(clause) != region.span {
        return None;
    }
    let mut cursor = clause.walk();
    let mut bodies = clause.children_by_field_name("body", &mut cursor);
    let inner = bodies.next()?;
    if bodies.next().is_some() {
        return None;
    }
    let (result, action) = if let Some(stmt) = single(inner) {
        (None, stmt)
    } else {
        let mut stmts = children(inner);
        let (var, init) = assignment(stmts.next()?)?;
        let name = local(var, bytes, bindings, 1)?;
        let action = stmts.next()?;
        if stmts.next().is_some() {
            return None;
        }
        if init == node {
            (Some(name), action)
        } else {
            // A simple path alias may precede the actual read.
            api::input(init, bytes, bindings, Some(node))?;
            (None, action)
        }
    };
    let Some(out) = out else {
        return (result.is_none()
            && action.kind() == "expression_statement"
            && (only(action).map(peel) == Some(node)
                || assignment(action).is_some_and(|(var, value)| {
                    value == node && local(var, bytes, bindings, 1).is_some()
                })))
        .then_some(());
    };
    let (append, value) = assignment(action)?;
    if append.kind() != "subscript_expression" || text(only(append)?, bytes) != out {
        return None;
    }
    match result {
        Some(name) => (text(value, bytes) == name).then_some(()),
        None => (value == node).then_some(()),
    }
}
