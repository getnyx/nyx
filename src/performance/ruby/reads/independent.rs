//! Only a straight-line file read or a helper forwarding that read may
//! suggest overlapping work. Keep results in the original iteration order.
use super::*;

pub(super) fn check(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    op: &Operation,
    facts: &FunctionFacts,
) -> bool {
    if op.conditional {
        return false;
    }
    let Some(statements) = function.child_by_field_name("body") else {
        return false;
    };
    let Some(i) = op.repeated_by else {
        return only(statements).and_then(returned) == Some(node);
    };
    let region = &facts.loops[usize::from(i)];
    region.parent.is_none()
        && !region.early_exit
        && !region.conditional
        && !facts.mutated.contains(&region.input)
        && driver(statements, node, bytes, bindings, region).is_some()
}

fn returned(stmt: Node<'_>) -> Option<Node<'_>> {
    if stmt.kind() == "return" {
        only(only(stmt)?)
    } else {
        Some(stmt)
    }
}

fn assigned(stmt: Node<'_>) -> Option<Node<'_>> {
    let var = stmt.child_by_field_name("left")?;
    (stmt.kind() == "assignment" && var.kind() == "identifier")
        .then_some(stmt.child_by_field_name("right")?)
}

fn driver(
    statements: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    region: &LoopFact,
) -> Option<()> {
    let mut outer = children(statements);
    let first = outer.next()?;
    let (out, clause) = if let Some(init) = assigned(first) {
        let clause = outer.next()?;
        let result = returned(outer.next()?)?;
        if init.kind() != "array"
            || children(init).next().is_some()
            || bindings.initializer(result) != Some(init)
        {
            return None;
        }
        (Some(init), clause)
    } else {
        (None, returned(first)?)
    };
    if outer.next().is_some() || Span::from(clause) != region.span {
        return None;
    }
    let mut inner = children(body(clause)?);
    let first = inner.next()?;
    let (action, stored) = if let Some(second) = inner.next() {
        // Allow a local binding for the path or the result.
        let rhs = assigned(first)?;
        if inner.next().is_some() {
            return None;
        }
        if rhs != node {
            api::input(rhs, bytes, bindings)?;
        }
        (second, rhs == node)
    } else {
        (first, false)
    };
    let Some(out) = out else {
        return (!stored && (action == node || assigned(action) == Some(node))).then_some(());
    };
    // The append must still name the same fresh array inside the block.
    let var = action.child_by_field_name("left")?;
    let value = action.child_by_field_name("right")?;
    (action.kind() == "binary"
        && has(action, "<<")
        && bindings.initializer(var) == Some(out)
        && if stored {
            bindings.initializer(value) == Some(node)
        } else {
            value == node
        })
    .then_some(())
}
