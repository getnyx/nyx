//! A sequential-read recommendation requires evidence for the entire driver
//! and every forwarding body. Only allow a discarded result or a fresh slice
//! filled in input order, with no intervening work or loop-carried inputs.
use super::*;

pub(super) fn check(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    op: &Operation,
    facts: &FunctionFacts,
) -> bool {
    if op.conditional || !simple(node, bytes, bindings) {
        return false;
    }
    let Some(body) = function.child_by_field_name("body").and_then(only) else {
        return false;
    };
    if let Some(i) = op.repeated_by {
        let region = &facts.loops[usize::from(i)];
        return region.parent.is_none()
            && !region.early_exit
            && !region.conditional
            && matches!(region.input, Value::Param(_))
            && region.bound == Bound::Length(region.input)
            && !facts.mutated.contains(&region.input)
            && driver(body, node, bytes, bindings, region).is_some();
    }
    only(body).is_some_and(|stmt| {
        if stmt.kind() == "return_statement" {
            only(stmt).and_then(only).map(peel) == Some(node)
        } else {
            discarded(stmt, node, bytes)
        }
    })
}

fn simple(node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    let Some(site) = call(node, bytes) else {
        return false;
    };
    // An arbitrary client can carry cookies or other shared session state.
    if site.receiver.is_some() && bindings.package(&site).is_none() {
        return false;
    }
    let mut pending = vec![site.args];
    for _ in 0..96 {
        let Some(part) = pending.pop() else {
            return true;
        };
        match part.kind() {
            "identifier" if matches!(bindings.value(part), Value::Param(_) | Value::Item(_)) => {}
            "binary_expression" if has(part, "+") => {}
            "argument_list"
            | "selector_expression"
            | "field_identifier"
            | "index_expression"
            | "parenthesized_expression"
            | "int_literal"
            | "true"
            | "false"
            | "nil" => {}
            "raw_string_literal" | "interpreted_string_literal" => continue,
            _ => return false,
        }
        pending.extend(children(part));
    }
    false
}

fn discarded(stmt: Node<'_>, node: Node<'_>, bytes: &[u8]) -> bool {
    match stmt.kind() {
        "expression_statement" => only(stmt).map(peel) == Some(node),
        "assignment_statement" => {
            stmt.child_by_field_name("right").and_then(only).map(peel) == Some(node)
                && stmt
                    .child_by_field_name("left")
                    .is_some_and(|lhs| children(lhs).all(|v| text(v, bytes) == "_"))
        }
        _ => false,
    }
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
    let (out, clause) = if first.kind() == "for_statement" {
        (None, first)
    } else {
        let name = text(
            patterns::fresh_output(first, bytes, bindings, region.input)?,
            bytes,
        );
        let clause = outer.next()?;
        let tail = outer.next()?;
        if tail.kind() != "return_statement" || text(peel(only(only(tail)?)?), bytes) != name {
            return None;
        }
        (Some(name), clause)
    };
    if outer.next().is_some() || Span::from(clause) != region.span {
        return None;
    }
    let (binding, input) = iteration(clause, bytes, bindings, region)?;
    if input.kind() != "identifier"
        || !has(binding, ":=")
        || children(binding.child_by_field_name("left")?).any(|v| Some(text(v, bytes)) == out)
    {
        return None;
    }
    let mut statements = children(only(clause.child_by_field_name("body")?)?);
    let read = statements.next()?;
    let Some(out) = out else {
        return (discarded(read, node, bytes) && statements.next().is_none()).then_some(());
    };
    if read.kind() != "short_var_declaration"
        || peel(only(read.child_by_field_name("right")?)?) != node
    {
        return None;
    }
    let mut lhs = children(read.child_by_field_name("left")?);
    let result = lhs.next()?;
    let name = text(result, bytes);
    if result.kind() != "identifier"
        || name == out
        || name == "_"
        || !lhs.all(|n| text(n, bytes) == "_")
    {
        return None;
    }
    let push = statements.next()?;
    if push.kind() != "assignment_statement"
        || statements.next().is_some()
        || text(only(push.child_by_field_name("left")?)?, bytes) != out
    {
        return None;
    }
    let rhs = only(push.child_by_field_name("right")?)?;
    let mut args = children(patterns::builtin(rhs, bytes, bindings, "append")?);
    (text(args.next()?, bytes) == out && text(args.next()?, bytes) == name && args.next().is_none())
        .then_some(())
}
