//! Sequential waits need a stronger witness than an executed request. Match
//! the complete driver or forwarding body, including how results are stored.
use super::*;

pub(super) fn check(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    op: &Operation,
    facts: &FunctionFacts,
) -> bool {
    if op.conditional || !async_work::awaited(node) {
        return false;
    }
    if let Some(params) = function.child_by_field_name("parameters")
        && children(params).any(|p| {
            p.child_by_field_name("value").is_some()
                || p.child_by_field_name("type").is_some_and(|ty| {
                    text(ty, bytes)
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|name| {
                            name.ends_with("Permit")
                                || name.ends_with("Guard")
                                || name.ends_with("Transaction")
                                || name.ends_with("Iterator")
                                || name.ends_with("Iterable")
                        })
                })
        })
    {
        return false;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    if let Some(index) = op.repeated_by {
        let Some(region) = facts.loops.get(usize::from(index)) else {
            return false;
        };
        return op.enclosing_loop == Some(index)
            && region.parent.is_none()
            && !region.early_exit
            && !region.conditional
            && matches!(region.input, Value::Param(_))
            && region.bound == Bound::Length(region.input)
            && !facts.mutated.contains(&region.input)
            && driver(body, region, node, bytes).is_some();
    }
    let value = if body.kind() == "statement_block" {
        only(body)
            .filter(|s| matches!(s.kind(), "return_statement" | "expression_statement"))
            .and_then(only)
    } else {
        Some(body)
    };
    op.enclosing_loop.is_none()
        && value.is_some_and(|v| direct(v, node))
        && simple_arguments(node, bytes, [None, None])
}

fn direct(value: Node<'_>, node: Node<'_>) -> bool {
    let value = peel(value);
    value.kind() == "await_expression" && only(value).map(peel) == Some(node)
}

fn binding<'a, 't>(stmt: Node<'t>, bytes: &'a [u8]) -> Option<(&'a str, Node<'t>)> {
    if stmt.kind() != "lexical_declaration" {
        return None;
    }
    let declaration = only(stmt)?;
    let target = declaration.child_by_field_name("name")?;
    (target.kind() == "identifier").then_some((
        text(target, bytes),
        peel(declaration.child_by_field_name("value")?),
    ))
}

fn driver(body: Node<'_>, region: &LoopFact, node: Node<'_>, bytes: &[u8]) -> Option<()> {
    let mut outer = children(body);
    let first = outer.next()?;
    let (output, clause) = if let Some((name, init)) = binding(first, bytes) {
        if init.kind() != "array" || init.child_count() != 2 {
            return None;
        }
        let clause = outer.next()?;
        if let Some(tail) = outer.next()
            && (tail.kind() != "return_statement" || text(peel(only(tail)?), bytes) != name)
        {
            return None;
        }
        (Some(name), clause)
    } else {
        (None, first)
    };
    if outer.next().is_some()
        || Span::from(clause) != region.span
        || clause.kind() != "for_in_statement"
        || clause.child_by_field_name("operator")?.kind() != "of"
        || clause.child(1)?.kind() != "("
    {
        return None;
    }
    let left = clause.child_by_field_name("left")?;
    let right = peel(clause.child_by_field_name("right")?);
    let item = text(left, bytes);
    let input = text(right, bytes);
    if left.kind() != "identifier"
        || right.kind() != "identifier"
        || item == input
        || output == Some(item)
        || output == Some(input)
    {
        return None;
    }
    let block = clause.child_by_field_name("body")?;
    let mut statements = children(block);
    let mut action = if block.kind() == "statement_block" {
        statements.next()?
    } else {
        block
    };
    let mut temp = None;
    if let Some((name, value)) = binding(action, bytes) {
        if name == input || name == item || Some(name) == output || !direct(value, node) {
            return None;
        }
        temp = Some(name);
        if output.is_some() {
            action = statements.next()?;
        }
    }
    if block.kind() == "statement_block" && statements.next().is_some()
        || !simple_arguments(node, bytes, [output, temp])
    {
        return None;
    }
    if temp.is_some() && output.is_none() {
        return Some(());
    }
    if action.kind() != "expression_statement" {
        return None;
    }
    let value = peel(only(action)?);
    let Some(output) = output else {
        return direct(value, node).then_some(());
    };
    let append = call(value, bytes)?;
    let arg = peel(only(append.args)?);
    (append.leaf == "push"
        && text(append.receiver?, bytes) == output
        && temp.map_or_else(|| direct(arg, node), |name| text(arg, bytes) == name))
    .then_some(())
}

// No intervening calls, stateful options, or references to prior results.
fn simple_arguments(node: Node<'_>, bytes: &[u8], locals: [Option<&str>; 2]) -> bool {
    let Some(args) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut pending = vec![args];
    let mut remaining = 256;
    while let Some(part) = pending.pop() {
        if remaining <= pending.len() + part.named_child_count() {
            return false;
        }
        remaining -= 1;
        match part.kind() {
            "identifier" if !locals.contains(&Some(text(part, bytes))) => {}
            "binary_expression"
                if part
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "+") => {}
            "property_identifier"
                if !matches!(
                    text(part, bytes),
                    "headers" | "cookies" | "signal" | "credentials"
                ) => {}
            "pair"
                if part.child_by_field_name("key").is_some_and(|k| {
                    matches!(
                        text(k, bytes),
                        "method" | "encoding" | "flag" | "withFileTypes" | "bigint"
                    )
                }) => {}
            "arguments"
            | "object"
            | "member_expression"
            | "parenthesized_expression"
            | "string"
            | "string_fragment"
            | "escape_sequence"
            | "template_string"
            | "template_substitution"
            | "number"
            | "true"
            | "false"
            | "null" => {}
            _ => return false,
        }
        pending.extend(children(part));
    }
    true
}
