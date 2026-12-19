//! Recognize PHP native operations with known array traversal semantics.
use super::*;

pub(super) fn boolean(n: Node<'_>, bytes: &[u8]) -> Option<bool> {
    let n = peel(n);
    match n.kind() {
        "boolean" => Some(text(n, bytes).eq_ignore_ascii_case("true")),
        "null" => Some(false),
        "integer" if matches!(text(n, bytes), "0" | "1") => Some(text(n, bytes) == "1"),
        _ => None,
    }
}

fn immediate_read(n: Node<'_>, b: &Bindings<'_>) -> Option<()> {
    let parent = n.parent()?;
    match parent.kind() {
        "argument" if only(parent)? == n => {
            let list = parent.parent()?;
            if !b.builtin(list.parent()?, "count") || args(list)?.as_slice() != [n] {
                return None;
            }
        }
        "subscript_expression" => {
            let mut parts = children(parent);
            if parts.next()? != n
                || !matches!(parts.next()?.kind(), "integer" | "variable_name" | "string")
            {
                return None;
            }
            let consumer = parent.parent()?;
            match consumer.kind() {
                "return_statement" | "binary_expression" => {}
                "assignment_expression" if consumer.child_by_field_name("right")? == parent => {}
                _ => return None,
            }
        }
        _ => return None,
    }
    Some(())
}

pub(super) fn operation(
    n: Node<'_>,
    b: &Bindings<'_>,
    bytes: &[u8],
) -> Option<(OperationKind, Value)> {
    let a = args(n.child_by_field_name("arguments")?)?;
    let (kind, subject) = match (b.name(n)?.as_str(), a.as_slice()) {
        ("in_array" | "array_search", [_, input, strict])
            if strict.kind() == "boolean" && boolean(*strict, bytes)? =>
        {
            (OperationKind::LinearScan, *input)
        }
        ("min" | "max" | "array_sum" | "array_product", [input]) => {
            (OperationKind::Compute, *input)
        }
        ("array_reverse", [input] | [input, _]) | ("array_keys", [input]) => {
            if a.len() == 2 && a[1].kind() != "boolean" {
                return None;
            }
            immediate_read(n, b)?;
            (OperationKind::Copy, *input)
        }
        _ => return None,
    };
    let id = b.value(subject);
    b.array(id).then_some((kind, id))
}

pub(super) fn driver(n: Node<'_>, b: &Bindings<'_>, bytes: &[u8]) -> Option<(Value, Bound)> {
    let input = if n.kind() == "foreach_statement" {
        let targets = bindings::targets(n)?;
        if targets.iter().any(|v| !b.local_writes(*v, 1)) {
            return None;
        }
        children(n).next()?
    } else {
        let init = n.child_by_field_name("initialize")?;
        let test = peel(n.child_by_field_name("condition")?);
        let advance = n.child_by_field_name("update")?;
        let index = init.child_by_field_name("left")?;
        if init.kind() != "assignment_expression"
            || !b.local_writes(index, 2)
            || b.exposed(index)
            || text(init.child_by_field_name("right")?, bytes) != "0"
            || test.kind() != "binary_expression"
            || !has(test, "<")
            || text(test.child_by_field_name("left")?, bytes) != text(index, bytes)
            || advance.kind() != "update_expression"
            || !has(advance, "++")
            || text(advance.child_by_field_name("argument")?, bytes) != text(index, bytes)
        {
            return None;
        }
        let size = peel(test.child_by_field_name("right")?);
        if size.kind() == "integer" {
            let raw = text(size, bytes);
            if raw.len() > 1 && raw.starts_with('0') {
                return None;
            }
            return Some((Value::Unknown, Bound::Fixed(raw.parse().ok()?)));
        }
        if !b.builtin(size, "count") {
            return None;
        }
        let a = args(size.child_by_field_name("arguments")?)?;
        let [input] = a.as_slice() else { return None };
        *input
    };
    let id = b.value(input);
    b.array(id).then_some((id, Bound::Length(id)))
}

pub(super) fn probe(n: Node<'_>, b: &Bindings<'_>, bytes: &[u8], nested: bool) -> Option<Value> {
    if n.kind() != "foreach_statement" {
        return None;
    }
    let (input, _) = driver(n, b, bytes)?;
    let item = *bindings::targets(n)?.last()?;
    let guard = single(n.child_by_field_name("body")?)?;
    if guard.kind() != "if_statement" || guard.child_by_field_name("alternative").is_some() {
        return None;
    }
    let test = peel(guard.child_by_field_name("condition")?);
    if !has(test, "===") {
        return None;
    }
    let (x, y) = (
        peel(test.child_by_field_name("left")?),
        peel(test.child_by_field_name("right")?),
    );
    let needle = if text(x, bytes) == text(item, bytes) {
        y
    } else if text(y, bytes) == text(item, bytes) {
        x
    } else {
        return None;
    };
    if !matches!(b.value(needle), Value::Item(_) | Value::Param(_)) {
        return None;
    }
    let branch = guard.child_by_field_name("body")?;
    if nested {
        if branch.kind() != "compound_statement" {
            return None;
        }
        let mut stmts = children(branch);
        let action = stmts.next()?;
        let exit = stmts.next()?;
        if action.kind() != "expression_statement"
            || exit.kind() != "break_statement"
            || only(exit).is_some()
            || stmts.next().is_some()
        {
            return None;
        }
        let expr = only(action)?;
        match expr.kind() {
            "update_expression" if has(expr, "++") && only(expr)?.kind() == "variable_name" => {}
            "assignment_expression"
                if expr.child_by_field_name("left")?.kind() == "variable_name"
                    && boolean(expr.child_by_field_name("right")?, bytes)? => {}
            _ => return None,
        }
    } else {
        let yes = single(branch)?;
        let no = n.next_named_sibling()?;
        if n.prev_named_sibling().is_some()
            || no.next_named_sibling().is_some()
            || !matches!(
                n.parent()?.parent()?.kind(),
                "function_definition" | "method_declaration"
            )
            || yes.kind() != "return_statement"
            || no.kind() != "return_statement"
            || !boolean(only(yes)?, bytes)?
            || boolean(only(no)?, bytes)?
        {
            return None;
        }
    }
    Some(input)
}

fn elements(chunk: Node<'_>, b: &Bindings<'_>, index: u16) -> Option<u64> {
    if chunk.kind() != "array_creation_expression" {
        return None;
    }
    let mut width = 0;
    for item in children(chunk) {
        let v = only(item)?;
        if item.kind() != "array_element_initializer"
            || (b.value(v) != Value::Item(index)
                && !matches!(
                    v.kind(),
                    "integer" | "float" | "boolean" | "string" | "null"
                ))
        {
            return None;
        }
        width += 1;
    }
    (width > 0).then_some(width)
}

// A fresh packed array and positional additions prove both key behavior
// and the number of elements the nth rebuild has to produce.
pub(super) fn growth<'t>(
    n: Node<'t>,
    b: &Bindings<'_>,
    bytes: &[u8],
    index: u16,
) -> Option<(Node<'t>, Value, u64)> {
    let before = n.prev_named_sibling()?;
    let stmt = single(n.child_by_field_name("body")?)?;
    if before.kind() != "expression_statement" || stmt.kind() != "expression_statement" {
        return None;
    }
    let (init, update) = (only(before)?, only(stmt)?);
    if init.kind() != "assignment_expression" || update.kind() != "assignment_expression" {
        return None;
    }
    let out = init.child_by_field_name("left")?;
    let start = init.child_by_field_name("right")?;
    if !b.local_writes(out, 2)
        || text(out, bytes).starts_with("$_")
        || text(out, bytes) == "$GLOBALS"
        || start.kind() != "array_creation_expression"
        || children(start).next().is_some()
        || text(update.child_by_field_name("left")?, bytes) != text(out, bytes)
    {
        return None;
    }
    let rhs = peel(update.child_by_field_name("right")?);
    let (first, width) = if b.builtin(rhs, "array_merge") {
        let a = args(rhs.child_by_field_name("arguments")?)?;
        let [first, chunk] = a.as_slice() else {
            return None;
        };
        (*first, elements(*chunk, b, index)?)
    } else if rhs.kind() == "array_creation_expression" {
        let mut items = children(rhs);
        let spread = only(items.next()?)?;
        if spread.kind() != "variadic_unpacking" {
            return None;
        }
        let next = only(items.next()?)?;
        if b.value(next) != Value::Item(index) || items.next().is_some() {
            return None;
        }
        (only(spread)?, 1)
    } else {
        return None;
    };
    (text(first, bytes) == text(out, bytes)).then_some((
        rhs,
        Value::Local(out.start_byte() as u32),
        width,
    ))
}
