//! Recognize standard operations by import identity, argument shape and type.
use super::*;

pub(super) fn operation(
    n: Node<'_>,
    bytes: &[u8],
    b: &Bindings<'_>,
) -> Option<(OperationKind, Value, Bound)> {
    let c = call(n, bytes)?;
    let mut args = children(c.args);
    let first = peel(args.next()?);
    let id = b.value(first);
    let ty = b.shape(id);
    let package = b.package(&c)?;
    let kind = match (package, c.leaf) {
        ("slices", "Contains" | "Index")
            if matches!(
                ty,
                Shape::Slice {
                    searchable: true,
                    ..
                }
            ) && args.next()?.kind() != "variadic_argument"
                && args.next().is_none() =>
        {
            OperationKind::LinearScan
        }
        ("strings" | "bytes", "IndexByte")
            if matches!(
                (package, ty),
                ("strings", Shape::Text) | ("bytes", Shape::Slice { bytes: true, .. })
            ) && args.next()?.kind() != "variadic_argument"
                && args.next().is_none() =>
        {
            OperationKind::LinearScan
        }
        ("slices", "Min" | "Max")
            if matches!(
                ty,
                Shape::Slice {
                    searchable: true,
                    ..
                }
            ) && args.next().is_none() =>
        {
            OperationKind::Compute
        }
        ("slices" | "bytes", "Clone")
            if matches!(ty, Shape::Slice { .. })
                && args.next().is_none()
                && read_only(n, bytes, b) =>
        {
            OperationKind::Copy
        }
        ("regexp", "MatchString" | "Match" | "MustCompile" | "MustCompilePOSIX")
            if matches!(
                first.kind(),
                "raw_string_literal" | "interpreted_string_literal"
            ) =>
        {
            if c.leaf.starts_with("MustCompile") {
                // Do not share a Regexp that can escape or be modified.
                let parent = n.parent()?;
                let consumer = call(parent.parent()?, bytes)?;
                if args.next().is_some()
                    || consumer.receiver != Some(n)
                    || !matches!(
                        consumer.leaf,
                        "Match"
                            | "MatchString"
                            | "Find"
                            | "FindString"
                            | "ReplaceAllString"
                            | "Split"
                    )
                {
                    return None;
                }
            } else if args.next().is_none() || args.next().is_some() {
                return None;
            }
            return Some((OperationKind::Compute, Value::Unknown, Bound::Fixed(1)));
        }
        _ => return None,
    };
    Some((kind, id, Bound::Length(id)))
}

fn read_only(n: Node<'_>, bytes: &[u8], b: &Bindings<'_>) -> bool {
    let Some(p) = n.parent() else { return false };
    if p.kind() == "argument_list"
        && let Some(c) = p.parent().and_then(|n| call(n, bytes))
    {
        return only(p) == Some(n) && b.builtin(&c, "len");
    }
    if p.kind() != "index_expression"
        || p.child_by_field_name("operand") != Some(n)
        || !p
            .child_by_field_name("index")
            .is_some_and(|index| matches!(index.kind(), "identifier" | "int_literal"))
    {
        return false;
    }
    // A copied element is read as a value. Do not advise sharing the
    // underlying array when a caller observes a pointer or uses a method.
    let Some(parent) = p.parent() else {
        return false;
    };
    match parent.kind() {
        "binary_expression" | "argument_list" => true,
        "expression_list" => parent.parent().is_some_and(|s| {
            matches!(s.kind(), "return_statement" | "short_var_declaration")
                || s.child_by_field_name("right") == Some(parent)
        }),
        _ => false,
    }
}

pub(super) fn range(loop_node: Node<'_>) -> Option<Node<'_>> {
    children(loop_node)
        .next()
        .filter(|n| n.kind() == "range_clause")
}

pub(super) fn body(loop_node: Node<'_>) -> Option<Node<'_>> {
    only(loop_node.child_by_field_name("body")?).and_then(only)
}

fn item(clause: Node<'_>) -> Option<Node<'_>> {
    if !has(clause, ":=") {
        return None;
    }
    let mut vars = children(clause.child_by_field_name("left")?);
    vars.next()?;
    vars.next().filter(|n| n.kind() == "identifier")
}

// Equivalent to a direct membership probe. A returning inner loop can
// terminate its driver, so only export that form from a standalone helper.
pub(super) fn probe(n: Node<'_>, bytes: &[u8], b: &Bindings<'_>, nested: bool) -> Option<Value> {
    let clause = range(n)?;
    let entry = item(clause)?;
    let id = b.value(clause.child_by_field_name("right")?);
    if !matches!(
        b.shape(id),
        Shape::Slice {
            searchable: true,
            ..
        }
    ) {
        return None;
    }
    let guard = body(n)?;
    if guard.kind() != "if_statement"
        || guard.child_by_field_name("initializer").is_some()
        || guard.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let test = peel(guard.child_by_field_name("condition")?);
    if test.kind() != "binary_expression" || !has(test, "==") {
        return None;
    }
    let left = peel(test.child_by_field_name("left")?);
    let right = peel(test.child_by_field_name("right")?);
    let is_item = |x| b.names.declaration(x, text(x, bytes)) == Some(entry);
    let target = match (is_item(left), is_item(right)) {
        (true, false) => right,
        (false, true) => left,
        _ => return None,
    };
    if b.names
        .declaration(target, text(target, bytes))
        .is_some_and(|binding| binding.parent() == entry.parent())
        || !matches!(
            target.kind(),
            "identifier" | "int_literal" | "interpreted_string_literal" | "rune_literal"
        )
    {
        return None;
    }
    let block = only(guard.child_by_field_name("consequence")?)?;
    let mut actions = children(block);
    let first = actions.next()?;
    if nested {
        let exit = if first.kind() == "inc_statement" && only(first)?.kind() == "identifier"
            || first.kind() == "assignment_statement"
                && has(first, "=")
                && only(first.child_by_field_name("left")?)?.kind() == "identifier"
                && only(first.child_by_field_name("right")?)?.kind() == "true"
        {
            actions.next()?
        } else {
            first
        };
        if exit.kind() != "break_statement"
            || children(exit).next().is_some()
            || actions.next().is_some()
        {
            return None;
        }
    } else {
        let tail = n.next_named_sibling()?;
        if first.kind() != "return_statement"
            || only(only(first)?)?.kind() != "true"
            || actions.next().is_some()
            || tail.kind() != "return_statement"
            || only(only(tail)?)?.kind() != "false"
            || n.prev_named_sibling().is_some()
            || tail.next_named_sibling().is_some()
        {
            return None;
        }
    }
    Some(id)
}

pub(super) fn growth<'t>(
    n: Node<'t>,
    bytes: &[u8],
    b: &Bindings<'_>,
) -> Option<(Node<'t>, Value, Bound)> {
    let clause = range(n)?;
    if has(clause, "=") {
        return None;
    }
    let source = clause.child_by_field_name("right")?;
    let decl = n.prev_named_sibling()?;
    let name = match decl.kind() {
        "short_var_declaration"
            if text(only(decl.child_by_field_name("right")?)?, bytes) == "\"\"" =>
        {
            only(decl.child_by_field_name("left")?)?
        }
        "var_declaration" => {
            let var = only(decl)?;
            if var.kind() != "var_spec"
                || var.named_child_count() != 2
                || text(var.child_by_field_name("type")?, bytes) != "string"
            {
                return None;
            }
            var.child_by_field_name("name")?
        }
        _ => return None,
    };
    let stmt = body(n)?;
    if stmt.kind() != "assignment_statement" {
        return None;
    }
    let lhs = only(stmt.child_by_field_name("left")?)?;
    if lhs.kind() != "identifier" || b.names.declaration(lhs, text(lhs, bytes)) != Some(name) {
        return None;
    }
    let rhs = peel(only(stmt.child_by_field_name("right")?)?);
    let added = if has(stmt, "+=") {
        rhs
    } else if has(stmt, "=")
        && rhs.kind() == "binary_expression"
        && has(rhs, "+")
        && text(rhs.child_by_field_name("left")?, bytes) == text(name, bytes)
    {
        rhs.child_by_field_name("right")?
    } else {
        return None;
    };
    let width = match added.kind() {
        "identifier"
            if matches!(b.shape(b.value(source)), Shape::Slice { strings: true, .. })
                && b.names.declaration(added, text(added, bytes)) == Some(item(clause)?) =>
        {
            Bound::Unknown
        }
        "interpreted_string_literal" | "raw_string_literal" => {
            let raw = text(added, bytes);
            if raw.len() <= 2 || raw.contains(['\\', '\r']) {
                return None;
            }
            Bound::Fixed((raw.len() - 2) as u64)
        }
        _ => return None,
    };
    Some((stmt, Value::Local(name.start_byte() as u32), width))
}

// Limit concurrency advice to a complete one-statement driver. A semaphore
// acquire, batch, wait or other coordination in the loop invalidates it.
pub(super) fn launch<'t>(n: Node<'t>, bytes: &[u8], b: &Bindings<'_>) -> Option<Node<'t>> {
    let clause = range(n)?;
    // A preceding guard can restrict the input length or return early.
    if std::iter::successors(n.prev_named_sibling(), Node::prev_named_sibling)
        .any(|s| matches!(s.kind(), "if_statement" | "expression_switch_statement"))
    {
        return None;
    }
    let src = clause.child_by_field_name("right")?;
    if !matches!(b.shape(b.value(src)), Shape::Slice { .. }) {
        return None;
    }
    let stmt = body(n)?;
    if stmt.kind() != "go_statement" {
        return None;
    }
    let target = only(stmt)?;
    let f = call(target, bytes)?;
    if f.function.kind() != "identifier" || matches!(f.leaf, "close" | "panic" | "recover") {
        return None;
    }
    let item = item(clause)?;
    let mut uses_item = false;
    for arg in children(f.args) {
        if !matches!(
            arg.kind(),
            "identifier" | "int_literal" | "interpreted_string_literal"
        ) {
            return None;
        }
        uses_item |= b.names.declaration(arg, text(arg, bytes)) == Some(item)
    }
    uses_item.then_some(stmt)
}

pub(super) fn builtin<'t>(
    node: Node<'t>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    name: &str,
) -> Option<Node<'t>> {
    let site = call(peel(node), bytes)?;
    bindings.builtin(&site, name).then_some(site.args)
}

pub(super) fn fresh_output<'t>(
    stmt: Node<'t>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    input: Value,
) -> Option<Node<'t>> {
    let target = match stmt.kind() {
        "var_declaration" => {
            let spec = only(stmt)?;
            if spec.kind() != "var_spec"
                || spec.child_by_field_name("type")?.kind() != "slice_type"
                || spec.child_by_field_name("value").is_some()
                || children(spec).count() != 2
            {
                return None;
            }
            spec.child_by_field_name("name")?
        }
        "short_var_declaration" => {
            let init = peel(only(stmt.child_by_field_name("right")?)?);
            if init.kind() == "composite_literal" {
                if init.child_by_field_name("type")?.kind() != "slice_type"
                    || children(init.child_by_field_name("body")?).next().is_some()
                {
                    return None;
                }
            } else {
                let mut args = children(builtin(init, bytes, bindings, "make")?);
                if args.next()?.kind() != "slice_type" || text(args.next()?, bytes) != "0" {
                    return None;
                }
                if let Some(capacity) = args.next()
                    && (bindings.value(only(builtin(capacity, bytes, bindings, "len")?)?) != input
                        || args.next().is_some())
                {
                    return None;
                }
            }
            only(stmt.child_by_field_name("left")?)?
        }
        _ => return None,
    };
    (target.kind() == "identifier").then_some(target)
}

// A filter can collect its matches in a separate local slice. Treat only
// this narrow form as a known mutation, leaving arbitrary calls (including
// shadowed append functions) as barriers to project-level reuse.
pub(super) fn collect_item(
    n: Node<'_>,
    bytes: &[u8],
    b: &Bindings<'_>,
    index: u16,
    input: Value,
) -> Option<Value> {
    let mut args = children(builtin(n, bytes, b, "append")?);
    let dst = args.next()?;
    let value = args.next()?;
    if dst.kind() != "identifier" || b.value(value) != Value::Item(index) || args.next().is_some() {
        return None;
    }
    let stmt = n.parent()?.parent()?;
    let name = text(dst, bytes);
    if stmt.kind() != "assignment_statement"
        || only(stmt.child_by_field_name("right")?)? != n
        || text(only(stmt.child_by_field_name("left")?)?, bytes) != name
    {
        return None;
    }
    let decl = b.names.declaration(dst, name)?;
    // The declaration must run immediately before this loop. Package state,
    // intervening assignments, alternate branches and other statements can
    // replace the output with a slice sharing storage with the search input.
    let driver =
        std::iter::successors(stmt.parent(), Node::parent).find(|p| p.kind() == "for_statement")?;
    let filter = body(driver)?;
    if filter.kind() != "if_statement"
        || filter.child_by_field_name("initializer").is_some()
        || filter.child_by_field_name("alternative").is_some()
        || only(only(filter.child_by_field_name("consequence")?)?)? != stmt
    {
        return None;
    }
    let output = fresh_output(driver.prev_named_sibling()?, bytes, b, input)?;
    (output == decl).then_some(Value::Local(decl.start_byte() as u32))
}
