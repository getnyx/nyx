//! Proofs for operations whose built-in semantics are known. Never infer
//! Array from a method spelling alone (String also implements includes).
use super::*;

// Callback methods expose the receiver as their final argument. An
// unresolved callback, rest parameter or an ordinary function's arguments
// object could change the receiver through that alias.
pub(super) fn read_only(c: &Call<'_, '_>) -> bool {
    match c.leaf {
        "includes" | "indexOf" | "slice" | "at" | "join" | "lastIndexOf" | "concat" => true,
        "map" | "filter" | "forEach" | "some" | "every" | "find" | "findIndex" | "reduce" => {
            let Some(cb) = children(c.args)
                .next()
                .filter(|f| f.kind() == "arrow_function")
            else {
                return false;
            };
            let count = if c.leaf == "reduce" { 3 } else { 2 };
            cb.child_by_field_name("parameter").is_some()
                || cb.child_by_field_name("parameters").is_some_and(|params| {
                    params.named_child_count() <= count
                        && children(params).all(|n| bindings::formal(n).is_some())
                })
        }
        _ => false,
    }
}

fn sum(c: &Call<'_, '_>, bytes: &[u8]) -> bool {
    let mut args = children(c.args);
    let Some(callback) = args
        .next()
        .filter(|n| n.kind() == "arrow_function" && !has(*n, "async"))
    else {
        return false;
    };
    if args.next().is_none_or(|n| text(n, bytes) != "0") || args.next().is_some() {
        return false;
    }
    let Some(params) = callback.child_by_field_name("parameters") else {
        return false;
    };
    let mut names = children(params).map(|p| bindings::formal(p).map(|id| text(id, bytes)));
    let (Some(Some(a)), Some(Some(b)), None) = (names.next(), names.next(), names.next()) else {
        return false;
    };
    let Some(body) = callback.child_by_field_name("body").map(peel) else {
        return false;
    };
    a != b
        && !a.contains('\\')
        && !b.contains('\\')
        && body.kind() == "binary_expression"
        && body
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "+")
        && body
            .child_by_field_name("left")
            .is_some_and(|n| text(n, bytes) == a)
        && body
            .child_by_field_name("right")
            .is_some_and(|n| text(n, bytes) == b)
}

pub(super) fn has(n: Node<'_>, kind: &str) -> bool {
    n.children(&mut n.walk()).any(|n| n.kind() == kind)
}

fn read(n: Node<'_>, bytes: &[u8]) -> Option<()> {
    let use_site = n.parent()?;
    if use_site.child_by_field_name("object")? != n {
        return None;
    }
    match use_site.kind() {
        "member_expression"
            if text(use_site.child_by_field_name("property")?, bytes) == "length" => {}
        "subscript_expression"
            if matches!(
                use_site.child_by_field_name("index")?.kind(),
                "number" | "identifier"
            ) => {}
        _ => return None,
    }
    let p = use_site.parent()?;
    if p.child_by_field_name("left") == Some(use_site)
        && matches!(
            p.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        )
        || matches!(
            p.kind(),
            "update_expression" | "unary_expression" | "call_expression" | "new_expression"
        )
    {
        return None;
    }
    Some(())
}

pub(super) fn operation(
    n: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<(OperationKind, Value)> {
    let (kind, source) = if n.kind() == "array" {
        let spread = children(n).next()?;
        if spread.kind() != "spread_element" || n.named_child_count() != 1 || n.child_count() != 3 {
            return None;
        }
        read(n, bytes)?;
        (OperationKind::Copy, children(spread).next()?)
    } else {
        let c = call(n, bytes)?;
        let receiver = c.receiver?;
        if c.args.kind() != "arguments"
            || has(c.function, "optional_chain")
            || has(n, "optional_chain")
        {
            return None;
        }
        let mut args = children(c.args);
        let kind = match c.leaf {
            "includes" | "indexOf"
                if args.next()?.kind() != "spread_element" && args.next().is_none() =>
            {
                OperationKind::LinearScan
            }
            "slice" if args.next().is_none() => {
                read(n, bytes)?;
                OperationKind::Copy
            }
            "reduce" if sum(&c, bytes) => OperationKind::Compute,
            _ => return None,
        };
        (kind, receiver)
    };
    bindings
        .array(source, kind == OperationKind::Compute)
        .then(|| (kind, bindings.value(source)))
}

// The only statement replaces the immediately preceding fresh local. There
// is no intermediate reference to preserve, nor any independent append.
pub(super) fn growth<'t>(loop_node: Node<'t>, bytes: &[u8]) -> Option<(Node<'t>, Value, u64)> {
    if loop_node.kind() != "for_in_statement"
        || loop_node.child_by_field_name("operator")?.kind() != "of"
        || loop_node.child_by_field_name("kind")?.kind() != "const"
    {
        return None;
    }
    let decl = loop_node.prev_named_sibling()?;
    if decl.kind() != "lexical_declaration"
        || decl.child_by_field_name("kind")?.kind() != "let"
        || children(decl).count() != 1
    {
        return None;
    }
    let var = children(decl).next()?;
    let name = text(var.child_by_field_name("name")?, bytes);
    let item = loop_node.child_by_field_name("left")?;
    let source = loop_node.child_by_field_name("right")?;
    if item.kind() != "identifier"
        || source.kind() != "identifier"
        || [text(item, bytes), text(source, bytes)].contains(&name)
        || var.child_by_field_name("name")?.kind() != "identifier"
        || text(var.child_by_field_name("value")?, bytes) != "[]"
    {
        return None;
    }
    let mut stmt = loop_node.child_by_field_name("body")?;
    if stmt.kind() == "statement_block" && children(stmt).count() == 1 {
        stmt = children(stmt).next()?;
    }
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let assign = children(stmt).next()?;
    if assign.kind() != "assignment_expression"
        || text(assign.child_by_field_name("left")?, bytes) != name
    {
        return None;
    }
    let rhs = peel(assign.child_by_field_name("right")?);
    let additions = if rhs.kind() == "array" {
        let mut parts = children(rhs);
        let head = parts.next()?;
        if head.kind() != "spread_element"
            || text(children(head).next()?, bytes) != name
            || rhs.child_count() != rhs.named_child_count() * 2 + 1
        {
            return None;
        }
        parts.collect::<Vec<_>>()
    } else {
        let c = call(rhs, bytes)?;
        if c.leaf != "concat" || text(c.receiver?, bytes) != name || c.args.named_child_count() != 1
        {
            return None;
        }
        let array = children(c.args).next()?;
        if array.kind() != "array" || array.child_count() != array.named_child_count() * 2 + 1 {
            return None;
        }
        children(array).collect()
    };
    if additions.is_empty()
        || additions.len() > MAX_ARGUMENTS
        || additions.iter().any(|n| {
            !matches!(n.kind(), "number" | "string" | "true" | "false" | "null")
                && text(*n, bytes) != text(item, bytes)
        })
    {
        return None;
    }
    Some((
        rhs,
        Value::Local(var.start_byte() as u32),
        additions.len() as u64,
    ))
}

// Logical initialization and explicit cache misses do not prove repeated
// execution, even when the containing statement reaches the loop header.
pub(super) fn cached(n: Node<'_>, bytes: &[u8], region: Span) -> bool {
    let mut assigned = None;
    for p in std::iter::successors(n.parent(), Node::parent)
        .take_while(|p| p.start_byte() > region.start as usize)
    {
        match p.kind() {
            "augmented_assignment_expression" | "binary_expression"
                if p.child_by_field_name("right")
                    .is_some_and(|rhs| rhs.start_byte() <= n.start_byte())
                    && p.child_by_field_name("operator").is_some_and(|op| {
                        matches!(op.kind(), "??=" | "||=" | "&&=" | "??" | "||")
                    }) =>
            {
                return true;
            }
            "assignment_expression" => {
                assigned = p.child_by_field_name("left").map(|n| text(n, bytes))
            }
            "if_statement" | "ternary_expression" => {
                if let Some(test) = p.child_by_field_name("condition")
                    && !(test.start_byte() <= n.start_byte() && n.end_byte() <= test.end_byte())
                    && (reads::cache_test(p, bytes)
                        || assigned.is_some_and(|name| {
                            text(test, bytes)
                                .split(|c: char| !c.is_alphanumeric() && c != '_')
                                .any(|part| part == name)
                        }))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}
