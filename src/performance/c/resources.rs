//! Count creation attempts and scans of the destination prefix. Neither
//! successful thread starts nor the lengths of string items are known.
use super::bindings::{Shape, declarator};
use super::*;

fn previous(n: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(n.prev_named_sibling(), Node::prev_named_sibling).find(|p| !p.is_extra())
}

// Accept a separately declared induction variable. A guard or prior call
// can control the batch size or retain the destination.
fn plain_prefix(n: Node<'_>) -> bool {
    std::iter::successors(previous(n), |p| previous(*p)).all(|p| {
        p.kind() == "declaration"
            && p.children_by_field_name("declarator", &mut p.walk())
                .all(|d| d.kind() == "identifier")
    })
}

fn writable(at: Node<'_>, ty: &str, b: &Bindings<'_>) -> Option<()> {
    let (p, depth) = parameter(at, b)?;
    (depth == 1
        && text(p.child_by_field_name("type")?, b.bytes) == ty
        && !children(p).any(|q| q.kind() == "type_qualifier"))
    .then_some(())
}

fn indexed<'t>(node: Node<'t>, b: &Bindings<'_>, index: u16) -> Option<Node<'t>> {
    if node.kind() != "subscript_expression"
        || b.value(node.child_by_field_name("index")?) != Value::Item(index)
    {
        return None;
    }
    let base = peel(node.child_by_field_name("argument")?);
    (base.kind() == "identifier").then_some(base)
}

fn address(n: Node<'_>) -> Option<Node<'_>> {
    (n.kind() == "pointer_expression" && has(n, "&"))
        .then(|| n.child_by_field_name("argument").map(peel))?
}

fn launch(n: Node<'_>, args: &[Node<'_>], b: &Bindings<'_>, index: u16) -> Option<Value> {
    let [slot, attr, worker, context] = args else {
        return None;
    };
    if !plain_prefix(n)
        || !matches!(text(*attr, b.bytes), "NULL" | "0")
        || !b.names.worker(*worker, b.bytes)
    {
        return None;
    }
    let test = peel(n.child_by_field_name("condition")?);
    let stop = peel(test.child_by_field_name("right")?);
    let limit = text(stop, b.bytes).to_ascii_lowercase();
    let name = n
        .parent()?
        .parent()?
        .child_by_field_name("declarator")?
        .child_by_field_name("declarator")?;
    let function = text(name, b.bytes).to_ascii_lowercase();
    if function.contains("pool")
        || !matches!(b.value(stop), Value::Param(_))
        || [
            "batch",
            "chunk",
            "limit",
            "pool",
            "max",
            "capacity",
            "window",
            "parallel",
            "thread",
            "worker",
            "concurren",
            "cpu",
            "core",
            "slot",
        ]
        .iter()
        .any(|word| limit.contains(word))
    {
        return None;
    }
    let handles = indexed(address(*slot)?, b, index)?;
    writable(handles, "pthread_t", b)?;
    let id = b.value(handles);
    if !matches!(text(*context, b.bytes), "NULL" | "0") {
        let (base, needed) = match context.kind() {
            "identifier" => (*context, 1),
            "subscript_expression" => (indexed(*context, b, index)?, 2),
            _ => (indexed(address(*context)?, b, index)?, 1),
        };
        if b.value(base) == id || parameter(base, b)?.1 < needed {
            return None;
        }
    }
    Some(id)
}

fn zero(n: Node<'_>, b: &Bindings<'_>) -> bool {
    matches!(text(peel(n), b.bytes), "0" | "'\\0'")
}

fn fresh_array(decl: Node<'_>, id: Value, b: &Bindings<'_>, initialized: bool) -> Option<()> {
    let ty = decl.child_by_field_name("type")?;
    let d = decl.child_by_field_name("declarator")?;
    if decl.kind() != "declaration" || !children(decl).all(|n| n == ty || n == d) {
        return None;
    }
    let (name, shape) = declarator(decl, d, b.bytes)?;
    if shape != Shape::Text || id != Value::Local(name.start_byte() as u32) {
        return None;
    }
    let array = if initialized {
        let init = peel(d.child_by_field_name("value")?);
        if text(init, b.bytes) != "\"\""
            && !(init.kind() == "initializer_list" && only(init).is_some_and(|v| zero(v, b)))
        {
            return None;
        }
        d.child_by_field_name("declarator")?
    } else {
        d
    };
    (array.kind() == "array_declarator" && array.child_by_field_name("size").is_some())
        .then_some(())
}

fn empty_destination(n: Node<'_>, out: Node<'_>, b: &Bindings<'_>) -> Option<Value> {
    let init = previous(n)?;
    let id = b.value(out);
    if init.kind() == "declaration" {
        fresh_array(init, id, b, true)?;
        return Some(id);
    }
    let assign = peel(only(init)?);
    if init.kind() != "expression_statement"
        || assign.kind() != "assignment_expression"
        || !has(assign, "=")
        || !zero(assign.child_by_field_name("right")?, b)
    {
        return None;
    }
    let lhs = peel(assign.child_by_field_name("left")?);
    if lhs.kind() != "subscript_expression"
        || patterns::number(lhs.child_by_field_name("index")?, b.bytes)? != 0
        || text(peel(lhs.child_by_field_name("argument")?), b.bytes) != text(out, b.bytes)
    {
        return None;
    }
    match id {
        Value::Param(_) if plain_prefix(init) => writable(out, "char", b)?,
        Value::Local(_) => fresh_array(previous(init)?, id, b, false)?,
        _ => return None,
    }
    Some(id)
}

fn width(src: Node<'_>, b: &Bindings<'_>, index: u16) -> Option<Bound> {
    if src.kind() == "string_literal" {
        let literal = text(src, b.bytes).strip_prefix('"')?.strip_suffix('"')?;
        return (!literal.is_empty()
            && literal.is_ascii()
            && !literal.contains(['\\', '\r', '\n', '\0']))
        .then_some(Bound::Fixed(literal.len() as u64));
    }
    let rows = indexed(src, b, index)?;
    let (param, depth) = parameter(rows, b)?;
    (depth == 2 && text(param.child_by_field_name("type")?, b.bytes) == "char")
        .then_some(Bound::Unknown)
}

pub(super) fn resource<'t>(
    n: Node<'t>,
    b: &Bindings<'_>,
    index: u16,
) -> Option<(Node<'t>, OperationKind, Value, Bound)> {
    if !b.complete || n.parent()?.parent()?.kind() != "function_definition" {
        return None;
    }
    let mut stmt = n.child_by_field_name("body")?;
    if stmt.kind() == "compound_statement" {
        stmt = only(stmt)?;
    }
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let site = peel(only(stmt)?);
    let call = builtin(site, b)?;
    let values = args(call.args)?;
    match (call.leaf, values.as_slice()) {
        ("pthread_create", _) => Some((
            site,
            OperationKind::Launch,
            launch(n, &values, b, index)?,
            Bound::Fixed(1),
        )),
        ("strcat", [out, src]) if out.kind() == "identifier" => Some((
            site,
            OperationKind::Rebuild,
            empty_destination(n, *out, b)?,
            width(*src, b, index)?,
        )),
        _ => None,
    }
}
