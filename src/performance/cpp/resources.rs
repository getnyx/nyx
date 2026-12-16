//! The launch loop fills a fresh thread vector. A separate loop joins
//! those threads only after the final launch attempt.
use super::*;

fn body(node: Node<'_>) -> Option<Node<'_>> {
    let mut stmt = node.child_by_field_name("body")?;
    if stmt.kind() == "compound_statement" {
        stmt = only(stmt)?;
    }
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let site = peel(only(stmt)?);
    (site.kind() == "call_expression").then_some(site)
}

fn joins(n: Node<'_>, jobs: Value, b: &Bindings<'_>) -> Option<()> {
    if n.kind() != "for_range_loop"
        || has(n, ";")
        || b.value(n.child_by_field_name("right")?) != jobs
        || !matches!(
            text(n.child_by_field_name("type")?, b.bytes),
            "auto" | "std::thread"
        )
        || children(n).any(|part| part.kind() == "type_qualifier")
    {
        return None;
    }
    let d = n.child_by_field_name("declarator")?;
    let item = only(d)?;
    let join = call(body(n)?, b.bytes)?;
    let target = peel(join.receiver?);
    (d.kind() == "reference_declarator"
        && has(d, "&")
        && item.kind() == "identifier"
        && target.kind() == "identifier"
        && text(target, b.bytes) == text(item, b.bytes)
        && has(join.function, ".")
        && join.leaf == "join"
        && children(join.args).next().is_none())
    .then_some(())
}

// Avoid treating an apparent worker-pool size as an unbounded input.
fn limited(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(name.as_str(), "core" | "cores")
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
            "slot",
        ]
        .iter()
        .any(|word| name.contains(word))
}

pub(super) fn launch<'t>(n: Node<'t>, b: &Bindings<'_>, index: u16) -> Option<(Node<'t>, Value)> {
    if n.kind() != "for_range_loop" {
        return None;
    }
    let range = peel(n.child_by_field_name("right")?);
    let container = b.value(range);
    if !matches!(container, Value::Param(_))
        || b.shape(container) != Shape::VectorInt
        || limited(text(range, b.bytes))
    {
        return None;
    }
    let block = n.parent()?;
    let function = block.parent()?;
    if function.kind() != "function_definition"
        || text(
            bindings::name(function.child_by_field_name("declarator")?)?,
            b.bytes,
        )
        .to_ascii_lowercase()
        .contains("pool")
    {
        return None;
    }
    let mut statements = children(block);
    let decl = statements.next()?;
    if decl.kind() != "declaration" || statements.next()? != n {
        return None;
    }
    let join = statements.next()?;
    if statements.next().is_some() || children(decl).count() != 2 {
        return None;
    }
    let name = decl.child_by_field_name("declarator")?;
    if name.kind() != "identifier" || b.declared(name)? != Shape::Threads {
        return None;
    }
    let jobs = Value::Local(name.start_byte() as u32);
    joins(join, jobs, b)?;
    let site = body(n)?;
    let insert = call(site, b.bytes)?;
    if !has(insert.function, ".") || b.value(insert.receiver?) != jobs {
        return None;
    }
    let values = args(insert.args)?;
    let (worker, item) = match (insert.leaf, values.as_slice()) {
        ("emplace_back", [worker, item]) => (*worker, *item),
        ("push_back", [thread]) => {
            let constructor = call(*thread, b.bytes)?;
            if text(constructor.function, b.bytes) != "std::thread" {
                return None;
            }
            let [worker, item]: [Node<'_>; 2] = args(constructor.args)?.try_into().ok()?;
            (worker, item)
        }
        _ => return None,
    };
    (b.names.worker(worker, b.bytes) && b.value(item) == Value::Item(index)).then_some((site, jobs))
}
