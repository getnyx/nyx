use super::*;

pub(super) fn body(n: Node<'_>) -> Option<Node<'_>> {
    n.child_by_field_name("block")
        .unwrap_or(n)
        .child_by_field_name("body")
}

pub(super) fn driver(n: Node<'_>, b: &Bindings<'_>) -> Option<Value> {
    let src = if n.kind() == "for" {
        only(n.child_by_field_name("value")?)?
    } else {
        let name = method(n, b.bytes)?;
        if !matches!(
            name,
            "each" | "map" | "collect" | "select" | "reject" | "each_with_index" | "filter_map"
        ) || !b.names.builtin(name)
            || !empty_args(n)
        {
            return None;
        }
        let block = n.child_by_field_name("block")?;
        if let Some(params) = block.child_by_field_name("parameters")
            && (has(params, ";")
                || params.named_child_count() > if name == "each_with_index" { 2 } else { 1 })
        {
            return None;
        }
        n.child_by_field_name("receiver")?
    };
    let id = b.value(src);
    matches!(id, Value::Param(_)).then_some(id)
}

fn probe(n: Node<'_>, b: &Bindings<'_>) -> Option<()> {
    let block = n.child_by_field_name("block")?;
    let param = only(block.child_by_field_name("parameters")?)?;
    let test = only(block.child_by_field_name("body")?)?;
    let left = test.child_by_field_name("left")?;
    let right = test.child_by_field_name("right")?;
    if test.kind() != "binary"
        || !has(test, "==")
        || text(left, b.bytes) != text(param, b.bytes)
        || text(right, b.bytes) == text(param, b.bytes)
    {
        return None;
    }
    matches!(b.value(right), Value::Param(_) | Value::Item(_)).then_some(())
}

fn read(n: Node<'_>, b: &Bindings<'_>) -> Option<()> {
    let p = n.parent()?;
    if p.kind() == "element_reference"
        && p.child_by_field_name("object") == Some(n)
        && children(p).count() == 2
        && !matches!(children(p).nth(1)?.kind(), "range" | "splat_argument")
    {
        let outer = p.parent()?;
        return (outer.child_by_field_name("left") != Some(p)
            && outer.child_by_field_name("receiver") != Some(p))
        .then_some(());
    }
    (matches!(
        method(p, b.bytes),
        Some("first" | "last" | "length" | "size" | "empty?")
    ) && empty_args(p)
        && p.child_by_field_name("receiver") == Some(n)
        && p.child_by_field_name("block").is_none())
    .then_some(())
}

pub(super) fn operation(n: Node<'_>, b: &Bindings<'_>) -> Option<(OperationKind, Value)> {
    let name = method(n, b.bytes)?;
    if !b.names.builtin(name) {
        return None;
    }
    let id = b.array(n.child_by_field_name("receiver")?)?;
    let kind = match name {
        "any?" if empty_args(n) => {
            probe(n, b)?;
            OperationKind::LinearScan
        }
        _ if n.child_by_field_name("block").is_some() => return None,
        "include?" | "index" | "find_index" | "rindex" => {
            let [arg] = args(n.child_by_field_name("arguments")?)?[..] else {
                return None;
            };
            if !matches!(
                arg.kind(),
                "identifier"
                    | "integer"
                    | "string"
                    | "simple_symbol"
                    | "element_reference"
                    | "nil"
                    | "true"
                    | "false"
            ) {
                return None;
            }
            OperationKind::LinearScan
        }
        "min" | "max" | "sum" if empty_args(n) => OperationKind::Compute,
        "reverse" | "rotate" if empty_args(n) => {
            read(n, b)?;
            OperationKind::Copy
        }
        _ => return None,
    };
    Some((kind, id))
}

// Require a fresh, unobserved accumulator, one append and an explicit
// returned value. A snapshot of an earlier prefix must never be mutated.
pub(super) fn growth<'t>(n: Node<'t>, b: &Bindings<'_>, i: u16) -> Option<(Node<'t>, Value, u64)> {
    let scope = n.parent()?;
    if scope.kind() != "body_statement"
        || !matches!(scope.parent()?.kind(), "method" | "singleton_method")
    {
        return None;
    }
    let mut seq = children(scope);
    let init = seq.next()?;
    if init.kind() != "assignment" || seq.next()? != n {
        return None;
    }
    let mut result = seq.next()?;
    if result.kind() == "return" {
        result = only(only(result)?)?;
    }
    let lhs = init.child_by_field_name("left")?;
    let start = init.child_by_field_name("right")?;
    if seq.next().is_some()
        || start.kind() != "array"
        || children(start).next().is_some()
        || lhs.kind() != "identifier"
        || result.kind() != "identifier"
    {
        return None;
    }
    let var = text(lhs, b.bytes);
    let site = only(body(n)?)?;
    if text(result, b.bytes) != var
        || text(site.child_by_field_name("left")?, b.bytes) != var
        || n.child_by_field_name("pattern")
            .is_some_and(|p| text(p, b.bytes) == var)
        || n.child_by_field_name("block")
            .and_then(|v| v.child_by_field_name("parameters"))
            .is_some_and(|p| children(p).any(|v| text(v, b.bytes) == var))
        || children(scope.parent()?.child_by_field_name("parameters")?)
            .any(|v| text(v, b.bytes) == var)
    {
        return None;
    }
    let rhs = site.child_by_field_name("right")?;
    let chunk = match site.kind() {
        "operator_assignment" if has(site, "+=") => rhs,
        "assignment"
            if rhs.kind() == "binary"
                && has(rhs, "+")
                && text(rhs.child_by_field_name("left")?, b.bytes) == var =>
        {
            rhs.child_by_field_name("right")?
        }
        _ => return None,
    };
    if chunk.kind() != "array"
        || chunk.named_child_count() > MAX_ARGUMENTS
        || !children(chunk).all(|v| {
            matches!(
                v.kind(),
                "integer" | "nil" | "true" | "false" | "simple_symbol"
            ) || b.value(v) == Value::Item(i)
        })
    {
        return None;
    }
    let width = children(chunk).count();
    (width > 0).then_some((site, Value::Local(start.start_byte() as u32), width as u64))
}

pub(super) fn launch<'t>(n: Node<'t>, b: &Bindings<'_>) -> Option<Node<'t>> {
    if n.kind() == "call"
        && !matches!(
            method(n, b.bytes),
            Some("each" | "map" | "collect" | "each_with_index")
        )
    {
        return None;
    }
    let action = only(body(n)?)?;
    let call = if action.kind() == "binary" && has(action, "<<") {
        let out = action.child_by_field_name("left")?;
        let init = b.initializer(out)?;
        if init.kind() != "array" || children(init).next().is_some() {
            return None;
        }
        action.child_by_field_name("right")?
    } else {
        action
    };
    if !matches!(method(call, b.bytes), Some("new" | "start" | "fork"))
        || !b.names.builtin("Thread")
        || !matches!(
            text(call.child_by_field_name("receiver")?, b.bytes),
            "Thread" | "::Thread"
        )
        || call
            .child_by_field_name("block")?
            .child_by_field_name("body")
            .is_none()
    {
        return None;
    }
    if let Some(list) = call.child_by_field_name("arguments")
        && args(list)?
            .iter()
            .any(|v| !matches!(v.kind(), "identifier" | "integer" | "simple_symbol"))
    {
        return None;
    }
    let mut pending = vec![call];
    while let Some(v) = pending.pop() {
        if v.kind() == "identifier"
            && matches!(
                text(v, b.bytes),
                "wait"
                    | "join"
                    | "value"
                    | "push"
                    | "pop"
                    | "acquire"
                    | "synchronize"
                    | "sleep"
                    | "throttle"
                    | "limit"
                    | "kill"
                    | "exit"
            )
        {
            return None;
        }
        pending.extend(children(v));
    }
    Some(call)
}
