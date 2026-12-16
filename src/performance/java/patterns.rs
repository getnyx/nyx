//! Each witness identifies the operation that incurs the work. A match
//! against a user method by name alone is insufficient.
use super::*;

fn read_index(n: Node<'_>) -> bool {
    let Some(parent) = n.parent() else {
        return false;
    };
    if parent.kind() == "field_access" {
        return parent.child_by_field_name("object") == Some(n);
    }
    if parent.kind() != "array_access"
        || parent.child_by_field_name("array") != Some(n)
        || !parent
            .child_by_field_name("index")
            .is_some_and(|i| matches!(i.kind(), "decimal_integer_literal" | "identifier"))
    {
        return false;
    }
    let Some(use_site) = parent.parent() else {
        return false;
    };
    match use_site.kind() {
        "variable_declarator" | "return_statement" | "argument_list" | "binary_expression" => true,
        "assignment_expression" => use_site.child_by_field_name("right") == Some(parent),
        _ => false,
    }
}

pub(super) fn creation(n: Node<'_>, bytes: &[u8], b: &Bindings<'_>) -> Option<Value> {
    if !b.is_type(n.child_by_field_name("type")?, "java.util.ArrayList")
        || children(n).any(|x| x.kind() == "class_body")
    {
        return None;
    }
    let id = b.value(only(n.child_by_field_name("arguments")?)?);
    let consumer = call(n.parent()?, bytes)?;
    if !matches!(b.shape(id), Shape::List { .. }) || consumer.receiver != Some(n) {
        return None;
    }
    match consumer.leaf {
        "size" | "isEmpty" if children(consumer.args).next().is_none() => Some(id),
        "get"
            if matches!(
                only(consumer.args)?.kind(),
                "decimal_integer_literal" | "identifier"
            ) =>
        {
            Some(id)
        }
        _ => None,
    }
}

pub(super) fn operation(
    n: Node<'_>,
    bytes: &[u8],
    b: &Bindings<'_>,
) -> Option<(OperationKind, Value, Bound)> {
    let site = call(n, bytes)?;
    let object = site.receiver.map(peel)?;
    let subject = b.value(object);
    let count = children(site.args).count();
    let first = children(site.args).next().map(peel);
    let input = first.map(|n| b.value(n)).unwrap_or_default();
    let (kind, id) = match site.leaf {
        "contains" | "indexOf" | "lastIndexOf"
            if count == 1
                && matches!(
                    b.shape(subject),
                    Shape::List {
                        searchable: true,
                        ..
                    }
                ) =>
        {
            (OperationKind::LinearScan, subject)
        }
        "max" | "min"
            if count == 1
                && b.is_type(object, "java.util.Collections")
                && matches!(
                    b.shape(input),
                    Shape::List {
                        searchable: true,
                        ..
                    }
                ) =>
        {
            (OperationKind::Compute, input)
        }
        "sum" if count == 0 => {
            let stream = call(object, bytes)?;
            if stream.leaf != "stream" || !b.is_type(stream.receiver?, "java.util.Arrays") {
                return None;
            }
            let id = b.value(only(stream.args)?);
            if !matches!(b.shape(id), Shape::Array { .. }) {
                return None;
            }
            (OperationKind::Compute, id)
        }
        "clone"
            if count == 0 && matches!(b.shape(subject), Shape::Array { .. }) && read_index(n) =>
        {
            (OperationKind::Copy, subject)
        }
        "toArray"
            if count == 0 && matches!(b.shape(subject), Shape::List { .. }) && read_index(n) =>
        {
            (OperationKind::Copy, subject)
        }
        "copyOf"
            if count == 2
                && b.is_type(object, "java.util.Arrays")
                && matches!(b.shape(input), Shape::Array { .. })
                && b.bound(children(site.args).nth(1)?) == Some(Bound::Length(input))
                && read_index(n) =>
        {
            (OperationKind::Copy, input)
        }
        "compile" | "matches" | "replaceAll" | "replaceFirst"
            if first?.kind() == "string_literal" =>
        {
            if b.is_type(object, "java.util.regex.Pattern") {
                match site.leaf {
                    "compile" if count == 1 => {
                        let consumer = call(n.parent()?, bytes)?;
                        if consumer.receiver != Some(n)
                            || !matches!(consumer.leaf, "matcher" | "split" | "splitAsStream")
                        {
                            return None;
                        }
                    }
                    "matches" if count == 2 => {}
                    _ => return None,
                }
            } else if count
                != match site.leaf {
                    "matches" => 1,
                    "replaceAll" | "replaceFirst" => 2,
                    _ => return None,
                }
                || !(object.kind() == "string_literal"
                    || b.declared_type(object)
                        .is_some_and(|ty| b.is_type(ty, "java.lang.String")))
            {
                return None;
            }
            return Some((OperationKind::Compute, Value::Unknown, Bound::Fixed(1)));
        }
        _ => return None,
    };
    Some((kind, id, Bound::Length(id)))
}

// The conditional must be an equality probe against one invariant target
// per inner scan. Account for the early break, and preserve all other work.
pub(super) fn probe(n: Node<'_>, bytes: &[u8], b: &Bindings<'_>, nested: bool) -> Option<Value> {
    if n.kind() != "enhanced_for_statement" {
        return None;
    }
    let entry = n.child_by_field_name("name")?;
    let id = b.value(n.child_by_field_name("value")?);
    if !matches!(
        b.shape(id),
        Shape::Array {
            primitive: true,
            ..
        }
    ) || !matches!(
        n.child_by_field_name("type")?.kind(),
        "integral_type" | "boolean_type"
    ) {
        return None;
    }
    let guard = single(n.child_by_field_name("body")?)?;
    if guard.kind() != "if_statement" || guard.child_by_field_name("alternative").is_some() {
        return None;
    }
    let test = peel(guard.child_by_field_name("condition")?);
    if !has(test, "==") {
        return None;
    }
    let (x, y) = (
        peel(test.child_by_field_name("left")?),
        peel(test.child_by_field_name("right")?),
    );
    let other = if b.declaration(x) == Some(entry) {
        y
    } else if b.declaration(y) == Some(entry) {
        x
    } else {
        return None;
    };
    if !matches!(b.value(other), Value::Item(_) | Value::Param(_)) || !b.unchanged(other) {
        return None;
    }
    // HashSet probes box values. Primitive widening and implicit unboxing
    // can change both membership and null behavior.
    let element = b
        .declared_type(n.child_by_field_name("value")?)?
        .child_by_field_name("element")?;
    if text(element, bytes) != text(n.child_by_field_name("type")?, bytes)
        || text(element, bytes) != text(b.declared_type(other)?, bytes)
    {
        return None;
    }
    let branch = guard.child_by_field_name("consequence")?;
    if nested {
        if branch.kind() != "block" {
            return None;
        }
        let mut stmts = children(branch);
        let action = only(stmts.next()?)?;
        let exit = stmts.next()?;
        if exit.kind() != "break_statement"
            || children(exit).next().is_some()
            || stmts.next().is_some()
        {
            return None;
        }
        match action.kind() {
            "update_expression" if has(action, "++") && only(action)?.kind() == "identifier" => {}
            "assignment_expression"
                if has(action, "=")
                    && action.child_by_field_name("left")?.kind() == "identifier"
                    && action.child_by_field_name("right")?.kind() == "true" => {}
            _ => return None,
        }
    } else {
        let ret = single(branch)?;
        let tail = n.next_named_sibling()?;
        if ret.kind() != "return_statement"
            || only(ret)?.kind() != "true"
            || tail.kind() != "return_statement"
            || only(tail)?.kind() != "false"
            || n.prev_named_sibling().is_some()
            || tail.next_named_sibling().is_some()
            || n.parent()?.parent()?.kind() != "method_declaration"
        {
            return None;
        }
    }
    Some(id)
}

fn local_before(n: Node<'_>) -> Option<Node<'_>> {
    let decl = n.prev_named_sibling()?;
    if decl.kind() != "local_variable_declaration"
        || children(decl)
            .filter(|v| v.kind() == "variable_declarator")
            .count()
            != 1
    {
        return None;
    }
    decl.child_by_field_name("declarator")
}

pub(super) fn growth<'t>(
    n: Node<'t>,
    bytes: &[u8],
    b: &Bindings<'_>,
    input: Value,
) -> Option<(Node<'t>, Value, Bound)> {
    let decl = local_before(n)?;
    let name = decl.child_by_field_name("name")?;
    let ty = decl.parent()?.child_by_field_name("type")?;
    if !(b.is_type(ty, "java.lang.String") || text(ty, bytes) == "var")
        || text(decl.child_by_field_name("value")?, bytes) != "\"\""
    {
        return None;
    }
    let stmt = single(n.child_by_field_name("body")?)?;
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let op = only(stmt)?;
    if op.kind() != "assignment_expression"
        || b.declaration(op.child_by_field_name("left")?) != Some(name)
    {
        return None;
    }
    let rhs = peel(op.child_by_field_name("right")?);
    let added = if has(op, "+=") {
        rhs
    } else if has(op, "=")
        && has(rhs, "+")
        && b.declaration(rhs.child_by_field_name("left")?) == Some(name)
    {
        peel(rhs.child_by_field_name("right")?)
    } else {
        return None;
    };
    let width = match added.kind() {
        "string_literal" | "character_literal" => {
            let raw = text(added, bytes);
            if raw.len() <= 2 || raw.contains(['\\', '\r', '\n']) {
                return None;
            }
            Bound::Fixed(raw.encode_utf16().count() as u64 - 2)
        }
        "identifier"
            if n.kind() == "enhanced_for_statement"
                && b.shape(input).strings()
                && b.declaration(added) == n.child_by_field_name("name") =>
        {
            Bound::Unknown
        }
        "array_access"
            if b.shape(input).strings()
                && b.value(added.child_by_field_name("array")?) == input
                && b.declaration(added.child_by_field_name("index")?) == b.loop_var(n) =>
        {
            Bound::Unknown
        }
        _ => return None,
    };
    Some((op, Value::Local(name.start_byte() as u32), width))
}

fn fresh_list(dst: Node<'_>, b: &Bindings<'_>) -> Option<Value> {
    let name = b.declaration(dst)?;
    let ctor = b.initializer(dst)?;
    if ctor.kind() != "object_creation_expression"
        || !b.is_type(ctor.child_by_field_name("type")?, "java.util.ArrayList")
        || children(ctor).any(|n| n.kind() == "class_body")
        || children(ctor.child_by_field_name("arguments")?)
            .next()
            .is_some()
    {
        return None;
    }
    Some(Value::Local(name.start_byte() as u32))
}

pub(super) fn collect(n: Node<'_>, bytes: &[u8], b: &Bindings<'_>, index: u16) -> Option<Value> {
    let site = call(n, bytes)?;
    if site.leaf != "add" || b.value(only(site.args)?) != Value::Item(index) {
        return None;
    }
    fresh_list(site.receiver?, b)
}

pub(super) fn launch<'t>(
    n: Node<'t>,
    bytes: &[u8],
    b: &Bindings<'_>,
    index: u16,
) -> Option<Node<'t>> {
    if n.kind() != "enhanced_for_statement"
        || std::iter::successors(n.prev_named_sibling(), Node::prev_named_sibling)
            .any(|p| matches!(p.kind(), "if_statement" | "switch_expression"))
    {
        return None;
    }
    let stmt = single(n.child_by_field_name("body")?)?;
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let mut task = only(stmt)?;
    let mut site = call(task, bytes)?;
    if site.leaf == "add" {
        fresh_list(site.receiver?, b)?;
        task = only(site.args)?;
        site = call(task, bytes)?;
    }
    if !matches!(site.leaf, "runAsync" | "supplyAsync")
        || !b.is_type(site.receiver?, "java.util.concurrent.CompletableFuture")
    {
        return None;
    }
    let lambda = only(site.args)?;
    if lambda.kind() != "lambda_expression" {
        return None;
    }
    let body = single(lambda.child_by_field_name("body")?)?;
    let action = if matches!(body.kind(), "expression_statement" | "return_statement") {
        only(body)?
    } else {
        body
    };
    let worker = call(action, bytes)?;
    if worker.receiver.is_some()
        || matches!(worker.leaf, "wait" | "acquire" | "lock" | "release")
        || !children(worker.args).any(|arg| b.value(arg) == Value::Item(index))
    {
        return None;
    }
    Some(task)
}

// These wrappers are part of a single modeled operation.
pub(super) fn consumer(n: Node<'_>, bytes: &[u8], b: &Bindings<'_>) -> bool {
    let Some(site) = call(n, bytes) else {
        return false;
    };
    let Some(object) = site.receiver else {
        return false;
    };
    match site.leaf {
        "size" | "get" | "isEmpty" => {
            creation(object, bytes, b).is_some()
                || matches!(b.shape(b.value(object)), Shape::List { .. })
        }
        "stream" => n.parent().is_some_and(|p| operation(p, bytes, b).is_some()),
        "matcher" | "split" | "splitAsStream" => operation(object, bytes, b).is_some(),
        "matches" | "find" | "lookingAt" => call(object, bytes).is_some_and(|c| {
            c.leaf == "matcher"
                && c.receiver
                    .is_some_and(|recv| operation(recv, bytes, b).is_some())
        }),
        _ => false,
    }
}
