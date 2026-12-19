//! File reads need stronger evidence than repeated execution. Allow a
//! straight-line driver that discards results or fills a fresh list, and
//! forwarding methods that do no other work.
use super::*;

pub(super) fn check(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    op: &Operation,
    facts: &FunctionFacts,
) -> bool {
    let Some(site) = call(node, bytes) else {
        return false;
    };
    // Direct reads already have a verified Files receiver. Forwarded
    // calls require project resolution to a unique static method.
    if op.conditional
        || !children(site.args).all(|arg| {
            api::input(arg, bytes, bindings).is_some()
                || arg.kind() == "field_access"
                    && arg
                        .child_by_field_name("object")
                        .is_some_and(|r| bindings.is_type(r, "java.nio.charset.StandardCharsets"))
        })
    {
        return false;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    if let Some(i) = op.repeated_by {
        let region = &facts.loops[usize::from(i)];
        return region.parent.is_none()
            && !region.early_exit
            && !region.conditional
            && matches!(region.input, Value::Param(_))
            && !facts.mutated.contains(&region.input)
            && driver(body, node, bytes, bindings, region).is_some();
    }
    only(body).is_some_and(|stmt| {
        matches!(stmt.kind(), "return_statement" | "expression_statement")
            && only(stmt).map(peel) == Some(node)
    })
}

fn local(stmt: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if stmt.kind() != "local_variable_declaration" {
        return None;
    }
    let mut cursor = stmt.walk();
    let mut declarations = stmt.children_by_field_name("declarator", &mut cursor);
    let decl = declarations.next()?;
    declarations.next().is_none().then_some((
        decl.child_by_field_name("name")?,
        peel(decl.child_by_field_name("value")?),
    ))
}

fn fresh_list<'t>(stmt: Node<'t>, bindings: &Bindings<'_>, input: Value) -> Option<Node<'t>> {
    let (out, init) = local(stmt)?;
    if init.kind() != "object_creation_expression"
        || !bindings.is_type(init.child_by_field_name("type")?, "java.util.ArrayList")
        || children(init).any(|n| n.kind() == "class_body")
    {
        return None;
    }
    let mut args = children(init.child_by_field_name("arguments")?);
    if let Some(capacity) = args.next()
        && (args.next().is_some() || bindings.bound(capacity)? != Bound::Length(input))
    {
        return None;
    }
    Some(out)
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
    let (out, clause) = if Span::from(first) == region.span {
        (None, first)
    } else {
        let name = fresh_list(first, bindings, region.input)?;
        let clause = outer.next()?;
        let tail = outer.next()?;
        if tail.kind() != "return_statement" || bindings.declaration(peel(only(tail)?))? != name {
            return None;
        }
        (Some(name), clause)
    };
    if outer.next().is_some()
        || Span::from(clause) != region.span
        || peel(source(clause)?).kind() != "identifier"
    {
        return None;
    }
    let inner = clause.child_by_field_name("body")?;
    let (result, action) = if let Some(stmt) = single(inner) {
        (None, stmt)
    } else {
        let mut stmts = children(inner);
        let (name, init) = local(stmts.next()?)?;
        let action = stmts.next()?;
        if stmts.next().is_some() {
            return None;
        }
        if init == node {
            (Some(name), action)
        } else {
            // A stable path alias may precede the read.
            api::input(init, bytes, bindings)?;
            (None, action)
        }
    };
    let Some(out) = out else {
        return (result.is_none()
            && (action.kind() == "expression_statement" && only(action).map(peel) == Some(node)
                || local(action).is_some_and(|(_, init)| init == node)))
        .then_some(());
    };
    if action.kind() != "expression_statement" {
        return None;
    }
    let add = call(only(action)?, bytes)?;
    if add.leaf != "add" || bindings.declaration(add.receiver?)? != out {
        return None;
    }
    let value = peel(only(add.args)?);
    match result {
        Some(name) => (bindings.declaration(value)? == name).then_some(()),
        None => (value == node).then_some(()),
    }
}
