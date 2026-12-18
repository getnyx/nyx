//! Qualify Go API receivers by import, explicit type, or stable initializer.
//! A common method name such as Get or Query is insufficient on its own.
use super::*;

fn package(node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>, path: &str) -> bool {
    matches!(node.kind(), "identifier" | "package_identifier")
        && bindings.names.import(node, text(node, bytes)) == Some(path)
}

fn qualified(
    mut ty: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    path: &str,
    name: &str,
) -> bool {
    if ty.kind() == "pointer_type" {
        let Some(inner) = only(ty) else { return false };
        ty = inner;
    }
    ty.kind() == "qualified_type"
        && ty
            .child_by_field_name("package")
            .is_some_and(|p| package(p, bytes, bindings, path))
        && ty
            .child_by_field_name("name")
            .is_some_and(|n| text(n, bytes) == name)
}

fn client(mut receiver: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>, http: bool) -> Option<()> {
    let names = bindings.names;
    let (path, ty) = if http {
        ("net/http", "Client")
    } else {
        ("database/sql", "DB")
    };
    for _ in 0..8 {
        receiver = peel(receiver);
        match receiver.kind() {
            "identifier" => {
                let name = text(receiver, bytes);
                if !names.unchanged(receiver, name) {
                    return None;
                }
                let decl = names.declaration(receiver, name)?;
                let parent = decl.parent()?;
                if let Some(annotation) = parent.child_by_field_name("type") {
                    return qualified(annotation, bytes, bindings, path, ty).then_some(());
                }
                if !http && opened(decl, bytes, bindings).is_some() {
                    return Some(());
                }
                receiver = names.initializer(receiver, name)?;
            }
            "selector_expression" if http => {
                return (text(receiver.child_by_field_name("field")?, bytes) == "DefaultClient"
                    && package(
                        receiver.child_by_field_name("operand")?,
                        bytes,
                        bindings,
                        path,
                    ))
                .then_some(());
            }
            "unary_expression" if receiver.child_by_field_name("operator")?.kind() == "&" => {
                receiver = receiver.child_by_field_name("operand")?;
            }
            "composite_literal" if http => {
                return qualified(
                    receiver.child_by_field_name("type")?,
                    bytes,
                    bindings,
                    path,
                    ty,
                )
                .then_some(());
            }
            "call_expression" if http => {
                let site = call(receiver, bytes)?;
                return (site.leaf == "new"
                    && site.receiver.is_none()
                    && names.unbound(receiver, "new")
                    && qualified(only(site.args)?, bytes, bindings, path, ty))
                .then_some(());
            }
            _ => return None,
        }
    }
    None
}

// Open returns a DB and an error. Only its first result is a receiver.
fn opened(decl: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<()> {
    let parent = decl.parent()?;
    let value = match parent.kind() {
        "expression_list" if parent.parent()?.kind() == "short_var_declaration" => {
            parent.parent()?.child_by_field_name("right")?
        }
        "var_spec" => parent.child_by_field_name("value")?,
        _ => return None,
    };
    let mut lhs = children(parent).take_while(|n| n.kind() == "identifier");
    if lhs.next()? != decl || lhs.count() != 1 {
        return None;
    }
    let site = call(peel(only(value)?), bytes)?;
    (site.leaf == "Open"
        && children(site.args).count() == 2
        && package(site.receiver?, bytes, bindings, "database/sql"))
    .then_some(())
}

fn literal<'a>(mut node: Node<'_>, bytes: &'a [u8], bindings: &Bindings<'_>) -> Option<&'a str> {
    node = peel(node);
    if node.kind() == "identifier" {
        node = peel(bindings.names.initializer(node, text(node, bytes))?);
    }
    let value = text(node, bytes);
    match node.kind() {
        "raw_string_literal" => value.strip_prefix('`')?.strip_suffix('`'),
        "interpreted_string_literal" if !value.contains('\\') => {
            value.strip_prefix('"')?.strip_suffix('"')
        }
        _ => None,
    }
}

fn consumer<'t>(node: Node<'t>, bytes: &[u8], single: bool) -> Option<Node<'t>> {
    let site = call(node, bytes)?;
    match site.leaf {
        "Scan" if children(site.args).next().is_some() => site.receiver,
        "Next" if !single && children(site.args).next().is_none() => site.receiver,
        _ => None,
    }
}

// QueryRow(...).Scan(...) is common. For a separate row or rows binding,
// insist the consumer resolves to the same declaration, in the same block.
fn consumed(mut node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>, single: bool) -> Option<()> {
    while node.parent()?.kind() == "parenthesized_expression" {
        node = node.parent()?;
    }
    let parent = node.parent()?;
    if parent.kind() == "selector_expression" {
        return (single && consumer(parent.parent()?, bytes, true)? == node).then_some(());
    }
    if parent.kind() != "expression_list" || only(parent)? != node {
        return None;
    }
    let stmt = parent.parent()?;
    if stmt.kind() != "short_var_declaration" {
        return None;
    }
    let mut targets = children(stmt.child_by_field_name("left")?);
    let target = targets.next()?;
    let name = text(target, bytes);
    if target.kind() != "identifier" || name == "_" || targets.count() != usize::from(!single) {
        return None;
    }
    let mut budget = 256usize;
    for next in std::iter::successors(stmt.next_named_sibling(), Node::next_named_sibling) {
        let mut pending = vec![next];
        while let Some(n) = pending.pop() {
            budget = budget.checked_sub(1)?;
            if budget < pending.len() + n.named_child_count() {
                return None;
            }
            if matches!(
                n.kind(),
                "func_literal" | "go_statement" | "defer_statement"
            ) {
                continue;
            }
            if n.kind() == "call_expression"
                && let Some(var) = consumer(n, bytes, single)
                && var.kind() == "identifier"
                && text(var, bytes) == name
                && bindings.names.unchanged(var, name)
                && bindings.names.declaration(var, name) == Some(target)
            {
                return Some(());
            }
            pending.extend(children(n));
        }
        if matches!(
            next.kind(),
            "return_statement" | "break_statement" | "continue_statement"
        ) {
            break;
        }
    }
    None
}

pub(super) fn classify(
    node: Node<'_>,
    site: &Call<'_, '_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<()> {
    let receiver = site.receiver?;
    match site.leaf {
        "Get" => {
            only(site.args)?;
            if !package(receiver, bytes, bindings, "net/http") {
                client(receiver, bytes, bindings, true)?;
            }
        }
        "ReadFile" | "Stat" => {
            only(site.args)?;
            package(receiver, bytes, bindings, "os").then_some(())?;
        }
        "Query" | "QueryContext" | "QueryRow" | "QueryRowContext" => {
            client(receiver, bytes, bindings, false)?;
            let mut args = children(site.args);
            if site.leaf.ends_with("Context") {
                args.next()?;
            }
            let sql = literal(args.next()?, bytes, bindings)?;
            if io::sql::go_lookup(sql)? != args.count() {
                return None;
            }
            consumed(node, bytes, bindings, site.leaf.starts_with("QueryRow"))?;
        }
        _ => return None,
    }
    Some(())
}
