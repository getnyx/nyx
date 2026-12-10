//! Literal origin prefixes tested against an immutable standard string.
use super::{helpers::node_str, rust_response_sinks, rust_shell_words, rust_std_names};
use tree_sitter::Node;

// Return the sole non-comment child of a statement, block, or argument list.
fn only_child(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

fn expression(statement: Node) -> Option<Node> {
    if statement.kind() == "expression_statement" {
        only_child(statement)
    } else {
        Some(statement)
    }
}

/// The statement before `node`, passing over `let` declarations whose
/// pattern does not bind `target`.
fn previous<'t>(node: Node<'t>, target: &str, code: &[u8]) -> Option<Node<'t>> {
    std::iter::successors(node.prev_named_sibling(), |n| n.prev_named_sibling())
        .filter(|n| !n.is_extra())
        .find(|n| {
            n.kind() != "let_declaration"
                || n.child_by_field_name("pattern")
                    .is_none_or(|p| binds(p, target, code))
        })
}

fn binds(pattern: Node, name: &str, code: &[u8]) -> bool {
    if matches!(pattern.kind(), "identifier" | "shorthand_field_identifier") {
        fn unraw(s: &str) -> &str {
            s.strip_prefix("r#").unwrap_or(s)
        }
        return node_str(pattern, code).is_some_and(|bound| unraw(bound) == unraw(name));
    }
    let mut cursor = pattern.walk();
    pattern
        .children(&mut cursor)
        .any(|child| binds(child, name, code))
}

/// A direct redirect on the passing arm, or after a rejecting return with
/// only declarations in between. Check the argument at the sink: taking a
/// substring of a validated URL can discard its origin.
pub(super) fn checked_destination(call: Node, code: &[u8]) -> Option<()> {
    if call.kind() != "call_expression" || !rust_std_names::redirect_methods_available() {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    let args = call.child_by_field_name("arguments")?;
    let target = if function.kind() == "field_expression" {
        let arg = match node_str(function.child_by_field_name("field")?, code)? {
            // `insert_header((LOCATION, target))` or `raw_header("Location",
            // target)` on a response builder: the destination is the value.
            "insert_header" | "append_header" => {
                pair_value(only_child(args).filter(|pair| pair.kind() == "tuple_expression")?)?
            }
            "raw_header" => pair_value(args)?,
            // A raw redirect written to a stream names its destination in
            // the text's only format hole.
            "write_all" | "write" => {
                let (target, read_at) = rust_response_sinks::raw_redirect_target(call, code)?;
                return checked_from(call, &target, read_at, code);
            }
            _ => return None,
        };
        (identifier_text(arg, code)?, arg)
    } else {
        // `Redirect::to(target)`, through any path to the type.
        let (owner, method) = node_str(function, code)?.rsplit_once("::")?;
        if owner.rsplit("::").next() != Some("Redirect") {
            return None;
        }
        let arg = match method {
            "to" | "temporary" | "permanent" | "found" | "moved" | "other" | "see_other"
            | "moved_permanent" | "new" => only_child(args)?,
            // salvo `Redirect::with_status_code(status, target)`.
            "with_status_code" => pair_value(args)?,
            _ => return None,
        };
        (identifier_text(arg, code)?, arg)
    };
    checked_from(call, target.0, target.1, code)
}

/// The second of exactly two elements of a tuple or argument list.
fn pair_value(holder: Node) -> Option<Node> {
    let mut cursor = holder.walk();
    let elements: Vec<Node> = holder
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .collect();
    match elements.as_slice() {
        [_, value] => Some(*value),
        _ => None,
    }
}

/// The name `arg` reads, through one `&`.
fn identifier_text<'a>(mut arg: Node, code: &'a [u8]) -> Option<&'a str> {
    if arg.kind() == "reference_expression" {
        arg = only_child(arg)?;
    }
    if arg.kind() != "identifier" {
        return None;
    }
    node_str(arg, code)
}

/// Whether the redirect `call` to `target`, read at `read_at`, runs only
/// after `target` passed an absolute origin check: on the passing arm of the
/// check, or after it returned on failure, with only declarations that leave
/// `target` bound in between.  A read outside the redirect statement must
/// see the checked declaration of `target`.
fn checked_from(call: Node, target: &str, read_at: Node, code: &[u8]) -> Option<()> {
    let mut stmt = call;
    while let Some(parent) = stmt.parent() {
        match parent.kind() {
            "return_expression" | "expression_statement" | "parenthesized_expression" => {
                stmt = parent
            }
            // The rest of a builder chain (`.finish()`) keeps the destination.
            "field_expression" if parent.child_by_field_name("value") == Some(stmt) => {
                stmt = parent.parent().filter(|p| p.kind() == "call_expression")?;
            }
            "block" => break,
            _ => return None,
        }
    }
    let (guard, passing_true) = if let Some(previous) = previous(stmt, target, code) {
        let guard = expression(previous)?;
        let reject = guard.child_by_field_name("consequence")?;
        if expression(only_child(reject)?)?.kind() != "return_expression" {
            return None;
        }
        (guard, false)
    } else {
        let block = stmt.parent()?;
        let parent = block.parent()?;
        if parent.kind() == "else_clause" {
            (parent.parent()?, false)
        } else if parent.child_by_field_name("consequence") == Some(block) {
            (parent, true)
        } else {
            return None;
        }
    };
    if guard.kind() != "if_expression" || guard.has_error() {
        return None;
    }
    let (subject, negated, declaration) = origin_guard(guard, code)?;
    // A read inside the statement sees the checked declaration.  A text
    // formatted elsewhere must name that same declaration.
    let read_inside =
        stmt.start_byte() <= read_at.start_byte() && read_at.end_byte() <= stmt.end_byte();
    let same_declaration = read_inside
        || rust_shell_words::immutable_local(read_at, target, code)
            .and_then(|value| value.parent())
            .is_some_and(|read| read.id() == declaration.id());
    (target == subject && passing_true != negated && same_declaration).then_some(())
}

fn origin_guard<'t, 'a>(ast: Node<'t>, code: &'a [u8]) -> Option<(&'a str, bool, Node<'t>)> {
    let mut condition = ast.child_by_field_name("condition")?;
    let mut negated = false;
    for _ in 0..8 {
        match condition.kind() {
            "parenthesized_expression" => condition = condition.named_child(0)?,
            "unary_expression" if condition.child(0)?.kind() == "!" => {
                negated = !negated;
                condition = condition.named_child(0)?;
            }
            _ => break,
        }
    }
    if condition.kind() != "call_expression" {
        return None;
    }
    let method = condition.child_by_field_name("function")?;
    if method.kind() != "field_expression"
        || node_str(method.child_by_field_name("field")?, code)? != "starts_with"
    {
        return None;
    }
    let receiver = method.child_by_field_name("value")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let arg = only_child(condition.child_by_field_name("arguments")?)?;
    if !absolute_origin_prefix(rust_shell_words::literal(arg, code)?) {
        return None;
    }
    let subject = node_str(receiver, code)?;
    let declaration = rust_shell_words::immutable_local(condition, subject, code)?.parent()?;
    let ty = node_str(declaration.child_by_field_name("type")?, code)?;
    matches!(
        ty,
        "String" | "std::string::String" | "::std::string::String" | "&str"
    )
    .then_some((subject, negated, declaration))
}

fn absolute_origin_prefix(prefix: &str) -> bool {
    let Some(authority) = prefix
        .strip_prefix("https://")
        .or_else(|| prefix.strip_prefix("http://"))
        .and_then(|rest| rest.strip_suffix('/'))
    else {
        return false;
    };
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
