//! The caller proves the read and its item dependence. Here, accept only a
//! single eager traversal whose only effect besides the read is collecting
//! results in a fresh local, in input order.
use super::*;

pub(super) fn driver(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    op: &Operation,
    facts: &FunctionFacts,
    summary: &FuncSummary,
    python_file: bool,
) -> bool {
    let Some(index) = op.repeated_by else {
        return false;
    };
    let Some(region) = facts.loops.get(index as usize) else {
        return false;
    };
    let Value::Param(i) = region.input else {
        return false;
    };
    let Some(input) = summary.param_names.get(i as usize) else {
        return false;
    };
    if op.conditional
        || op.enclosing_loop != Some(index)
        || region.parent.is_some()
        || region.conditional
        || region.early_exit
        || region.bound != Bound::Length(region.input)
        || facts.mutated.contains(&region.input)
    {
        return false;
    }
    let Some(clause) = function
        .named_descendant_for_byte_range(region.span.start as usize, region.span.end as usize)
    else {
        return false;
    };
    Span::from(clause) == region.span
        && traversal(function, clause, input, node, bytes, python_file).is_some()
}

fn only(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node);
    let value = parts.next()?;
    parts.next().is_none().then_some(value)
}

fn statement(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "expression_statement" {
        only(node)
    } else {
        Some(node)
    }
}

fn result(node: Node<'_>) -> Option<Node<'_>> {
    let node = statement(node)?;
    if matches!(node.kind(), "return_expression" | "return_statement") {
        only(node)
    } else {
        Some(node)
    }
}

fn binding(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let node = statement(node)?;
    let (target, value) = match node.kind() {
        "assignment" => ("left", "right"),
        "let_declaration" if node.child_by_field_name("alternative").is_none() => {
            ("pattern", "value")
        }
        _ => return None,
    };
    let name = node.child_by_field_name(target)?;
    matches!(name.kind(), "identifier" | "_").then_some((name, node.child_by_field_name(value)?))
}

// A guard or permit can remain live across every iteration even when its
// name does not occur in the call. Check parameter types, including imports,
// before analyzing either a driver or a forwarding function.
pub(super) fn guarded(function: Node<'_>, bytes: &[u8], summary: &FuncSummary) -> bool {
    let Some(params) = function.child_by_field_name("parameters") else {
        return true;
    };
    children(params).any(|param| {
        children(param).any(|n| n.kind() == "mutable_specifier")
            || param.child_by_field_name("type").is_some_and(|ty| {
                text(ty, bytes)
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|word| !word.is_empty())
                    .any(|word| {
                        let path = summary
                            .rust_use_map
                            .as_ref()
                            .and_then(|imports| imports.get(word))
                            .map_or(word, String::as_str);
                        word == "mut"
                            || path.ends_with("Guard")
                            || path.ends_with("Permit")
                            || path.rsplit("::").next() == Some("Transaction")
                    })
            })
    })
}

fn body(function: Node<'_>) -> Option<Node<'_>> {
    if function.has_error()
        || function
            .parent()
            .is_some_and(|p| p.kind() == "decorated_definition")
        || function
            .prev_named_sibling()
            .is_some_and(|p| p.kind() == "attribute_item")
    {
        return None;
    }
    function.child_by_field_name("body")
}

pub(super) fn forward(function: Node<'_>, node: Node<'_>, bytes: &[u8], python_file: bool) -> bool {
    let Some(stmt) = body(function).and_then(only) else {
        return false;
    };
    let value = match binding(stmt) {
        Some((name, rhs)) if text(name, bytes) == "_" => Some(rhs),
        _ => result(stmt),
    };
    value.is_some_and(|value| direct(value, node) && simple_inputs(node, bytes, &[], python_file))
}

fn direct(value: Node<'_>, node: Node<'_>) -> bool {
    let value = peel(value);
    matches!(value.kind(), "await" | "await_expression") && only(value).map(peel) == Some(node)
}

// A mutable borrow or pattern has a second child, the mutable specifier.
// Require a plain name even through nested parentheses and references.
fn name<'a>(mut value: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    while matches!(
        value.kind(),
        "parenthesized_expression" | "reference_expression" | "reference_pattern" | "ref_pattern"
    ) {
        value = only(value)?;
    }
    (value.kind() == "identifier").then(|| text(value, bytes))
}

fn iteration<'a>(clause: Node<'_>, input: &str, bytes: &'a [u8]) -> Option<&'a str> {
    if !matches!(
        clause.kind(),
        "for_statement" | "for_expression" | "for_in_clause"
    ) || clause.child(0)?.kind() != "for"
        || clause.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let item = name(
        clause
            .child_by_field_name("left")
            .or_else(|| clause.child_by_field_name("pattern"))?,
        bytes,
    )?;
    let mut source = clause
        .child_by_field_name("right")
        .or_else(|| clause.child_by_field_name("value"))?;
    if let Some(it) = call(source, bytes) {
        if clause.kind() != "for_expression"
            || !matches!(it.leaf, "iter" | "into_iter")
            || children(it.args).next().is_some()
        {
            return None;
        }
        source = it.receiver?;
    }
    (item != input && name(source, bytes)? == input).then_some(item)
}

fn traversal(
    function: Node<'_>,
    clause: Node<'_>,
    input: &str,
    node: Node<'_>,
    bytes: &[u8],
    python_file: bool,
) -> Option<()> {
    let item = iteration(clause, input, bytes)?;
    let mut outer = children(body(function)?);
    let first = outer.next()?;
    if clause.kind() == "for_in_clause" {
        let list = clause.parent()?;
        let value = if let Some((target, rhs)) = binding(first) {
            if let Some(tail) = outer.next()
                && text(result(tail)?, bytes) != text(target, bytes)
            {
                return None;
            }
            rhs
        } else {
            result(first)?
        };
        return (list.kind() == "list_comprehension"
            && children(list).count() == 2
            && children(clause).count() == 2
            && peel(value) == list
            && outer.next().is_none()
            && direct(list.child_by_field_name("body")?, node)
            && simple_inputs(node, bytes, &[], python_file))
        .then_some(());
    }

    // Matching the complete block excludes enclosing locks, transactions,
    // alias publication and acquisition of permits before the loop.
    let output = if statement(first)? == clause {
        None
    } else {
        let (target, value) = binding(first)?;
        let name = text(target, bytes);
        if name == item
            || name == input
            || !fresh(value, bytes, input)
            || statement(outer.next()?)? != clause
        {
            return None;
        }
        if let Some(tail) = outer.next()
            && text(result(tail)?, bytes) != name
        {
            return None;
        }
        Some(name)
    };
    if outer.next().is_some() {
        return None;
    }
    let mut inner = children(clause.child_by_field_name("body")?);
    let mut action = inner.next()?;
    let mut temp = None;
    if let Some((target, value)) = binding(action) {
        let name = text(target, bytes);
        if name == item || name == input || Some(name) == output || !direct(value, node) {
            return None;
        }
        temp = Some(name);
        if output.is_some() {
            action = inner.next()?;
        }
    }
    if inner.next().is_some() || !simple_inputs(node, bytes, &[output, temp], python_file) {
        return None;
    }
    let Some(output) = output else {
        return (temp.is_some() || direct(statement(action)?, node)).then_some(());
    };
    let append = call(statement(action)?, bytes)?;
    let argument = only(append.args)?;
    let method = if clause.kind() == "for_statement" {
        "append"
    } else {
        "push"
    };
    (append.leaf == method
        && text(append.receiver?, bytes) == output
        && temp.map_or_else(
            || direct(argument, node),
            |name| text(argument, bytes) == name,
        ))
    .then_some(())
}

fn fresh(value: Node<'_>, bytes: &[u8], input: &str) -> bool {
    match value.kind() {
        "list" => children(value).next().is_none(),
        "macro_invocation" => text(value, bytes) == "vec![]",
        "call_expression" => {
            let Some(init) = call(value, bytes) else {
                return false;
            };
            match text(init.function, bytes) {
                "Vec::new" | "std::vec::Vec::new" => children(init.args).next().is_none(),
                "Vec::with_capacity" | "std::vec::Vec::with_capacity" => only(init.args)
                    .and_then(|n| call(n, bytes))
                    .is_some_and(|len| {
                        len.leaf == "len"
                            && len.receiver.is_some_and(|r| text(r, bytes) == input)
                            && children(len.args).next().is_none()
                    }),
                _ => false,
            }
        }
        _ => false,
    }
}

// Read classification considers only the URL/path and query inputs. Other
// arguments and the receiver must not perform work or read earlier results.
fn simple_inputs(node: Node<'_>, bytes: &[u8], locals: &[Option<&str>], python_file: bool) -> bool {
    let Some(read) = call(node, bytes) else {
        return false;
    };
    // The file classifier resolves both the worker and the Path constructor
    // in to_thread(Path(item).read_bytes). Exempt just that receiver, never
    // arbitrary calls in the path or options.
    let constructor = if python_file {
        children(read.args)
            .next()
            .and_then(|callback| peel(callback).child_by_field_name("object"))
            .map(peel)
    } else {
        None
    };
    let receiver = read.receiver.and_then(|n| name(n, bytes));
    let mut builder = read.receiver.filter(|_| read.leaf == "send");
    let mut pending = vec![read.args, read.function];
    let mut left = 256usize;
    while let Some(part) = pending.pop() {
        if left == 0 || part.named_child_count() + pending.len() >= left {
            return false;
        }
        left -= 1;
        match part.kind() {
            // A response may update the session before the next request.
            // Also check state passed through a helper's arguments.
            "identifier" => {
                let id = text(part, bytes);
                if locals.contains(&Some(id))
                    || receiver == Some(id) && read.args.byte_range().contains(&part.start_byte())
                {
                    return false;
                }
            }
            "attribute"
                if part
                    .child_by_field_name("attribute")
                    .is_some_and(|n| matches!(text(n, bytes), "cookies" | "headers")) =>
            {
                return false;
            }
            "keyword_argument"
                if part
                    .child_by_field_name("name")
                    .is_some_and(|n| text(n, bytes) == "cookies") =>
            {
                return false;
            }
            "call" if Some(part) == constructor => {}
            // Only the request builder itself can add calls. A get() in
            // an argument can belong to an unrelated, stateful receiver.
            "call_expression" if Some(part) == builder => {
                let Some(step) = call(part, bytes).filter(|c| matches!(c.leaf, "get" | "query"))
                else {
                    return false;
                };
                builder = step.receiver;
            }
            "macro_invocation" => {
                if !part.child_by_field_name("macro").is_some_and(|m| {
                    matches!(text(m, bytes), "format" | "std::format" | "alloc::format")
                }) {
                    return false;
                }
            }
            "token_tree" => {
                // Rust format strings can capture a local without an AST
                // identifier. Nested token trees could execute arbitrary code.
                if part.parent().is_none_or(|p| p.kind() != "macro_invocation")
                    || text(part, bytes)
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|s| locals.contains(&Some(s)))
                {
                    return false;
                }
            }
            "field_identifier"
            | "scoped_identifier"
            | "attribute"
            | "field_expression"
            | "argument_list"
            | "arguments"
            | "keyword_argument"
            | "parenthesized_expression"
            | "reference_expression"
            | "self"
            | "crate"
            | "super"
            | "dictionary"
            | "pair"
            | "tuple"
            | "tuple_expression"
            | "list"
            | "array_expression"
            | "string"
            | "string_literal"
            | "string_content"
            | "string_start"
            | "string_end"
            | "escape_sequence"
            | "interpolation"
            | "integer"
            | "integer_literal"
            | "float"
            | "float_literal"
            | "boolean_literal"
            | "true"
            | "false"
            | "none" => {}
            _ => return false,
        }
        pending.extend(children(part));
    }
    true
}
