//! Item-dependent PHP stream reads and prepared SELECT executions.
mod api;
mod independent;

use super::*;
use io::{Arguments, Input, Kind, Proofs, Source};

pub(super) fn operation(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<OperationKind> {
    api::classify(node, bytes, bindings)?;
    Some(OperationKind::Io)
}

fn source<'t>(clause: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    match clause.kind() {
        "foreach_statement" => children(clause).next().map(peel),
        "for_statement" => {
            // The loop bound already proves a count of the input array.
            let test = peel(clause.child_by_field_name("condition")?);
            let count = call(peel(test.child_by_field_name("right")?), bytes)?;
            args(count.args)?.first().copied()
        }
        _ => None,
    }
}

fn eligible(
    function: Node<'_>,
    region: &LoopFact,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<()> {
    if region.bound != Bound::Length(region.input) || !bindings.array(region.input) {
        return None;
    }
    let clause = exact(function, region.span)?;
    let mut input = source(clause, bytes)?;
    for _ in 0..8 {
        let name = text(input, bytes);
        if input.kind() != "variable_name" || name.len() > 4096 {
            return None;
        }
        let name = name.to_ascii_lowercase();
        if ["batch", "chunk", "bulk", "partition"]
            .iter()
            .any(|word| name.contains(word))
        {
            return None;
        }
        let Some(init) = bindings.initializer(input) else {
            return (!guarded(clause, bytes, bindings)).then_some(());
        };
        input = peel(init);
    }
    None
}

// Check both sides of an operation, including an earlier cache hit that
// skips the iteration, or a delay after each request.
fn guarded(scope: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    let mut pending = vec![scope];
    while let Some(n) = pending.pop() {
        match n.kind() {
            "anonymous_function" | "arrow_function" | "anonymous_class" => continue,
            "function_definition"
            | "method_declaration"
            | "foreach_statement"
            | "for_statement"
            | "while_statement"
            | "do_statement"
                if n != scope =>
            {
                continue;
            }
            "yield_expression" => return true,
            "binary_expression" if has(n, "??") => return true,
            "augmented_assignment_expression" if has(n, "??=") => return true,
            "if_statement" | "else_if_clause" | "conditional_expression" => {
                if let Some(condition) = n.child_by_field_name("condition") {
                    let raw = text(condition, bytes);
                    if raw.len() > 4096
                        || raw.contains('[')
                        || raw
                            .to_ascii_lowercase()
                            .split(|c: char| !c.is_alphanumeric())
                            .any(|word| {
                                word.contains("cache")
                                    || matches!(word, "hit" | "memo" | "seen" | "found" | "exists")
                            })
                    {
                        return true;
                    }
                }
            }
            "function_call_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression" => {
                let Some(name) = n
                    .child_by_field_name("name")
                    .or_else(|| n.child_by_field_name("function"))
                else {
                    continue;
                };
                let raw = text(name, bytes);
                if raw.len() > 256 {
                    return true;
                }
                let name = bindings
                    .name(n)
                    .unwrap_or_else(|| raw.trim_start_matches('\\').to_ascii_lowercase());
                if matches!(
                    name.as_str(),
                    "sleep"
                        | "usleep"
                        | "time_nanosleep"
                        | "time_sleep_until"
                        | "wait"
                        | "acquire"
                        | "lock"
                        | "flock"
                        | "throttle"
                        | "isset"
                        | "array_key_exists"
                        | "apcu_fetch"
                        | "remember"
                        | "getifpresent"
                        | "stream_context_set_default"
                        | "stream_context_set_option"
                        | "stream_wrapper_register"
                        | "stream_wrapper_unregister"
                ) {
                    return true;
                }
            }
            _ => {}
        }
        pending.extend(children(n));
    }
    false
}

pub(super) fn capture(
    function: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    facts: &FunctionFacts,
    full: bool,
    database: bool,
) -> Proofs {
    let mut proofs = Proofs {
        async_body: false,
        sources: Vec::new(),
        blocks: Vec::new(),
        arguments: vec![None; facts.operations.len()],
        synchronous: vec![None; facts.operations.len()],
    };
    if guarded(function, bytes, bindings) {
        return proofs;
    }
    let mut regions = vec![None; facts.loops.len()];
    for (index, op) in facts.operations.iter().enumerate() {
        if !matches!(op.kind, OperationKind::Call | OperationKind::Io)
            || op.enclosing_loop != op.repeated_by
        {
            continue;
        }
        let Some(node) = exact(function, op.span) else {
            continue;
        };
        if let Some(i) = op.repeated_by.map(usize::from)
            && !*regions[i].get_or_insert_with(|| {
                eligible(function, &facts.loops[i], bytes, bindings).is_some()
            })
        {
            continue;
        }
        if std::iter::successors(node.parent(), Node::parent)
            .take_while(|p| *p != function)
            .any(|p| {
                matches!(
                    p.kind(),
                    "switch_statement"
                        | "match_expression"
                        | "anonymous_function"
                        | "arrow_function"
                        | "anonymous_class"
                )
            })
        {
            continue;
        }
        let independent = || full && independent::check(function, node, bytes, bindings, op, facts);
        if op.kind == OperationKind::Call {
            let Some(values) = call(node, bytes).and_then(|site| args(site.args)) else {
                continue;
            };
            // An unknown prefix could move the varying part into a URL
            // fragment. Never silently turn a failed binding into a constant.
            let Some(inputs) = values
                .into_iter()
                .map(|arg| api::input(arg, bytes, bindings, Some(node)))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
                proofs.arguments[index] = Some(Box::new(Arguments {
                    awaited: false,
                    independent: independent(),
                    inputs,
                }));
            }
        } else if let Some((kind, input)) = api::classify(node, bytes, bindings)
            && input != Input::default()
            && (if kind == Kind::PhpQuery {
                database
            } else {
                full
            })
        {
            let independent = kind.file_read() && independent();
            if !kind.file_read() || independent {
                proofs.sources.push(Source {
                    op: index as u16,
                    kind,
                    input,
                    independent,
                });
            }
        }
    }
    proofs
}
