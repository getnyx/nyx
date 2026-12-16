//! Per-item Ruby reads, including arguments forwarded to a helper.
mod api;
mod independent;

use super::*;
use io::{Arguments, Input, Kind, Proofs, Source};
use patterns::body;

pub(super) fn operation(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<OperationKind> {
    api::classify(node, bytes, bindings)?;
    Some(OperationKind::Io)
}

fn fresh_output(var: Node<'_>, bindings: &Bindings<'_>) -> bool {
    bindings
        .initializer(var)
        .is_some_and(|v| matches!(v.kind(), "array" | "hash") && children(v).next().is_none())
}

// Look on both sides of each read for a cache check, explicit pacing or
// synchronization. Examine nested iterators separately in their own regions.
fn guarded(scope: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    let mut pending = vec![scope];
    while let Some(n) = pending.pop() {
        match n.kind() {
            "method" | "singleton_method" | "lambda" | "block" | "do_block" | "for" => continue,
            // A path, URI or field can change without rebinding its variable.
            "assignment" | "operator_assignment"
                if has(n, "||=")
                    || n.child_by_field_name("left").is_some_and(|lhs| {
                        lhs.kind() != "identifier"
                            && !lhs
                                .child_by_field_name("object")
                                .is_some_and(|obj| fresh_output(obj, bindings))
                    }) =>
            {
                return true;
            }
            "call"
                if n.child_by_field_name("method").is_some_and(|m| {
                    let name = text(m, bytes);
                    matches!(name, "replace" | "clear" | "setbyte" | "concat" | "prepend")
                        || name.ends_with('!') && name != "find_by!"
                }) =>
            {
                return true;
            }
            "binary"
                if has(n, "||")
                    || has(n, "or")
                    || has(n, "<<")
                        && !n
                            .child_by_field_name("left")
                            .is_some_and(|v| fresh_output(v, bindings)) =>
            {
                return true;
            }
            _ if guards::branch(n)
                && n.child_by_field_name("condition")
                    .is_some_and(|v| guards::cached(v, bindings)) =>
            {
                return true;
            }
            // Ruby can omit the parentheses on a zero-argument call.
            "identifier"
                if matches!(
                    text(n, bytes),
                    "sleep" | "wait" | "acquire" | "throttle" | "synchronize" | "lock" | "flock"
                ) =>
            {
                return true;
            }
            _ => {}
        }
        pending.extend(children(n));
    }
    false
}

fn eligible(
    function: Node<'_>,
    region: &LoopFact,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<()> {
    if !matches!(region.input, Value::Param(_)) || region.bound != Bound::Length(region.input) {
        return None;
    }
    let clause = exact(function, region.span)?;
    let mut source = match clause.kind() {
        "call" => clause.child_by_field_name("receiver")?,
        "for" => only(clause.child_by_field_name("value")?)?,
        _ => return None,
    };
    for _ in 0..12 {
        if source.kind() != "identifier" || source.byte_range().len() > 256 {
            return None;
        }
        let name = text(source, bytes).to_ascii_lowercase();
        if ["batch", "chunk", "bulk", "partition"]
            .iter()
            .any(|word| name.contains(word))
        {
            return None;
        }
        let Some(rhs) = bindings.initializer(source) else {
            return (!guarded(body(clause)?, bytes, bindings)).then_some(());
        };
        source = rhs;
    }
    None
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
        sources: Vec::new(),
        blocks: Vec::new(),
        synchronous: vec![None; facts.operations.len()],
        async_body: false,
        arguments: vec![None; facts.operations.len()],
    };
    let candidate = |op: &Operation| {
        matches!(op.kind, OperationKind::Call | OperationKind::Io)
            && op.enclosing_loop == op.repeated_by
    };
    if !facts.operations.iter().any(candidate)
        || function
            .child_by_field_name("body")
            .is_none_or(|n| guarded(n, bytes, bindings))
    {
        return proofs;
    }
    let mut regions = vec![None; facts.loops.len()];
    for (index, op) in facts.operations.iter().enumerate() {
        if !candidate(op) {
            continue;
        }
        if let Some(i) = op.repeated_by.map(usize::from)
            && !*regions[i].get_or_insert_with(|| {
                eligible(function, &facts.loops[i], bytes, bindings).is_some()
            })
        {
            continue;
        }
        let Some(node) = exact(function, op.span) else {
            continue;
        };
        let independent = || full && independent::check(function, node, bytes, bindings, op, facts);
        if op.kind == OperationKind::Call {
            let Some(values) = call(node, bytes).and_then(|c| args(c.args)) else {
                continue;
            };
            let Some(inputs) = values
                .into_iter()
                .map(|arg| api::argument(arg, bytes, bindings))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
                proofs.arguments[index] = Some(Box::new(Arguments {
                    inputs,
                    independent: independent(),
                    awaited: false,
                }));
            }
        } else if let Some((kind, input)) = api::classify(node, bytes, bindings)
            && input != Input::default()
            && (if kind == Kind::RubyQuery {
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
