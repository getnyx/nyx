//! Per-item C reads. Bind the path, configured URL or lookup key, never
//! the stream, transfer handle, connection or prepared statement.
mod sequence;

use super::*;
use io::{Arguments, Input, Kind, Proofs, Source};
use sequence::Sequence;

// A single local alias can stand for a path or key. Calls, casts and
// pointer arithmetic do not establish that the item actually survives.
fn input(node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> Option<Input> {
    let mut result = Input::default();
    let mut pending = vec![node];
    for _ in 0..32 {
        let Some(next) = pending.pop() else {
            return Some(result);
        };
        let n = peel(next);
        match n.kind() {
            "identifier" => {
                let name = text(n, bytes);
                // In particular, a second declaration can hide an induction
                // variable inside the loop even when its spelling matches.
                bindings.declared(n)?;
                let name = name.to_ascii_lowercase();
                if ["batch", "bulk", "chunk", "partition"]
                    .iter()
                    .any(|word| name.contains(word))
                {
                    return None;
                }
                match bindings.value(n) {
                    Value::Param(i) => result.params |= 1u32.checked_shl(i)?,
                    Value::Item(i) => result.items |= 1u64.checked_shl(i.into())?,
                    Value::Local(_) => pending.push(bindings.initializer(n)?),
                    Value::Unknown => return None,
                }
            }
            "subscript_expression" => {
                pending.push(n.child_by_field_name("argument")?);
                pending.push(n.child_by_field_name("index")?);
            }
            "string_literal" | "number_literal" | "null" | "char_literal" => {}
            _ => return None,
        }
    }
    None
}

pub(super) fn operation(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<OperationKind> {
    let site = builtin(node, bindings)?;
    if !matches!(site.leaf, "fopen" | "curl_easy_perform" | "sqlite3_step") {
        return None;
    }
    Sequence::at(node, bytes, bindings)?.source(node, &site, bytes, bindings)?;
    Some(OperationKind::Io)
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
    for (index, op) in facts.operations.iter().enumerate() {
        if !matches!(op.kind, OperationKind::Call | OperationKind::Io)
            || op.conditional
            || op.enclosing_loop != op.repeated_by
        {
            continue;
        }
        if let Some(i) = op.repeated_by {
            let region = &facts.loops[usize::from(i)];
            if region.parent.is_some()
                || region.early_exit
                || region.conditional
                || !matches!(region.bound, Bound::Scalar(Value::Param(_)))
            {
                continue;
            }
        }
        let Some(node) = exact(function, op.span) else {
            continue;
        };
        let Some(site) = call(node, bytes) else {
            continue;
        };
        if site.function.kind() != "identifier"
            || op.kind == OperationKind::Call && bindings.names.builtin(site.leaf)
        {
            continue;
        }
        let Some(sequence) = Sequence::at(node, bytes, bindings) else {
            continue;
        };
        if op.kind == OperationKind::Call {
            if !sequence.forwards(node) {
                continue;
            }
            let Some(values) = args(site.args) else {
                continue;
            };
            let Some(inputs) = values
                .into_iter()
                .map(|v| input(v, bytes, bindings))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
                proofs.arguments[index] = Some(Box::new(Arguments {
                    awaited: false,
                    independent: full,
                    inputs,
                }));
            }
        } else if let Some((kind, input)) = sequence.source(node, &site, bytes, bindings)
            && input != Input::default()
            && (if kind == Kind::CQuery { database } else { full })
        {
            proofs.sources.push(Source {
                op: index as u16,
                kind,
                input,
                independent: kind.file_read(),
            });
        }
    }
    proofs
}
