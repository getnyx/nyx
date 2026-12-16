//! Per-item synchronous reads. Keep only loop and formal indices in the
//! persistent evidence, including for request URLs and prepared statements.
mod api;
mod independent;

use super::*;
use io::{Arguments, Input, Kind, Proofs, Source};

pub(super) fn operation(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<OperationKind> {
    let site = call(node, bytes)?;
    api::classify(node, &site, bytes, bindings)?;
    Some(OperationKind::Io)
}

fn source(clause: Node<'_>) -> Option<Node<'_>> {
    match clause.kind() {
        "enhanced_for_statement" => clause.child_by_field_name("value"),
        "for_statement" => {
            let test = peel(clause.child_by_field_name("condition")?);
            let length = peel(test.child_by_field_name("right")?);
            length.child_by_field_name("object")
        }
        _ => None,
    }
}

fn batched(mut node: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    for _ in 0..8 {
        node = peel(node);
        let raw = text(node, bytes);
        if raw.len() > 4096 || node.kind() == "array_creation_expression" {
            return true;
        }
        let name = raw.to_ascii_lowercase();
        if ["batch", "chunk", "bulk", "partition"]
            .iter()
            .any(|word| name.contains(word))
        {
            return true;
        }
        if node.kind() != "identifier" {
            return false;
        }
        let Some(init) = bindings.initializer(node) else {
            return false;
        };
        node = init;
    }
    true
}

fn guarded(scope: Node<'_>, bytes: &[u8]) -> bool {
    let mut pending = vec![scope];
    while let Some(n) = pending.pop() {
        match n.kind() {
            "lambda_expression" | "class_body" => continue,
            "enhanced_for_statement" | "for_statement" | "while_statement" | "do_statement"
                if n != scope =>
            {
                continue;
            }
            "synchronized_statement" => return true,
            "if_statement" | "ternary_expression" => {
                if let Some(condition) = n.child_by_field_name("condition") {
                    let raw = text(condition, bytes);
                    if raw.len() > 4096
                        || raw.split(|c: char| !c.is_alphanumeric()).any(|word| {
                            matches!(
                                word,
                                "contains"
                                    | "containsKey"
                                    | "get"
                                    | "getIfPresent"
                                    | "getOrDefault"
                                    | "hit"
                                    | "found"
                                    | "seen"
                                    | "memo"
                                    | "exists"
                            ) || word.to_ascii_lowercase().contains("cache")
                        })
                    {
                        return true;
                    }
                }
            }
            "method_invocation"
                if call(n, bytes).is_some_and(|site| {
                    matches!(
                        site.leaf,
                        "acquire"
                            | "tryAcquire"
                            | "lock"
                            | "tryLock"
                            | "sleep"
                            | "wait"
                            | "await"
                            | "park"
                            | "parkNanos"
                            | "take"
                            | "computeIfAbsent"
                            | "putIfAbsent"
                            | "addBatch"
                            | "executeBatch"
                    )
                }) =>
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
    bytes: &[u8],
    bindings: &Bindings<'_>,
    region: Option<&LoopFact>,
) -> bool {
    let scope = if let Some(region) = region {
        if region.bound != Bound::Length(region.input) {
            return false;
        }
        let Some(clause) = exact(function, region.span) else {
            return false;
        };
        let Some(input) = source(clause) else {
            return false;
        };
        if batched(input, bytes, bindings) {
            return false;
        }
        clause
    } else {
        function
    };
    !guarded(scope, bytes)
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
    if children(function).any(|n| n.kind() == "modifiers" && has(n, "synchronized")) {
        return proofs;
    }
    let mut regions = vec![None; facts.loops.len() + 1];
    for (index, op) in facts.operations.iter().enumerate() {
        if !matches!(op.kind, OperationKind::Call | OperationKind::Io)
            || op.enclosing_loop != op.repeated_by
        {
            continue;
        }
        let Some(node) = exact(function, op.span) else {
            continue;
        };
        let Some(site) = call(node, bytes) else {
            continue;
        };
        let i = op.repeated_by.map_or(facts.loops.len(), usize::from);
        if !*regions[i]
            .get_or_insert_with(|| eligible(function, bytes, bindings, facts.loops.get(i)))
            || std::iter::successors(node.parent(), Node::parent)
                .take_while(|p| *p != function)
                .any(|p| {
                    matches!(
                        p.kind(),
                        "switch_expression"
                            | "synchronized_statement"
                            | "lambda_expression"
                            | "class_body"
                    )
                })
        {
            continue;
        }
        let independent = || full && independent::check(function, node, bytes, bindings, op, facts);
        if op.kind == OperationKind::Call {
            let inputs = children(site.args)
                .map(|arg| api::input(arg, bytes, bindings).unwrap_or_default())
                .collect::<Vec<_>>();
            if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
                proofs.arguments[index] = Some(Box::new(Arguments {
                    awaited: false,
                    independent: independent(),
                    inputs,
                }));
            }
        } else if let Some((kind, input)) = api::classify(node, &site, bytes, bindings)
            && input != Input::default()
            && (if kind == Kind::JavaQuery {
                database
            } else {
                full
            })
        {
            // A shared client can carry session state between requests.
            let independent = kind == Kind::JavaFile && independent();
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
