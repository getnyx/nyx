//! Capture compact read and blocking witnesses from the same operations used
//! by the other structural rules. Keep request options and receivers out of
//! the per-item masks.
mod api;
mod independent;

use super::*;
use api::Api;
use async_work::{Actual, Block, Blocking, Guard, Invocation};
use io::{Arguments, Input, Kind, Proofs, Source};

fn only(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = children(node);
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

fn returned(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "parenthesized_expression" => node = parent,
            "return_statement" => return true,
            "arrow_function" => return parent.child_by_field_name("body") == Some(node),
            _ => break,
        }
    }
    false
}

fn positional<'a, 't>(node: Node<'t>, bytes: &'a [u8]) -> Option<Call<'a, 't>> {
    let site = call(node, bytes)?;
    (node.kind() == "call_expression"
        && node.child_by_field_name("optional_chain").is_none()
        && site
            .function
            .child_by_field_name("optional_chain")
            .is_none()
        && site.args.kind() == "arguments"
        && site.args.named_child_count() <= MAX_ARGUMENTS
        && !children(site.args).any(|arg| arg.kind() == "spread_element"))
    .then_some(site)
}

/// Count executed operations even for a constant target. The repeated-read
/// check below independently establishes which input varies by iteration.
pub(super) fn operation(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<OperationKind> {
    let site = positional(node, bytes)?;
    let names = bindings.names;
    let consumed = || async_work::awaited(node) || returned(node);
    if matches!(site.leaf, "query" | "execute")
        && let Some(receiver) = site.receiver
    {
        if !consumed()
            || !matches!(
                (api::resolve(names, receiver, bytes)?, site.leaf),
                (Api::PgClient, "query")
                    | (Api::MysqlPool | Api::MysqlConnection, "query" | "execute")
            )
        {
            return None;
        }
    } else {
        match api::resolve(names, site.function, bytes)? {
            Api::SyncFile(minimum) => {
                return (children(site.args).count() >= minimum).then_some(OperationKind::Blocking);
            }
            api @ (Api::Fetch | Api::FileRead) if consumed() => {
                api::target(site.args, bytes, bindings, api == Api::Fetch)?;
            }
            _ => return None,
        }
    }
    Some(OperationKind::Io)
}

fn eager(function: Node<'_>, node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .take_while(|p| *p != function)
        .all(|p| {
            !matches!(
                p.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
                    | "generator_function"
                    | "generator_function_declaration"
                    | "class"
                    | "class_declaration"
                    | "with_statement"
            )
        })
}

fn eligible(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    op: &Operation,
    facts: &FunctionFacts,
    bindings: &Bindings<'_>,
) -> bool {
    if op.enclosing_loop != op.repeated_by {
        return false;
    }
    let region = if let Some(index) = op.repeated_by {
        let Some(region) = facts.loops.get(usize::from(index)) else {
            return false;
        };
        if matches!(region.bound, Bound::Fixed(n) if n <= local::SMALL) {
            return false;
        }
        let Some(clause) = exact(function, region.span) else {
            return false;
        };
        if clause.kind() != "for_in_statement"
            || !clause
                .child_by_field_name("operator")
                .is_some_and(|n| n.kind() == "of")
            || clause
                .child_by_field_name("right")
                .is_none_or(|source| batched(source, bytes, bindings))
        {
            return false;
        }
        clause
    } else {
        function
    };
    // Skip cache-miss branches and guards that continue or return on a hit.
    // Logical fallbacks and catch paths can also implement a cache.
    for part in std::iter::successors(Some(node), Node::parent).take_while(|p| *p != region) {
        if matches!(
            part.kind(),
            "ternary_expression"
                | "try_statement"
                | "switch_statement"
                | "augmented_assignment_expression"
        ) || part.kind() == "binary_expression"
            && part
                .child_by_field_name("operator")
                .is_some_and(|n| matches!(n.kind(), "&&" | "||" | "??"))
        {
            return false;
        }
        if part.kind() == "if_statement" && cache_test(part, bytes) {
            return false;
        }
        if part.parent().is_some_and(|p| p.kind() == "statement_block")
            && std::iter::successors(part.prev_named_sibling(), Node::prev_named_sibling)
                .take(32)
                .any(|stmt| stmt.kind() == "if_statement" && cache_test(stmt, bytes))
        {
            return false;
        }
    }
    true
}

fn batched(mut source: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    for _ in 0..8 {
        source = peel(source);
        let value = text(source, bytes);
        if value.len() > 4096
            || value
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|name| {
                    matches!(
                        name,
                        "batch" | "batches" | "batched" | "chunks" | "chunk" | "chunked" | "bulk"
                    )
                })
        {
            return true;
        }
        let Some(rhs) = bindings
            .declaration(source)
            .filter(|d| d.kind() == "variable_declarator")
            .and_then(|d| d.child_by_field_name("value"))
        else {
            return false;
        };
        source = rhs;
    }
    true
}

pub(super) fn cache_test(branch: Node<'_>, bytes: &[u8]) -> bool {
    branch.child_by_field_name("condition").is_some_and(|n| {
        let test = text(n, bytes);
        test.len() > 4096
            || test.contains('[')
            || test
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|name| {
                    matches!(
                        name,
                        "has" | "get" | "in" | "cached" | "cache" | "memo" | "hasOwnProperty"
                    )
                })
    })
}

fn actual(bindings: &Bindings<'_>, node: Node<'_>, bytes: &[u8]) -> Actual {
    let node = peel(node);
    if let Value::Param(i) = bindings.value(node)
        && i < 32
    {
        return Actual::Formal(i as u8);
    }
    if node.kind() == "number"
        && text(node, bytes).len() < 64
        && let Ok(n) = text(node, bytes).parse::<f64>()
    {
        return if n == 0.0 {
            Actual::Zero
        } else {
            Actual::Positive
        };
    }
    Actual::literal(node, bytes)
}

pub(super) fn capture(
    function: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    summary: &FuncSummary,
    facts: &FunctionFacts,
    full: bool,
    database: bool,
) -> Proofs {
    let mut proofs = Proofs {
        async_body: arrays::has(function, "async"),
        sources: Vec::new(),
        blocks: Vec::new(),
        arguments: vec![None; facts.operations.len()],
        synchronous: vec![None; facts.operations.len()],
    };
    let language = Language::of(summary);
    let names = bindings.names;
    let actual = |arg| actual(bindings, arg, bytes);
    for (index, op) in facts.operations.iter().enumerate() {
        if !matches!(
            op.kind,
            OperationKind::Call | OperationKind::Io | OperationKind::Blocking
        ) {
            continue;
        }
        let Some(node) = exact(function, op.span) else {
            continue;
        };
        let Some(site) = positional(node, bytes) else {
            continue;
        };
        if !eager(function, node) {
            continue;
        }
        if full
            && op.kind != OperationKind::Io
            && let Some(guard) = Guard::capture(function, node, bytes, false, actual)
        {
            if op.kind == OperationKind::Blocking {
                proofs.blocks.push(Block {
                    op: index as u16,
                    kind: Blocking::EcmaFile(language),
                    guard,
                });
            } else {
                proofs.synchronous[index] =
                    Some(Box::new(Invocation::new(guard, site.args, actual)));
            }
        }
        if op.kind == OperationKind::Blocking
            || !eligible(function, node, bytes, op, facts, bindings)
        {
            continue;
        }
        let awaited = async_work::awaited(node);
        let independent = || {
            full && proofs.async_body
                && awaited
                && independent::check(function, node, bytes, op, facts)
        };
        if op.kind == OperationKind::Call {
            let inputs = children(site.args)
                // A generic helper can hide the actual request method
                // or a shared file offset that is visible only at its caller.
                .map(|arg| {
                    if api::opaque_target(arg, bindings) {
                        Input::default()
                    } else {
                        bindings.input(arg)
                    }
                })
                .collect::<Vec<_>>();
            if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
                proofs.arguments[index] = Some(Box::new(Arguments {
                    // Forwarding a promise also preserves consumption by
                    // the next caller, even in a non-async wrapper.
                    awaited: awaited || returned(node),
                    inputs,
                    independent: independent(),
                }));
            }
            continue;
        }
        // The cost walk recognizes executed I/O regardless of review mode.
        // Tokenize SQL and validate its SELECT binds only for database review.
        let (kind, input) = if matches!(site.leaf, "query" | "execute") && site.receiver.is_some() {
            if !database {
                continue;
            }
            let Some(binds) = site
                .receiver
                .and_then(|receiver| api::resolve(names, receiver, bytes))
                .and_then(|receiver| api::query(receiver, &site, bytes))
            else {
                continue;
            };
            let mut input = Input::default();
            for arg in children(binds) {
                let dep = bindings.input(arg);
                input.items |= dep.items;
                input.params |= dep.params;
            }
            (Kind::EcmaQuery(language), input)
        } else {
            if !full {
                continue;
            }
            let kind = match api::resolve(names, site.function, bytes) {
                Some(Api::Fetch) => Kind::EcmaHttp(language),
                Some(Api::FileRead) if awaited => Kind::EcmaFile(language),
                _ => continue,
            };
            let Some(target) = children(site.args).next() else {
                continue;
            };
            (kind, bindings.input(target))
        };
        if input != Input::default() {
            let independent = (kind.file_read() || kind.network()) && independent();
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
