//! Item-dependent, synchronous Go reads. Resolve the API before counting
//! operations, then bind only paths, URLs and positional SQL parameters.
mod api;
mod independent;

use super::*;
use io::{Arguments, Input, Kind, Proofs, Source};

fn positional<'a, 't>(node: Node<'t>, bytes: &'a [u8]) -> Option<Call<'a, 't>> {
    let site = call(node, bytes)?;
    (node.kind() == "call_expression"
        && site.args.named_child_count() <= MAX_ARGUMENTS
        && !children(site.args).any(|arg| arg.kind() == "variadic_argument"))
    .then_some(site)
}

pub(super) fn operation(
    node: Node<'_>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
) -> Option<OperationKind> {
    let site = positional(node, bytes)?;
    api::classify(node, &site, bytes, bindings)?;
    Some(OperationKind::Io)
}

fn iteration<'t>(
    clause: Node<'t>,
    bytes: &[u8],
    bindings: &Bindings<'_>,
    region: &LoopFact,
) -> Option<(Node<'t>, Node<'t>)> {
    let header = children(clause).next()?;
    if header.kind() == "range_clause" {
        return Some((header, header.child_by_field_name("right")?));
    }
    // The loop facts prove a zero-based unit step and a stable bound.
    if header.kind() != "for_clause" || region.bound != Bound::Length(region.input) {
        return None;
    }
    let right = peel(header.child_by_field_name("condition")?).child_by_field_name("right")?;
    let len = call(peel(right), bytes)?;
    let source = only(len.args)?;
    (bindings.builtin(&len, "len") && bindings.value(source) == region.input)
        .then_some((header.child_by_field_name("initializer")?, source))
}

fn batched(mut source: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    for _ in 0..8 {
        source = peel(source);
        let raw = text(source, bytes);
        if source.kind() == "composite_literal"
            || raw.len() > 4096
            || raw.split(|c: char| !c.is_alphanumeric()).any(|word| {
                matches!(
                    word.to_ascii_lowercase().as_str(),
                    "batch" | "batches" | "batched" | "chunk" | "chunks" | "chunked" | "bulk"
                )
            })
        {
            return true;
        }
        if source.kind() != "identifier" {
            return false;
        }
        let Some(init) = bindings.names.initializer(source, raw) else {
            return false;
        };
        source = init;
    }
    true
}

// A cache guard can bind the hit flag in the if or in an earlier statement.
// Do not confuse an HTTP request in the initializer with a cache lookup.
fn cache_test(branch: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    for part in ["initializer", "condition"]
        .into_iter()
        .filter_map(|field| branch.child_by_field_name(field))
    {
        if let Some(rhs) = part.child_by_field_name("right").and_then(only).map(peel)
            && let Some(site) = positional(rhs, bytes)
            && site.leaf == "Get"
            && api::classify(rhs, &site, bytes, bindings).is_some()
        {
            continue;
        }
        let raw = text(part, bytes);
        if raw.len() > 4096
            || raw.contains('[')
            || raw
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| {
                    matches!(
                        word,
                        "cached"
                            | "cache"
                            | "memo"
                            | "hit"
                            | "exists"
                            | "ok"
                            | "found"
                            | "seen"
                            | "loaded"
                            | "Load"
                            | "Get"
                            | "Has"
                            | "Lookup"
                    )
                })
        {
            return true;
        }
    }
    false
}

// Pacing can occur on either side of the read. Walk each region once,
// excluding nested loops and deferred bodies.
fn guarded(region: Node<'_>, bytes: &[u8], bindings: &Bindings<'_>) -> bool {
    let mut pending = vec![region];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "func_literal" | "go_statement" | "defer_statement" => continue,
            "for_statement" if node != region => continue,
            "send_statement" | "select_statement" => return true,
            "unary_expression" if has(node, "<-") => return true,
            "if_statement" if cache_test(node, bytes, bindings) => return true,
            "call_expression" => {
                if let Some(site) = call(node, bytes)
                    && matches!(
                        site.leaf,
                        "Acquire"
                            | "Allow"
                            | "AllowN"
                            | "Delay"
                            | "Lock"
                            | "RLock"
                            | "Sleep"
                            | "Take"
                            | "Wait"
                            | "WaitN"
                            | "WaitUntil"
                    )
                {
                    return true;
                }
            }
            _ => {}
        }
        pending.extend(children(node));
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
        if matches!(region.bound, Bound::Fixed(n) if n <= local::SMALL) {
            return false;
        }
        let Some(clause) = exact(function, region.span) else {
            return false;
        };
        let Some((_, source)) = iteration(clause, bytes, bindings, region) else {
            return false;
        };
        if batched(source, bytes, bindings) {
            return false;
        }
        clause
    } else {
        function
    };
    !guarded(scope, bytes, bindings)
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
    // One eligibility check per loop, plus one for a forwarding body.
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
        let Some(site) = positional(node, bytes) else {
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
                        "expression_switch_statement" | "type_switch_statement"
                    )
                })
        {
            continue;
        }
        let independent = || full && independent::check(function, node, bytes, bindings, op, facts);
        if op.kind == OperationKind::Call {
            let inputs = children(site.args)
                .map(|arg| bindings.input(arg))
                .collect::<Vec<_>>();
            if inputs.len() == op.arguments.len() && inputs.iter().any(|i| *i != Input::default()) {
                proofs.arguments[index] = Some(Box::new(Arguments {
                    awaited: false,
                    independent: independent(),
                    inputs,
                }));
            }
            continue;
        }
        // Only validated calls from operation() reach this branch.
        let (kind, skip) = match site.leaf {
            "Get" if full => (Kind::GoHttp, 0),
            "ReadFile" | "Stat" if full => (Kind::GoFile, 0),
            "Query" | "QueryRow" if database => (Kind::GoQuery, 1),
            "QueryContext" | "QueryRowContext" if database => (Kind::GoQuery, 2),
            _ => continue,
        };
        let mut input = Input::default();
        for arg in children(site.args).skip(skip) {
            let dep = bindings.input(arg);
            input.items |= dep.items;
            input.params |= dep.params;
        }
        if input != Input::default() {
            let independent = kind != Kind::GoQuery && independent();
            if kind != Kind::GoFile || independent {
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
