//! A function-local identity for triage, including AST-only scans. Stable
//! hashes used in baselines retain their existing rule/path/line/column scheme.

use crate::cfg::FileCfg;
use crate::commands::scan::Diag;
use std::collections::HashMap;
use tree_sitter::{Point, Tree};

pub(crate) fn identify_sites(diags: &mut [Diag], file: &FileCfg, tree: &Tree, bytes: &[u8]) {
    let mut candidates = diags
        .iter_mut()
        .filter(|d| {
            crate::advisory::is_performance_rule(&d.id)
                || d.evidence
                    .as_ref()
                    .is_some_and(|ev| ev.performance.is_some())
        })
        .peekable();
    if candidates.peek().is_none() {
        return;
    }
    // FuncKey.disambig is a file-wide DFS index. Only equally named siblings
    // should affect one another when an unrelated function is inserted.
    let mut by_span = HashMap::new();
    let mut occurrences = HashMap::new();
    let mut bodies = file.function_bodies().iter().collect::<Vec<_>>();
    bodies.sort_unstable_by_key(|b| b.meta.span.0);
    for body in bodies {
        if let Some(key) = &body.meta.func_key {
            let ordinal = occurrences
                .entry((&key.container, &key.name, key.arity, key.kind))
                .or_insert(0u32);
            by_span.insert(body.meta.span, (key, *ordinal));
            *ordinal += 1;
        }
    }
    let root = tree.root_node();
    for d in candidates {
        if d.line == 0 || d.col == 0 || !d.finding_id.is_empty() {
            continue;
        }
        let start = Point::new(d.line - 1, d.col - 1);
        let Some(node) =
            root.named_descendant_for_point_range(start, Point::new(start.row, start.column + 1))
        else {
            continue;
        };
        let mut parents = std::iter::successors(Some(node), |node| node.parent());
        let Some((function, (key, ordinal))) = parents.find_map(|n| {
            by_span
                .get(&(n.start_byte(), n.end_byte()))
                .map(|k| (n, *k))
        }) else {
            continue;
        };
        // The project path is part of the outer fingerprint. Including the
        // absolute namespace here would break portability across checkouts.
        let mut hash = blake3::Hasher::new();
        for part in [&d.id, &key.container, &key.name] {
            hash.update(part.as_bytes());
            hash.update(&[0]);
        }
        hash.update(key.kind.as_str().as_bytes());
        hash.update(&(key.arity.unwrap_or_default() as u64).to_le_bytes());
        hash.update(&ordinal.to_le_bytes());
        hash.update(&((start.row - function.start_position().row) as u64).to_le_bytes());
        hash.update(&(start.column as u64).to_le_bytes());
        // Membership tests and explicit scans need not contain a call.
        // Avoid transferring a decision to a different operation at this site.
        if let Some(op) = d.evidence.as_ref().and_then(|ev| ev.performance.as_ref())
            && let Some(source) =
                bytes.get(op.operation_span.start as usize..op.operation_span.end as usize)
        {
            hash.update(source);
            if let Some(recursion) = &op.recursion {
                for branch in recursion.branches.iter().skip(1) {
                    let span = branch.span;
                    if let Some(peer) = bytes.get(span.start as usize..span.end as usize) {
                        hash.update(&[0]);
                        hash.update(peer);
                    }
                }
            }
        } else if let Some(call) = std::iter::successors(Some(node), |n| n.parent())
            .take_while(|n| *n != function)
            .find(|n| matches!(n.kind(), "call" | "call_expression"))
        {
            hash.update(&bytes[call.byte_range()]);
        }
        d.finding_id = format!("perf-{}", &hash.finalize().to_hex()[..32]);
    }
}
