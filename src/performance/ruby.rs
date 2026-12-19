//! Ruby iterator blocks execute in the enclosing method. Analyze that source
//! once, even when the lowering also emits individual closure summaries.
mod bindings;
mod guards;
mod patterns;
mod reads;
mod walk;

use super::{
    extract::{MAX_ARGUMENTS, MAX_DEPTH, MAX_LOOPS, MAX_NODES, MAX_OPERATIONS},
    flow::Flow,
    io,
    local::{self, CallProof, Export, ExportKind, Measure, Report},
    model::*,
    project,
    syntax::*,
};
use crate::{commands::scan::Diag, summary::FuncSummary, utils::Config};
use bindings::Bindings;
use std::path::Path;
use tree_sitter::Node;
pub(super) use walk::analyze;

fn exact(function: Node<'_>, pos: Span) -> Option<Node<'_>> {
    function
        .named_descendant_for_byte_range(pos.start as usize, pos.end as usize)
        .filter(|n| Span::from(*n) == pos)
}

fn only(n: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(n);
    let one = parts.next()?;
    parts.next().is_none().then_some(one)
}

fn has(n: Node<'_>, kind: &str) -> bool {
    n.children(&mut n.walk()).any(|op| op.kind() == kind)
}

pub(super) fn args(list: Node<'_>) -> Option<Vec<Node<'_>>> {
    if list.kind() != "argument_list" || list.named_child_count() > MAX_ARGUMENTS {
        return None;
    }
    children(list)
        .map(|v| {
            (!matches!(
                v.kind(),
                "pair"
                    | "splat_argument"
                    | "hash_splat_argument"
                    | "block_argument"
                    | "forward_argument"
            ))
            .then_some(v)
        })
        .collect()
}

fn method<'a>(n: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    if n.kind() != "call" || has(n, "&.") {
        return None;
    }
    Some(text(n.child_by_field_name("method")?, bytes))
}

fn empty_args(n: Node<'_>) -> bool {
    n.child_by_field_name("arguments")
        .is_none_or(|list| children(list).next().is_none())
}

fn export(function: Node<'_>, bytes: &[u8], i: usize, op: &Operation) -> Option<Export> {
    if !matches!(op.units, Bound::Length(Value::Param(_))) {
        return None;
    }
    let kind = match op.kind {
        OperationKind::LinearScan => match method(exact(function, op.span)?, bytes)? {
            "index" | "find_index" | "rindex" => ExportKind::Position,
            _ => ExportKind::Search,
        },
        OperationKind::Compute => match method(exact(function, op.span)?, bytes)? {
            "sum" => ExportKind::Sum,
            "min" => ExportKind::Min,
            "max" => ExportKind::Max,
            _ => return None,
        },
        OperationKind::Copy => ExportKind::ReadCopy,
        _ => return None,
    };
    Some(Export {
        op: i as u16,
        kind,
        fixed_probe: false,
    })
}

pub(super) fn proofs(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
    summary: &FuncSummary,
    facts: &FunctionFacts,
    file: &io::File<'_, '_>,
) -> (Vec<Export>, Vec<CallProof>, io::Proofs) {
    let mut bindings = Bindings::new(function, bytes, imports, summary);
    for (i, region) in facts.loops.iter().enumerate() {
        if let Some(node) = exact(function, region.span) {
            bindings.bind(node, i as u16);
        }
    }
    let reads = reads::capture(function, bytes, &bindings, facts, file.full, file.database);
    let (exports, proofs) =
        project::simple_proofs(facts, file.full, |i, op| export(function, bytes, i, op));
    (exports, proofs, reads)
}

pub(super) fn review(
    function: Node<'_>,
    bytes: &[u8],
    summary: &FuncSummary,
    facts: &FunctionFacts,
    cfg: &Config,
    findings: &mut Vec<Diag>,
) {
    let path = Path::new(&summary.file_path);
    for (i, op) in facts.operations.iter().enumerate() {
        let Some(index) = op.repeated_by.filter(|i| Some(*i) == op.enclosing_loop) else {
            continue;
        };
        let Some(region) = facts.loops.get(index as usize) else {
            continue;
        };
        if matches!(region.bound, Bound::Fixed(n) if n <= local::SMALL) {
            continue;
        }
        let report = Report {
            summary,
            region,
            site: op.span,
            units: op.units,
            conditional: op.conditional,
            trace: vec![],
        };
        let d = match op.kind {
            OperationKind::Rebuild => {
                let width = if let Bound::Fixed(n) = op.units {
                    u32::try_from(n).ok()
                } else {
                    None
                };
                let advice = local::Advice {
                    operation: "rebuilds the accumulated array on every append".into(),
                    suggestion: "Use << for one element or concat for a group on the local array. Preserve order and avoid changing snapshots retained elsewhere.".into(),
                };
                report.render(
                    path,
                    "perf.ruby.growing_concatenation",
                    Measure::Growth(width),
                    advice,
                )
            }
            OperationKind::Launch => {
                let advice = local::Advice {
                    operation: "starts a thread per item without a visible limit on outstanding threads".into(),
                    suggestion: "Use a fixed worker pool and a bounded queue. Preserve ordering, exception handling and completion before consuming results.".into(),
                };
                let mut d =
                    report.render(path, "perf.ruby.unbounded_threads", Measure::Launch, advice);
                if let Some(work) = d.evidence.as_mut().and_then(|ev| ev.performance.as_mut()) {
                    work.async_pattern = Some(AsyncPattern::ThreadLaunch)
                }
                d
            }
            _ => {
                if facts.mutated.contains(&op.subject) {
                    continue;
                }
                let Some(witness) = export(function, bytes, i, op) else {
                    continue;
                };
                let Some(d) = report.render_export(witness) else {
                    continue;
                };
                d
            }
        };
        if !cfg.analysis.disabled_rules.contains(&d.id) {
            findings.push(d)
        }
    }
}

pub(super) fn render(report: Report<'_>, witness: Export, name: &str) -> Option<Diag> {
    use ExportKind::*;
    let (id, operation, suggestion) = match witness.kind {
        Search | Position => (
            "perf.ruby.repeated_linear_search",
            format!("can scan `{name}` for every lookup"),
            if witness.kind == Position {
                "Consider indexing positions on first use. Preserve first or last match, nil for misses and == comparisons. Hash keys use eql? instead."
            } else {
                "Consider a membership index on first use if hash and eql? preserve the original == comparisons. Keep input order and duplicates."
            },
        ),
        Min | Max | Sum => (
            "perf.ruby.invariant_computation",
            format!(
                "recomputes the {} of `{name}`",
                match witness.kind {
                    Min => "minimum",
                    Max => "maximum",
                    _ => "sum",
                }
            ),
            "Reuse the first result if elements remain stable and the calculation has no side effects. Preserve empty inputs and exception timing.",
        ),
        ReadCopy => (
            "perf.ruby.repeated_allocation",
            format!("copies `{name}` for a read"),
            "Reuse the transformed array after its first read or index the input directly. Preserve order, negative indices and out-of-range behavior.",
        ),
        _ => return None,
    };
    let path = Path::new(&report.summary.file_path);
    Some(report.render(
        path,
        id,
        Measure::Uniform(witness.kind),
        local::Advice {
            operation,
            suggestion: suggestion.into(),
        },
    ))
}
