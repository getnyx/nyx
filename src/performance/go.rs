//! Go structural work shares the function cost model and project pass.
//! Package names, aliases and implicit range bindings are resolved per file.
mod bindings;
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
use bindings::{Bindings, Shape};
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

fn export(function: Node<'_>, bytes: &[u8], i: usize, op: &Operation) -> Option<Export> {
    let kind = match op.kind {
        OperationKind::LinearScan => {
            let n = exact(function, op.span)?;
            if n.kind() == "for_statement" {
                ExportKind::Search
            } else {
                match call(n, bytes)?.leaf {
                    "Contains" => ExportKind::Search,
                    "Index" => ExportKind::Position,
                    "IndexByte" => ExportKind::FirstMatch,
                    _ => return None,
                }
            }
        }
        OperationKind::Compute => match call(exact(function, op.span)?, bytes)?.leaf {
            "Min" => ExportKind::Min,
            "Max" => ExportKind::Max,
            _ => ExportKind::Regex,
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
        if let Some(node) = exact(function, region.span)
            && let Some(clause) = children(node).next()
        {
            bindings.bind(clause, i as u16);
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
                    operation: "rebuilds a growing string for each append".into(),
                    suggestion: "Use a strings.Builder and call String once after the loop. Preserve the order of the writes.".into(),
                };
                report.render(
                    path,
                    "perf.go.growing_concatenation",
                    Measure::Growth(width),
                    advice,
                )
            }
            OperationKind::Launch => {
                let advice = local::Advice {
                    operation: "starts a goroutine for each item without a visible concurrency limit".into(),
                    suggestion: "For large inputs, limit active work before launching each goroutine or use a bounded worker pool. Preserve cancellation and completion semantics.".into(),
                };
                let mut d = report.render(
                    path,
                    "perf.go.unbounded_goroutines",
                    Measure::Launch,
                    advice,
                );
                if let Some(e) = d.evidence.as_mut().and_then(|ev| ev.performance.as_mut()) {
                    e.async_pattern = Some(AsyncPattern::GoroutineLaunch)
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
        Search | Position | FirstMatch => (
            "perf.go.repeated_linear_search",
            format!("scans `{name}` repeatedly for a match"),
            match witness.kind {
                Position => {
                    "Index the first position of each key once in a map. Preserve first matches and return -1 for missing keys."
                }
                FirstMatch => {
                    "Record the first byte offsets once in a lookup table. Preserve -1 for a missing byte."
                }
                _ => {
                    "Build a membership map once before the loop if its memory cost is acceptable. Preserve the input order and duplicate behavior."
                }
            },
        ),
        Min | Max => (
            "perf.go.invariant_computation",
            format!(
                "recomputes the {} of the unchanged slice `{name}`",
                if witness.kind == Min {
                    "minimum"
                } else {
                    "maximum"
                }
            ),
            "Compute the result on first use and reuse it. Preserve behavior when either input is empty.",
        ),
        Regex => (
            "perf.go.invariant_computation",
            "compiles the same regular expression repeatedly".into(),
            "Compile the pattern once and reuse the compiled expression. Preserve error handling and avoid evaluating unused patterns.",
        ),
        ReadCopy => (
            "perf.go.repeated_allocation",
            format!("clones the unchanged slice `{name}` for a read"),
            "Read the length or element directly from the original slice.",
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
