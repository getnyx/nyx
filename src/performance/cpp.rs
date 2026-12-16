//! C++ preview for concrete standard-library ranges and free functions.
mod bindings;
mod conditions;
mod memory;
mod patterns;
mod reads;
mod resources;
mod walk;

use super::{
    c_family::{args, exact, has, only},
    extract::{MAX_DEPTH, MAX_LOOPS, MAX_NODES},
    flow::Flow,
    io,
    local::{Advice, CallProof, Export, ExportKind, Measure, Report},
    model::*,
    project,
    syntax::*,
};
use crate::{commands::scan::Diag, summary::FuncSummary, utils::Config};
use bindings::{Bindings, Shape};
use std::path::Path;
use tree_sitter::Node;
pub(super) use walk::analyze;

fn export(index: usize, op: &Operation) -> Option<Export> {
    if !matches!(op.units, Bound::Length(Value::Param(_))) {
        return None;
    }
    let kind = match (op.kind, op.collection) {
        (OperationKind::LinearScan, Collection::Text) => ExportKind::Position,
        (OperationKind::LinearScan, Collection::Sequence) => ExportKind::Search,
        (OperationKind::Compute, _) => ExportKind::Sum,
        (OperationKind::Copy, Collection::Text) => ExportKind::ReadCopy,
        (OperationKind::Copy, Collection::Sequence) => ExportKind::Copy,
        _ => return None,
    };
    Some(Export {
        op: index as u16,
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
    let Some(mut bindings) = Bindings::new(function, bytes, imports, summary) else {
        return Default::default();
    };
    for (i, region) in facts.loops.iter().enumerate() {
        if exact(function, region.span)
            .and_then(|n| bindings.bind(n, i as u16, region.input))
            .is_none()
        {
            return Default::default();
        }
    }
    let reads = reads::capture(function, bytes, &bindings, facts, file.full, file.database);
    let clean = file.full
        && !bindings.opaque
        && facts.mutated.is_empty()
        && facts
            .operations
            .iter()
            .filter(|op| op.kind == OperationKind::Call)
            .count()
            <= 1
        // Unknown argument types can add overloads by argument-dependent
        // lookup, even if the searched vector itself is unambiguous.
        && facts.operations.iter().all(|op| match op.kind {
            OperationKind::Call => op.arguments.iter().all(|&id| {
                matches!(id, Value::Param(_) | Value::Item(_))
                    && bindings.shape(id) != Shape::Other
            }),
            OperationKind::LinearScan | OperationKind::Compute => true,
            _ => false,
        });
    let (exports, mut proofs) = project::simple_proofs(facts, clean, |i, op| {
        if op.conditional { None } else { export(i, op) }
    });
    for proof in &mut proofs {
        let call = &facts.operations[proof.op as usize];
        for (i, id) in call.arguments.iter().enumerate() {
            if bindings.shape(*id).item().is_none() {
                proof.stable &= !(1u32 << i);
            }
        }
    }
    proofs.retain(|p| !facts.operations[p.op as usize].conditional);
    (exports, proofs, reads)
}

pub(super) fn review(
    summary: &FuncSummary,
    facts: &FunctionFacts,
    cfg: &Config,
    findings: &mut Vec<Diag>,
) {
    let path = Path::new(&summary.file_path);
    for (i, op) in facts.operations.iter().enumerate() {
        let Some(region) = op.repeated_by.and_then(|r| facts.loops.get(r as usize)) else {
            continue;
        };
        if !matches!(region.bound, Bound::Length(Value::Param(_))) {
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
        let diag = match op.kind {
            OperationKind::Allocate => report.render(
                path,
                "perf.cpp.repeated_allocation",
                Measure::CppItemCopy,
                Advice {
                    operation: "copies each string into a range variable for a read-only operation".into(),
                    suggestion: "Use const auto& for the loop variable if no separate string is needed. Check lifetimes and preserve the iteration order.".into(),
                },
            ),
            OperationKind::Rebuild => {
                let width = match op.units {
                    Bound::Fixed(k) => u32::try_from(k).ok(),
                    _ => None,
                };
                report.render(
                    path,
                    "perf.cpp.growing_concatenation",
                    Measure::Growth(width),
                    Advice {
                        operation: "rebuilds the accumulated string with operator+ on each append".into(),
                        suggestion: "Consider += or append on the existing string. Reserve capacity when the final size is known and preserve the order of the chunks.".into(),
                    },
                )
            }
            OperationKind::Launch => {
                let mut diag = report.render(
                    path,
                    "perf.cpp.unbounded_threads",
                    Measure::Launch,
                    Advice {
                        operation: "attempts to start a thread per item before joining the group".into(),
                        suggestion: "Consider a bounded worker pool. Preserve input lifetimes, exception handling and completion before results are consumed.".into(),
                    },
                );
                if let Some(work) = diag.evidence.as_mut().and_then(|ev| ev.performance.as_mut()) {
                    work.async_pattern = Some(AsyncPattern::ThreadLaunch);
                }
                diag
            }
            _ => {
                let Some(d) = export(i, op).and_then(|e| report.render_export(e)) else {
                    continue;
                };
                d
            }
        };
        if !cfg.analysis.disabled_rules.contains(&diag.id) {
            findings.push(diag);
        }
    }
}

pub(super) fn render(report: Report<'_>, witness: Export, name: &str) -> Option<Diag> {
    let path = Path::new(&report.summary.file_path);
    let (id, operation, suggestion) = match witness.kind {
        ExportKind::Search => (
            "perf.cpp.repeated_linear_search",
            format!("can scan every element of `{name}` for each lookup"),
            "Consider indexing the values on first use. Preserve equality, multiplicities, the original match order and the missing result. Measure index construction and memory costs.",
        ),
        ExportKind::Position => (
            "perf.cpp.repeated_linear_search",
            format!("can scan every character of `{name}` for each lookup"),
            "Consider a table indexed by unsigned character. Preserve embedded zeros, the first or last position, counts and the missing result when needed.",
        ),
        ExportKind::Sum => (
            "perf.cpp.invariant_computation",
            format!("repeats a reduction over unchanged `{name}`"),
            "Compute the result once on first use. Preserve the empty range result, evaluation order and iterator validity.",
        ),
        ExportKind::Copy | ExportKind::ReadCopy => (
            "perf.cpp.repeated_allocation",
            format!("copies `{name}` just to read its size or emptiness"),
            "Query the original container directly or bind a const reference. Keep a copy if an independent lifetime or snapshot is required.",
        ),
        _ => return None,
    };
    Some(report.render(
        path,
        id,
        Measure::Uniform(witness.kind),
        Advice {
            operation,
            suggestion: suggestion.into(),
        },
    ))
}
