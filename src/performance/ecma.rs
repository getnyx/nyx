//! Structural cost models shared by JavaScript, JSX, TypeScript and TSX.
//! Carry only bounded, portable witnesses beyond the parsed-file pass.
mod arrays;
mod bindings;
mod reads;
mod walk;

use super::{
    async_work,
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
pub(super) use bindings::jsdoc;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tree_sitter::Node;
pub(super) use walk::analyze;

pub(super) fn supports(lang: &str) -> bool {
    matches!(lang, "javascript" | "typescript")
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub(super) enum Language {
    Javascript,
    Typescript,
}

impl Language {
    fn of(summary: &FuncSummary) -> Self {
        match summary.lang.as_str() {
            "javascript" => Self::Javascript,
            "typescript" => Self::Typescript,
            _ => unreachable!("expected a JavaScript or TypeScript body"),
        }
    }
}

pub(super) fn exits(n: Node<'_>) -> bool {
    let n = if n.kind() == "statement_block" {
        children(n).next().unwrap_or(n)
    } else {
        n
    };
    matches!(
        n.kind(),
        "return_statement" | "throw_statement" | "break_statement"
    )
}

fn exact(function: Node<'_>, pos: Span) -> Option<Node<'_>> {
    function
        .named_descendant_for_byte_range(pos.start as usize, pos.end as usize)
        .filter(|n| Span::from(*n) == pos)
}

fn export(function: Node<'_>, bytes: &[u8], op: &Operation, i: usize) -> Option<Export> {
    let kind = match op.kind {
        OperationKind::LinearScan => match call(exact(function, op.span)?, bytes)?.leaf {
            "includes" => ExportKind::Search,
            "indexOf" => ExportKind::Position,
            _ => return None,
        },
        OperationKind::Copy => ExportKind::ReadCopy,
        OperationKind::Compute => ExportKind::Sum,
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
        if let Some(clause) =
            exact(function, region.span).filter(|n| n.kind() == "for_in_statement")
        {
            bindings.bind(clause, i as u16);
        }
    }
    let reads = reads::capture(
        function,
        bytes,
        &bindings,
        summary,
        facts,
        file.full,
        file.database,
    );
    let (exports, proofs) =
        project::simple_proofs(facts, file.full, |i, op| export(function, bytes, op, i));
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
    for (i, op) in facts.operations.iter().enumerate() {
        let Some(region) = op.repeated_by.and_then(|r| facts.loops.get(r as usize)) else {
            continue;
        };
        if matches!(region.bound,Bound::Fixed(n) if n<=local::SMALL)
            || op.repeated_by != op.enclosing_loop
        {
            continue;
        }
        let report = Report {
            summary,
            region,
            site: op.span,
            units: op.units,
            conditional: op.conditional,
            trace: Vec::new(),
        };
        let d = if op.kind == OperationKind::Rebuild {
            let Bound::Fixed(width) = op.units else {
                continue;
            };
            let id = match Language::of(summary) {
                Language::Javascript => "perf.javascript.growing_concatenation",
                Language::Typescript => "perf.typescript.growing_concatenation",
            };
            report.render(Path::new(&summary.file_path),id,Measure::Growth(Some(width as u32)),local::Advice {
                operation:"copies the accumulating array into a new array on each append".into(),
                suggestion:"Append the new elements with push() while the accumulator is private. Preserve element order.".into()
            })
        } else {
            if facts.mutated.contains(&op.subject) {
                continue;
            }
            let Some(witness) = export(function, bytes, op, i) else {
                continue;
            };
            let Some(d) = report.render_export(witness) else {
                continue;
            };
            d
        };
        if !cfg.analysis.disabled_rules.contains(&d.id) {
            findings.push(d);
        }
    }
}

pub(super) fn render(report: Report<'_>, witness: Export, name: &str) -> Option<Diag> {
    let ts = Language::of(report.summary) == Language::Typescript;
    let (id, operation, suggestion) = match witness.kind {
        ExportKind::Search | ExportKind::Position => (
            if ts {
                "perf.typescript.repeated_linear_search"
            } else {
                "perf.javascript.repeated_linear_search"
            },
            format!("scans the unchanged array `{name}` for a match"),
            if witness.kind == ExportKind::Position {
                "Index first positions once with a Map. Preserve the first duplicate, holes, the -1 result for misses and indexOf's treatment of NaN."
            } else {
                "Build a Set once before the loop and use has() for membership if the extra storage is acceptable."
            },
        ),
        ExportKind::ReadCopy => (
            if ts {
                "perf.typescript.repeated_allocation"
            } else {
                "perf.javascript.repeated_allocation"
            },
            format!("copies the unchanged array `{name}` for a read"),
            "Read the length or element directly from the original array.",
        ),
        ExportKind::Sum => (
            if ts {
                "perf.typescript.invariant_computation"
            } else {
                "perf.javascript.invariant_computation"
            },
            format!("sums the unchanged array `{name}` again"),
            "Compute the sum once and reuse it. Compute it on first use if the loop can be empty.",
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
