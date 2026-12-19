//! PHP array work and synchronous reads. Keep PHP variable identity and
//! namespace resolution separate from the shared cost and trace model.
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

fn single(n: Node<'_>) -> Option<Node<'_>> {
    if n.kind() == "compound_statement" {
        only(n)
    } else {
        Some(n)
    }
}

fn has(n: Node<'_>, kind: &str) -> bool {
    n.children(&mut n.walk()).any(|op| op.kind() == kind)
}

// A PHP argument is a wrapper even for a single positional value. A
// first-class callable, named argument or unpack has no positional proof.
pub(super) fn args(list: Node<'_>) -> Option<Vec<Node<'_>>> {
    if list.named_child_count() > MAX_ARGUMENTS {
        return None;
    }
    children(list)
        .map(|arg| {
            if arg.kind() != "argument" || arg.child_by_field_name("name").is_some() {
                return None;
            }
            let n = only(arg)?;
            (!matches!(
                n.kind(),
                "argument_placeholder" | "variadic_unpacking" | "reference_modifier" | "by_ref"
            ))
            .then_some(peel(n))
        })
        .collect()
}

fn export(
    function: Node<'_>,
    bytes: &[u8],
    names: &project::PhpNames,
    i: usize,
    op: &Operation,
) -> Option<Export> {
    let builtin = || names.builtin(call(exact(function, op.span)?, bytes)?.function, bytes);
    let kind = match op.kind {
        OperationKind::LinearScan if exact(function, op.span)?.kind() == "foreach_statement" => {
            ExportKind::Search
        }
        OperationKind::LinearScan => match builtin()?.as_str() {
            "in_array" => ExportKind::Search,
            "array_search" => ExportKind::Position,
            _ => return None,
        },
        OperationKind::Compute => match builtin()?.as_str() {
            "min" => ExportKind::Min,
            "max" => ExportKind::Max,
            "array_sum" => ExportKind::Sum,
            "array_product" => ExportKind::Product,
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
    let (exports, proofs) = project::simple_proofs(facts, file.full, |i, op| {
        export(function, bytes, bindings.names, i, op)
    });
    (exports, proofs, reads)
}

pub(super) fn review(
    function: Node<'_>,
    bytes: &[u8],
    summary: &FuncSummary,
    facts: &FunctionFacts,
    cfg: &Config,
    findings: &mut Vec<Diag>,
    imports: &Imports<'_>,
) {
    let names = project::PhpNames::get(imports, function, bytes);
    for (i, op) in facts.operations.iter().enumerate() {
        let Some(region) = op.repeated_by.and_then(|r| facts.loops.get(r as usize)) else {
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
            trace: Vec::new(),
        };
        let diag = if op.kind == OperationKind::Rebuild {
            let Bound::Fixed(width) = op.units else {
                continue;
            };
            report.render(
                Path::new(&summary.file_path), "perf.php.growing_concatenation",
                Measure::Growth(Some(width as u32)),
                local::Advice {
                    operation: "rebuilds the accumulated array on every append".into(),
                    suggestion: "Append each value with `$out[] = $value` on the local accumulator. Keep the same order and numeric keys.".into(),
                })
        } else {
            let Some(witness) = export(function, bytes, names, i, op) else {
                continue;
            };
            let Some(diag) = report.render_export(witness) else {
                continue;
            };
            diag
        };
        if !cfg.analysis.disabled_rules.contains(&diag.id) {
            findings.push(diag)
        }
    }
}

pub(super) fn render(report: Report<'_>, witness: Export, name: &str) -> Option<Diag> {
    use ExportKind::*;
    let (id, operation, suggestion) = match witness.kind {
        Search | Position => (
            "perf.php.repeated_linear_search",
            format!("can scan `${name}` for every lookup"),
            if witness.kind == Position {
                "For integer or string values, index the first key for each type and value on first use. Preserve strict comparisons and distinguish key 0 from false."
            } else {
                "For integer or string values, build a membership index on first use. Keep integers and numeric strings distinct and preserve row order and duplicates."
            },
        ),
        Min | Max | Sum | Product => (
            "perf.php.invariant_computation",
            format!(
                "recomputes the {} of `${name}`",
                match witness.kind {
                    Min => "minimum",
                    Max => "maximum",
                    Product => "product",
                    _ => "sum",
                }
            ),
            "Reuse the result after its first evaluation if values stay unchanged. Preserve other helper work, warnings and behavior on empty arrays.",
        ),
        ReadCopy => (
            "perf.php.repeated_allocation",
            format!("copies `${name}` for a read"),
            "Reuse the transformed array after its first read if a fresh copy is unnecessary. Preserve key order, numeric reindexing and missing-key behavior.",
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
