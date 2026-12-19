//! Preview C source analysis. Count library operations on a known input
//! separately from loop visits, allocation volume and submitted work.
mod bindings;
mod guards;
mod patterns;
mod reads;
mod resources;
mod scratch;
mod walk;

use super::{
    extract::{MAX_ARGUMENTS, MAX_DEPTH, MAX_LOOPS, MAX_NODES},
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

use super::c_family::{args, exact, has, only};

fn builtin<'a, 't>(n: Node<'t>, b: &Bindings<'a>) -> Option<Call<'a, 't>> {
    if n.kind() != "call_expression" {
        return None;
    }
    let c = call(n, b.bytes)?;
    (c.function.kind() == "identifier" && b.names.builtin(c.leaf)).then_some(c)
}

fn export(i: usize, op: &Operation) -> Option<Export> {
    let kind = match (op.kind, op.units) {
        (OperationKind::LinearScan, Bound::Length(Value::Param(_))) => ExportKind::Search,
        (OperationKind::Compute, Bound::Length(Value::Param(_))) => ExportKind::Count,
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
    // A second unresolved call can change an argument through an alias.
    let safe = facts
        .operations
        .iter()
        .filter(|op| op.kind == OperationKind::Call)
        .count()
        <= 1
        && !facts.operations.iter().any(|op| {
            matches!(
                op.kind,
                OperationKind::Mutation
                    | OperationKind::Rebuild
                    | OperationKind::Io
                    | OperationKind::Launch
            )
        });
    let (exports, mut proofs) = project::simple_proofs(facts, file.full && safe, |i, op| {
        if op.conditional { None } else { export(i, op) }
    });
    proofs.retain(|p| !facts.operations[p.op as usize].conditional);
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
        let Some(region) = op.repeated_by.and_then(|r| facts.loops.get(r as usize)) else {
            continue;
        };
        if matches!(
            region.bound,
            Bound::Unknown | Bound::Fixed(0..=local::SMALL)
        ) {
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
            OperationKind::Allocate if op.units != Bound::Unknown => report.render(
                path,
                "perf.c.repeated_allocation",
                Measure::Uniform(ExportKind::Buffer),
                local::Advice {
                    operation: "requests and releases the same size of temporary storage per iteration".into(),
                    suggestion: "Consider allocating the scratch buffer on first use and reusing it. Preserve initialization and allocation failure handling, and release it on every exit.".into(),
                },
            ),
            OperationKind::Launch => {
                let mut d = report.render(
                    path,
                    "perf.c.unbounded_threads",
                    Measure::Launch,
                    local::Advice {
                        operation: "attempts to start a POSIX thread per item without a visible limit on outstanding threads".into(),
                        suggestion: "Consider a bounded worker pool. Preserve argument lifetimes, handle failed starts and wait for completion before consuming results.".into(),
                    },
                );
                if let Some(work) = d.evidence.as_mut().and_then(|ev| ev.performance.as_mut()) {
                    work.async_pattern = Some(AsyncPattern::ThreadLaunch);
                }
                d
            }
            OperationKind::Rebuild => {
                let width = match op.units {
                    Bound::Fixed(n) => u32::try_from(n).ok(),
                    _ => None,
                };
                report.render(
                    path,
                    "perf.c.growing_concatenation",
                    Measure::CAppend(width),
                    local::Advice {
                        operation: "calls strcat to locate the end of the growing destination for each append".into(),
                        suggestion: "Track the current end and remaining capacity as you append. Preserve order and space for the terminating null byte.".into(),
                    },
                )
            }
            OperationKind::LinearScan if matches!(op.units, Bound::Scalar(Value::Param(_))) => {
                let Some(n) = exact(function, op.span) else { continue };
                let Some(name) = param(summary, op.subject) else { continue };
                let suggestion = if call(n, bytes).is_some_and(|v| v.leaf == "memchr") {
                    "Consider indexing unsigned byte values on first use. Preserve the explicit length, first match and missing result."
                } else {
                    "Consider indexing the searched values on first use. Preserve the original comparison, first match and missing result."
                };
                report.render(
                    path,
                    "perf.c.repeated_linear_search",
                    Measure::Uniform(ExportKind::Search),
                    local::Advice {
                        operation: format!("can rescan `{name}` on every lookup"),
                        suggestion: suggestion.into(),
                    },
                )
            }
            OperationKind::Compute
                if matches!(op.units, Bound::Length(_))
                    && exact(function, region.span)
                        .and_then(|n| n.child_by_field_name("condition"))
                        .is_some_and(|test| op.span.end as usize <= test.end_byte()) =>
            {
                let Some(name) = param(summary, op.subject) else { continue };
                length(report, name, true)
            }
            _ => {
                let Some(d) = export(i, op).and_then(|e| report.render_export(e)) else {
                    continue;
                };
                d
            }
        };
        if !cfg.analysis.disabled_rules.contains(&d.id) {
            findings.push(d);
        }
    }
}

fn param(s: &FuncSummary, id: Value) -> Option<&str> {
    let Value::Param(i) = id else {
        return None;
    };
    s.param_names.get(i as usize).map(String::as_str)
}

fn length(report: Report<'_>, name: &str, condition: bool) -> Diag {
    let path = Path::new(&report.summary.file_path);
    let when = if condition {
        " on each condition test"
    } else {
        ""
    };
    report.render(
        path,
        "perf.c.invariant_computation",
        Measure::CString { condition },
        local::Advice {
            operation: format!("recomputes the length of `{name}`{when}"),
            suggestion: "Cache the length at the first evaluation if the bytes stay unchanged. Check optimized code first, since the compiler may already hoist strlen.".into(),
        },
    )
}

pub(super) fn render(report: Report<'_>, witness: Export, name: &str) -> Option<Diag> {
    let path = Path::new(&report.summary.file_path);
    match witness.kind {
        ExportKind::Count => Some(length(report, name, false)),
        ExportKind::Search => Some(report.render(
            path,
            "perf.c.repeated_linear_search",
            Measure::CString { condition: false },
            local::Advice {
                operation: format!("can scan `{name}` through its terminating null byte for each lookup"),
                suggestion: "Consider indexing byte values on first use. Preserve the terminating null byte, the first or last matching position and the missing result.".into(),
            },
        )),
        _ => None,
    }
}

// The common pointer shape loses the base type and indirection count.
// Check the actual parameter declarator before interpreting an indexed use.
fn parameter<'t>(at: Node<'t>, b: &Bindings<'_>) -> Option<(Node<'t>, usize)> {
    let Value::Param(i) = b.value(at) else {
        return None;
    };
    let owner = std::iter::successors(at.parent(), Node::parent)
        .find(|n| n.kind() == "function_definition")?;
    let mut function = owner.child_by_field_name("declarator")?;
    while function.kind() == "pointer_declarator" {
        function = function.child_by_field_name("declarator")?;
    }
    let param = children(function.child_by_field_name("parameters")?).nth(i as usize)?;
    let mut part = param.child_by_field_name("declarator")?;
    let mut depth = 0;
    while matches!(part.kind(), "pointer_declarator" | "array_declarator") {
        depth += 1;
        part = part.child_by_field_name("declarator")?;
    }
    (part.kind() == "identifier" && text(part, b.bytes) == text(at, b.bytes))
        .then_some((param, depth))
}
