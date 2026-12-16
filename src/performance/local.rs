//! Prove repeatable operations for local findings and callers.
//! Read the saved facts and consult the original tree for proofs that depend
//! on exact syntax (e.g. an iterator predicate or a scratch buffer's uses).
mod allocation;
mod computation;
mod growth;
mod helper;
mod proof;
pub(super) mod recursion;
mod search;

use super::model::*;
use super::syntax::*;
use crate::advisory::{diagnostic, rust_memory::TypeScope};
use crate::commands::scan::Diag;
use crate::evidence::{Confidence, Evidence};
use crate::summary::FuncSummary;
use crate::utils::Config;
pub(super) use proof::Bindings;
use proof::element_type;
use std::cell::{OnceCell, RefCell};
use std::path::Path;
use tree_sitter::Node;

// Ignore small, known bounds. This is a reporting threshold, never a cost
// estimate or a fallback trip count.
pub(super) const SMALL: u64 = 8;

pub(super) use helper::proofs;

/// Set bit i for a stable argument at position i. An empty mask is still
/// useful for helpers whose cost is independent of their arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct CallProof {
    pub op: u16,
    pub stable: u32,
}

/// The operation already carries its source span, inputs and units. Keep only
/// the outcome of the syntax proof when passing a cause to another function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Export {
    pub op: u16,
    pub kind: ExportKind,
    pub fixed_probe: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum ExportKind {
    Search,
    Count,
    Position,
    FirstMatch,
    Sum,
    Min,
    Max,
    Product,
    Regex,
    Copy,
    ReadCopy,
    Buffer,
    Filled,
}

struct Candidate<'a, 'tree> {
    op: &'a Operation,
    facts: &'a FunctionFacts,
    summary: &'a FuncSummary,
    node: Node<'tree>,
    /// Check the entire helper when the repetition occurs in its caller.
    enclosing: Node<'tree>,
    function: Node<'tree>,
    bytes: &'a [u8],
    python: bool,
    imports: &'a Imports<'a>,
    bindings: &'a Bindings<'a>,
    unshadowed: &'a dyn Fn(Node<'tree>, &str) -> bool,
}

/// Formatting is deferred until a local finding needs it.
struct Proven<'a> {
    kind: ExportKind,
    name: &'a str,
    fixed_probe: bool,
}

impl<'a> Proven<'a> {
    fn new(kind: ExportKind, name: &'a str) -> Self {
        Self {
            kind,
            name,
            fixed_probe: false,
        }
    }

    fn advice(self, python: bool) -> (Cause, Advice) {
        use ExportKind::*;
        match self.kind {
            Search | Count | Position | FirstMatch => (Cause::Search, search::advice(self, python)),
            Sum | Min | Max | Product | Regex => (Cause::Computation, computation::advice(self)),
            Copy | ReadCopy | Buffer | Filled => {
                (Cause::Allocation, allocation::advice(self, python))
            }
        }
    }
}

pub(super) struct Advice {
    pub operation: String,
    pub suggestion: String,
}

enum Cause {
    Search,
    Computation,
    Allocation,
    Growth,
}

impl Cause {
    fn id(&self, python: bool) -> &'static str {
        match (self, python) {
            (Self::Search, true) => "perf.python.repeated_linear_search",
            (Self::Search, false) => "perf.rust.repeated_linear_search",
            (Self::Computation, true) => "perf.python.invariant_computation",
            (Self::Computation, false) => "perf.rust.invariant_computation",
            (Self::Allocation, true) => "perf.python.repeated_allocation",
            (Self::Allocation, false) => "perf.rust.repeated_allocation",
            (Self::Growth, true) => "perf.python.growing_concatenation",
            (Self::Growth, false) => "perf.rust.growing_concatenation",
        }
    }
}

fn exact(root: Node<'_>, span: Span) -> Option<Node<'_>> {
    let node = root.named_descendant_for_byte_range(span.start as usize, span.end as usize)?;
    (Span::from(node) == span).then_some(node)
}

pub(crate) fn review(
    root: Node<'_>,
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    summaries: &[FuncSummary],
    findings: &mut Vec<Diag>,
) {
    let imports = OnceCell::new();
    let types = RefCell::new(TypeScope::new(bytes, path));
    let unshadowed = |node, name: &str| types.borrow_mut().unshadowed(node, name);
    let existing = findings.len();
    for summary in summaries {
        let Some(facts) = summary.performance.as_deref() else {
            continue;
        };
        if facts.incomplete || !facts.is_current() {
            continue;
        }
        if facts.loops.is_empty() {
            if recursion::eligible(facts, summary, cfg, bytes)
                && let Some(function) = exact(root, facts.span)
                && let Some(d) = recursion::review(
                    function,
                    bytes,
                    path,
                    summary,
                    facts,
                    &unshadowed,
                    imports.get_or_init(|| Imports::new(root, bytes)),
                )
            {
                findings.push(d);
            }
            continue;
        }
        let Some(function) = exact(root, facts.span) else {
            continue;
        };
        if summary.lang == "cpp" {
            super::cpp::review(summary, facts, cfg, findings);
            continue;
        }
        if summary.lang == "c" {
            super::c::review(function, bytes, summary, facts, cfg, findings);
            continue;
        }
        if summary.lang == "ruby" {
            super::ruby::review(function, bytes, summary, facts, cfg, findings);
            continue;
        }
        if summary.lang == "php" {
            super::php::review(
                function,
                bytes,
                summary,
                facts,
                cfg,
                findings,
                imports.get_or_init(|| Imports::new(root, bytes)),
            );
            continue;
        }
        if summary.lang == "java" {
            super::java::review(function, bytes, summary, facts, cfg, findings);
            continue;
        }
        if summary.lang == "go" {
            super::go::review(function, bytes, summary, facts, cfg, findings);
            continue;
        }
        if super::ecma::supports(&summary.lang) {
            super::ecma::review(function, bytes, summary, facts, cfg, findings);
            continue;
        }
        let python = summary.lang == "python";
        let scope = OnceCell::new();
        for op in &facts.operations {
            if !matches!(
                op.kind,
                OperationKind::LinearScan
                    | OperationKind::Copy
                    | OperationKind::Allocate
                    | OperationKind::Rebuild
                    | OperationKind::Call
            ) {
                continue;
            }
            let Some(region) = op.repeated_by.and_then(|i| facts.loops.get(i as usize)) else {
                continue;
            };
            if matches!(region.bound, Bound::Fixed(n) if n <= SMALL) {
                continue;
            }
            let (Some(node), Some(loop_node)) =
                (exact(function, op.span), exact(function, region.span))
            else {
                continue;
            };
            let Some(bindings) = scope.get_or_init(|| Bindings::new(function, bytes)) else {
                break;
            };
            let candidate = Candidate {
                op,
                facts,
                summary,
                node,
                enclosing: loop_node,
                function,
                bytes,
                python,
                bindings,
                imports: imports.get_or_init(|| Imports::new(root, bytes)),
                unshadowed: &unshadowed,
            };
            if candidate.cached() || candidate.small_input(region.input) {
                continue;
            }
            let (cause, advice, measure) = if op.kind == OperationKind::Rebuild {
                let Some((advice, width)) = growth::classify(&candidate) else {
                    continue;
                };
                (Cause::Growth, advice, Measure::Growth(width))
            } else {
                let Some(proven) = candidate.classify() else {
                    continue;
                };
                let measure = Measure::Uniform(proven.kind);
                let (cause, advice) = proven.advice(python);
                (cause, advice, measure)
            };
            let id = cause.id(python);
            if cfg.analysis.disabled_rules.iter().any(|r| r == id) {
                continue;
            }
            // Existing Rust checks use the method name as their anchor.
            if matches!(cause, Cause::Allocation)
                && !python
                && findings[..existing].iter().any(|d| {
                    matches!(
                        d.id.as_str(),
                        "perf.rust.redundant_buffer_clone" | "perf.rust.repeated_buffer_allocation"
                    ) && (d.line, d.col) >= (op.span.line as usize, op.span.col as usize)
                        && (d.line, d.col)
                            <= (node.end_position().row + 1, node.end_position().column)
                })
            {
                continue;
            }
            findings.push(
                Report {
                    summary,
                    region,
                    site: op.span,
                    units: op.units,
                    conditional: op.conditional,
                    trace: Vec::new(),
                }
                .render(path, id, measure, advice),
            );
        }
    }
}

impl Candidate<'_, '_> {
    fn classify(&self) -> Option<Proven<'_>> {
        match self.op.kind {
            OperationKind::LinearScan => {
                search::classify(self).or_else(|| computation::classify(self))
            }
            OperationKind::Call => computation::classify(self),
            OperationKind::Allocate | OperationKind::Copy => allocation::classify(self),
            _ => None,
        }
    }

    fn helper(&self) -> bool {
        self.op.repeated_by.is_none()
    }
}

pub(super) fn display_name(summary: &FuncSummary) -> String {
    if summary.container.is_empty() {
        summary.name.clone()
    } else {
        let separator = if matches!(summary.lang.as_str(), "rust" | "php" | "cpp") {
            "::"
        } else {
            "."
        };
        format!("{}{separator}{}", summary.container, summary.name)
    }
}

pub(super) enum Measure {
    Launch,
    // C scans include the terminating byte. Loop conditions can run
    // once more than their bodies.
    CString {
        condition: bool,
    },
    CAppend(Option<u32>),
    CppItemCopy,
    Read(super::io::Kind),
    Uniform(ExportKind),
    /// Constant number of elements added to an initially empty sequence,
    /// or no known width for a variable-size chunk.
    Growth(Option<u32>),
}

pub(super) struct Report<'a> {
    pub summary: &'a FuncSummary,
    pub region: &'a LoopFact,
    pub site: Span,
    pub units: Bound,
    pub conditional: bool,
    pub trace: Vec<PerformanceFrame>,
}

impl Report<'_> {
    fn bound_text(&self, bound: Bound) -> Option<String> {
        let name = |value| {
            let Value::Param(i) = value else { return None };
            self.summary.param_names.get(i as usize)
        };
        match bound {
            Bound::Fixed(n) => Some(n.to_string()),
            Bound::Scalar(id) => Some(name(id)?.clone()),
            Bound::Length(id)
                if self.summary.lang == "ruby" || super::ecma::supports(&self.summary.lang) =>
            {
                Some(format!("{}.length", name(id)?))
            }
            Bound::Length(id) if self.summary.lang == "cpp" => {
                Some(format!("{}.size()", name(id)?))
            }
            Bound::Length(id) if self.summary.lang == "c" => Some(format!("strlen({})", name(id)?)),
            Bound::Length(id) if self.summary.lang == "php" => {
                Some(format!("count(${})", name(id)?))
            }
            Bound::Length(id) => Some(format!("len({})", name(id)?)),
            _ => None,
        }
    }

    pub(super) fn render_export(self, export: Export) -> Option<Diag> {
        let name = match self.units {
            Bound::Length(Value::Param(i)) | Bound::Scalar(Value::Param(i)) => {
                self.summary.param_names.get(i as usize)?.as_str()
            }
            _ if matches!(
                export.kind,
                ExportKind::Regex | ExportKind::Buffer | ExportKind::Filled
            ) =>
            {
                ""
            }
            _ => return None,
        };
        if self.summary.lang == "cpp" {
            return super::cpp::render(self, export, name);
        }
        if self.summary.lang == "c" {
            return super::c::render(self, export, name);
        }
        if self.summary.lang == "ruby" {
            return super::ruby::render(self, export, name);
        }
        if self.summary.lang == "php" {
            return super::php::render(self, export, name);
        }
        if self.summary.lang == "java" {
            return super::java::render(self, export, name);
        }
        if self.summary.lang == "go" {
            return super::go::render(self, export, name);
        }
        if super::ecma::supports(&self.summary.lang) {
            return super::ecma::render(self, export, name);
        }
        let python = self.summary.lang == "python";
        let (cause, mut advice) = Proven {
            kind: export.kind,
            name,
            fixed_probe: export.fixed_probe,
        }
        .advice(python);
        if export.kind == ExportKind::Copy {
            advice.suggestion = if python {
                "Use `len()` directly on the input in the helper.".into()
            } else {
                "Call `len()` or `is_empty()` directly on the input in the helper.".into()
            };
        } else if matches!(export.kind, ExportKind::Buffer | ExportKind::Filled) {
            advice.suggestion.push_str(
                " Pass the scratch buffer into the helper without transferring ownership.",
            );
        }
        let path = Path::new(&self.summary.file_path);
        Some(self.render(
            path,
            cause.id(python),
            Measure::Uniform(export.kind),
            advice,
        ))
    }

    pub(super) fn render_read(self, path: &Path, kind: super::io::Kind, independent: bool) -> Diag {
        let synchronous = matches!(
            self.summary.lang.as_str(),
            "go" | "java" | "php" | "ruby" | "c" | "cpp"
        );
        let (operation, suggestion) = if matches!(
            kind,
            super::io::Kind::CFile | super::io::Kind::CppFile
        ) {
            (
                "opens each input file for reading in sequence",
                "If opens and reads can overlap, try a bounded worker pool. Preserve error handling, close every stream, and measure storage throughput.",
            )
        } else if matches!(kind, super::io::Kind::CQuery | super::io::Kind::CppQuery) {
            (
                "steps a SQLite query using the current item",
                "Consider a join or a batched query with bound parameters. Preserve order, duplicates, missing rows and the transaction boundary.",
            )
        } else if synchronous && kind.file_read() {
            (
                "finishes one file read before starting the next",
                "If the reads are independent, try a bounded worker pool. Preserve order and errors, and measure storage throughput.",
            )
        } else if synchronous && independent && kind.network() {
            (
                "waits for one HTTP response before starting the next request",
                "Prefer a bulk read when available. Otherwise cap concurrency, close response bodies promptly and preserve cancellation and rate limits.",
            )
        } else if kind.file_read() {
            (
                "awaits one file read before starting the next",
                "If the reads can overlap, limit the number in flight. Preserve result order, error handling and cancellation, and check storage throughput.",
            )
        } else if independent && kind.network() {
            (
                "awaits one HTTP response before starting the next request",
                "Prefer a bulk read if supported. If requests are independent, limit concurrency to the service's rate limits and available capacity. Preserve order and per-item errors.",
            )
        } else if kind.network() {
            (
                "issues an HTTP request using the current item",
                "If the service supports bulk reads, request keys in batches and preserve order, duplicates and per-item errors.",
            )
        } else if kind == super::io::Kind::RubyQuery {
            (
                "loads an Active Record row using the current item",
                "Consider a batched lookup or preloading the association. Preserve ordering, duplicate keys and the original behavior for a missing record.",
            )
        } else if kind == super::io::Kind::Django {
            (
                "evaluates a Django query using the current item",
                "Consider in_bulk() or prefetch_related() and preserve ordering, duplicates and missing-row behavior.",
            )
        } else {
            (
                "executes a query using the current item",
                "Consider a join or a batched lookup with bound parameters. Preserve ordering, duplicates and missing-row behavior.",
            )
        };
        let mut d = self.render(
            path,
            kind.id(),
            Measure::Read(kind),
            Advice {
                operation: operation.into(),
                suggestion: suggestion.into(),
            },
        );
        if independent
            && let Some(work) = d.evidence.as_mut().and_then(|ev| ev.performance.as_mut())
        {
            work.async_pattern = Some(if synchronous {
                AsyncPattern::SequentialRead
            } else {
                AsyncPattern::SequentialAwait
            });
        }
        d
    }

    pub(super) fn render(self, path: &Path, id: &str, measure: Measure, advice: Advice) -> Diag {
        let region = self.region;
        let function = display_name(self.summary);
        let iterations = if region.kind == LoopKind::SignedFor {
            self.bound_text(region.bound)
                .map(|n| format!("max(0, {n})"))
        } else if let Bound::Length(Value::Param(i)) = region.bound
            && self.summary.lang == "ruby"
        {
            self.summary
                .param_names
                .get(i as usize)
                .map(|name| format!("items({name})"))
        } else {
            self.bound_text(region.bound)
        };
        let unit = match measure {
            Measure::CppItemCopy => "string copy constructions",
            Measure::Uniform(ExportKind::ReadCopy) if self.summary.lang == "cpp" => {
                "characters copied"
            }
            Measure::CString { .. } | Measure::CAppend(Some(_)) => "byte positions scanned",
            Measure::CAppend(None) => "destination scans",
            Measure::Launch if matches!(self.summary.lang.as_str(), "c" | "cpp") => {
                "thread creation attempts"
            }
            Measure::Uniform(ExportKind::Search) if self.summary.lang == "c" => {
                "byte positions scanned"
            }
            Measure::Read(super::io::Kind::CFile | super::io::Kind::CppFile) => "file opens",
            Measure::Launch if self.summary.lang == "ruby" => "thread launches",
            Measure::Launch if self.summary.lang == "java" => "task submissions",
            Measure::Launch => "goroutine launches",
            Measure::Uniform(ExportKind::Regex)
                if matches!(self.summary.lang.as_str(), "go" | "java") =>
            {
                "regular expression compilations"
            }
            Measure::Growth(Some(_)) if self.summary.lang == "cpp" => {
                "characters in concatenation results"
            }
            Measure::Uniform(ExportKind::Position) if self.summary.lang == "cpp" => {
                "character positions scanned"
            }
            Measure::Growth(Some(_)) if self.summary.lang == "java" => {
                "UTF-16 code units in rebuilt strings"
            }
            Measure::Growth(Some(_)) if self.summary.lang == "go" => "bytes in rebuilt strings",
            Measure::Uniform(ExportKind::Buffer)
                if matches!(self.summary.lang.as_str(), "python" | "c") =>
            {
                "bytes requested"
            }
            Measure::Uniform(ExportKind::Buffer) => "elements requested",
            Measure::Uniform(ExportKind::Filled) => "elements initialized",
            Measure::Uniform(ExportKind::Copy | ExportKind::ReadCopy)
            | Measure::Growth(Some(_)) => "elements copied",
            Measure::Growth(None) => "rebuilds",
            Measure::Read(kind) if kind.network() => "HTTP requests",
            Measure::Read(kind) if kind.file_read() => "file reads",
            Measure::Read(_) => "query executions",
            _ => "element visits",
        };
        let mut bound_kind = WorkBoundKind::of(region.bound, self.units);
        let mut work_bound = None;
        let mut message = format!(
            "In `{function}`, the loop on line {} {}",
            region.span.line, advice.operation
        );
        if let Some(leaf) = self.trace.last() {
            let chain = self
                .trace
                .iter()
                .skip(1)
                .map(|frame| format!("`{}`", frame.function))
                .collect::<Vec<_>>()
                .join(" → ");
            message.push_str(&format!(" via {chain} ({}:{})", leaf.path, leaf.span.line));
        }
        message.push('.');
        if let Some(ref count) = iterations {
            work_bound = match measure {
                Measure::CString { condition } => self.bound_text(self.units).map(|n| {
                    let tests = if condition {
                        format!("({count} + 1)")
                    } else {
                        count.clone()
                    };
                    format!("{tests} × ({n} + 1)")
                }),
                Measure::CAppend(Some(width)) => {
                    bound_kind = WorkBoundKind::of(region.bound, region.bound);
                    Some(if width == 1 {
                        format!("{count} × ({count} + 1) / 2")
                    } else {
                        format!("{count} + {width} × {count} × ({count} − 1) / 2")
                    })
                }
                Measure::CAppend(None) => Some(count.clone()),
                Measure::Growth(Some(width)) => {
                    bound_kind = WorkBoundKind::of(region.bound, region.bound);
                    let factor = if width == 1 {
                        String::new()
                    } else {
                        format!("{width} × ")
                    };
                    Some(format!("{factor}{count} × ({count} + 1) / 2"))
                }
                Measure::Read(_) if self.units != Bound::Fixed(1) => self
                    .bound_text(self.units)
                    .map(|n| format!("{count} × {n}")),
                Measure::CppItemCopy
                | Measure::Launch
                | Measure::Growth(None)
                | Measure::Read(_) => Some(count.clone()),
                Measure::Uniform(ExportKind::Regex)
                    if matches!(self.summary.lang.as_str(), "go" | "java") =>
                {
                    Some(count.clone())
                }
                Measure::Uniform(_) => self
                    .bound_text(self.units)
                    .map(|n| format!("{count} × {n}")),
            };
            if let Some(work) = &work_bound {
                message.push_str(&format!(" Up to {work} {unit}."));
            } else {
                message.push_str(&format!(" Up to {count} calls."));
            }
        }
        message.push(' ');
        message.push_str(&advice.suggestion);
        let mut d = diagnostic(
            path,
            self.site.line as usize,
            self.site.col as usize,
            id,
            Confidence::Medium,
            message,
        );
        d.evidence = Some(Evidence {
            performance: Some(Box::new(PerformanceEvidence {
                function,
                loop_span: region.span,
                async_pattern: None,
                recursion: None,
                operation_span: self.trace.last().map_or(self.site, |step| step.span),
                operation: advice.operation,
                conditional: region.conditional || self.conditional,
                iteration_bound: iterations,
                work_unit: work_bound.as_ref().map(|_| unit.into()),
                work_bound,
                bound_kind,
                suggestion: advice.suggestion,
                trace: self.trace,
            })),
            ..Default::default()
        });
        d
    }
}

fn primitive(c: &Candidate<'_, '_>, ty: &str) -> bool {
    matches!(
        ty,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "bool"
            | "char"
            | "f32"
            | "f64"
    ) && c.rust_std(ty)
}
