//! Async execution and read-only wait proofs. Keep executor blocking
//! separate from repeated work: even a single sync call can stall a task.
mod guards;
mod independent;
pub(crate) use guards::{Actual, Guard, Invocation};

use super::{ecma::Language, local, model::*, syntax::*};
use crate::advisory::rust_concurrency::BlockingKind as RustBlock;
use crate::{
    advisory::diagnostic,
    commands::scan::Diag,
    evidence::{Confidence, Evidence},
    summary::FuncSummary,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tree_sitter::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Blocking {
    Sleep,
    Http,
    Rust(RustBlock),
    EcmaFile(Language),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Block {
    pub op: u16,
    pub kind: Blocking,
    pub guard: Guard,
}

impl Blocking {
    pub(super) fn python(id: &str) -> Option<Self> {
        match id {
            "perf.python.blocking_sleep" => Some(Self::Sleep),
            "perf.python.sync_http_in_async" => Some(Self::Http),
            _ => None,
        }
    }
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::EcmaFile(Language::Javascript) => "perf.javascript.blocking_in_async",
            Self::EcmaFile(Language::Typescript) => "perf.typescript.blocking_in_async",
            Self::Sleep => "perf.python.blocking_sleep",
            Self::Http => "perf.python.sync_http_in_async",
            Self::Rust(_) => "perf.rust.blocking_in_async",
        }
    }
    pub(super) fn diagnostic(
        self,
        summary: &FuncSummary,
        op: &Operation,
        facts: &FunctionFacts,
        conditional: bool,
        trace: Vec<PerformanceFrame>,
    ) -> Diag {
        let function = local::display_name(summary);
        let (action, suggestion) = match self {
            Self::Sleep => (
                "a synchronous sleep",
                "Use an async timer for delays, or run the synchronous helper in a worker thread.",
            ),
            Self::Http | Self::Rust(RustBlock::Http) => (
                "a synchronous HTTP request",
                "Use an async HTTP client or run the synchronous helper in a worker thread. Preserve timeouts and cancellation behavior.",
            ),
            Self::EcmaFile(_) => (
                "a synchronous Node.js file operation",
                "Use the equivalent operation from `node:fs/promises` and preserve error handling and file ordering.",
            ),
            Self::Rust(RustBlock::File) => (
                "a synchronous file operation",
                "Use the runtime's async file API or a bounded blocking pool. Check cancellation and file ordering.",
            ),
            Self::Rust(RustBlock::Sleep) => (
                "a thread sleep",
                "Use an async timer so the executor can run other tasks during the delay.",
            ),
            Self::Rust(RustBlock::Park) => (
                "a thread park",
                "Use an async notification and preserve wake-up and timeout behavior.",
            ),
            Self::Rust(RustBlock::Join) => (
                "a thread join",
                "Await a task or receive the result on an async channel. Preserve error propagation and shutdown ordering.",
            ),
            Self::Rust(RustBlock::Channel) => (
                "a synchronous channel operation",
                "Use the channel's async operation and preserve backpressure and cancellation behavior.",
            ),
            Self::Rust(RustBlock::Lock) => (
                "a blocking lock acquisition",
                "Use the lock's async acquisition method and keep the critical section short.",
            ),
        };
        let target = match self {
            Self::Rust(_) => "an executor thread",
            _ => "the event loop",
        };
        let mut message = format!("In async function `{function}`, {action} can block {target}");
        if let Some(last) = trace.last() {
            let chain = trace
                .iter()
                .skip(1)
                .map(|step| format!("`{}`", step.function))
                .collect::<Vec<_>>()
                .join(" → ");
            message.push_str(&format!(" via {chain} ({}:{})", last.path, last.span.line));
        }
        message.push_str(". ");
        message.push_str(suggestion);
        let mut finding = diagnostic(
            Path::new(&summary.file_path),
            op.span.line as usize,
            op.span.col as usize,
            self.id(),
            Confidence::High,
            message,
        );
        let region = op.repeated_by.and_then(|i| facts.loops.get(i as usize));
        finding.evidence = Some(Evidence {
            performance: Some(Box::new(PerformanceEvidence {
                function,
                loop_span: region.map(|r| r.span).unwrap_or_default(),
                async_pattern: Some(AsyncPattern::Blocking),
                recursion: None,
                operation_span: trace.last().map_or(op.span, |step| step.span),
                operation: action.into(),
                conditional: conditional || op.conditional || region.is_some_and(|r| r.conditional),
                iteration_bound: None,
                work_bound: None,
                work_unit: None,
                bound_kind: WorkBoundKind::Unknown,
                suggestion: suggestion.into(),
                trace,
            })),
            ..Default::default()
        });
        finding
    }
}

pub(super) fn awaited(node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .find(|p| p.kind() != "parenthesized_expression")
        .is_some_and(|p| matches!(p.kind(), "await" | "await_expression"))
}

/// Every hop must retain the proof, including the final read. The
/// caller-side proof alone says nothing about effects in a wrapper.
pub(super) fn independent(
    function: Node<'_>,
    node: Node<'_>,
    bytes: &[u8],
    op: &Operation,
    facts: &FunctionFacts,
    summary: &FuncSummary,
    python_file: bool,
) -> bool {
    if !awaited(node) || independent::guarded(function, bytes, summary) {
        return false;
    }
    match op.repeated_by {
        Some(_) => independent::driver(function, node, bytes, op, facts, summary, python_file),
        None => {
            op.enclosing_loop.is_none() && independent::forward(function, node, bytes, python_file)
        }
    }
}
