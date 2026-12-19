//! Per-item reads. Keep the inputs to an executed operation separate from
//! connection or client arguments. Only the former can drive repetition.
mod django;
mod inputs;
mod python;
mod rust;
pub(super) mod sql;
use super::ecma::Language;

use super::{
    async_work::{self, Block, Blocking},
    local,
    model::*,
    syntax::*,
};
use crate::{
    advisory::{PythonReadSites, PythonReads, rust_memory::TypeScope},
    commands::scan::Diag,
    summary::FuncSummary,
    utils::{Config, config::PerformanceMode},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::{OnceCell, RefCell},
    path::Path,
};
use tree_sitter::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) enum Kind {
    Django,
    PythonQuery,
    RustQuery,
    PythonHttp,
    RustHttp,
    PythonFile,
    RustFile,
    GoHttp,
    GoQuery,
    GoFile,
    EcmaHttp(Language),
    EcmaFile(Language),
    EcmaQuery(Language),
    JavaFile,
    JavaHttp,
    JavaQuery,
    PhpFile,
    PhpHttp,
    PhpQuery,
    RubyFile,
    RubyHttp,
    RubyQuery,
    CFile,
    CHttp,
    CQuery,
    CppFile,
    CppHttp,
    CppQuery,
}

impl Kind {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::CppFile => "perf.cpp.sequential_read",
            Self::CppHttp => "perf.cpp.http_request_in_loop",
            Self::CppQuery => "perf.cpp.query_in_loop",
            Self::CHttp => "perf.c.http_request_in_loop",
            Self::CQuery => "perf.c.query_in_loop",
            Self::CFile => "perf.c.sequential_read",
            Self::RubyHttp => "perf.ruby.http_request_in_loop",
            Self::RubyQuery => "perf.ruby.query_in_loop",
            Self::RubyFile => "perf.ruby.sequential_read",
            Self::PhpHttp => "perf.php.http_request_in_loop",
            Self::PhpQuery => "perf.php.query_in_loop",
            Self::PhpFile => "perf.php.sequential_read",
            Self::JavaHttp => "perf.java.http_request_in_loop",
            Self::JavaQuery => "perf.java.query_in_loop",
            Self::JavaFile => "perf.java.sequential_read",
            Self::GoHttp => "perf.go.http_request_in_loop",
            Self::GoQuery => "perf.go.query_in_loop",
            Self::GoFile => "perf.go.sequential_read",
            Self::EcmaHttp(Language::Javascript) => "perf.javascript.http_request_in_loop",
            Self::EcmaFile(Language::Javascript) => "perf.javascript.sequential_await",
            Self::EcmaQuery(Language::Javascript) => "perf.javascript.query_in_loop",
            Self::EcmaHttp(Language::Typescript) => "perf.typescript.http_request_in_loop",
            Self::EcmaFile(Language::Typescript) => "perf.typescript.sequential_await",
            Self::EcmaQuery(Language::Typescript) => "perf.typescript.query_in_loop",
            Self::PythonFile => "perf.python.sequential_await",
            Self::RustFile => "perf.rust.sequential_await",
            Self::Django => "perf.django.query_in_loop",
            Self::PythonQuery => "perf.python.query_in_loop",
            Self::RustQuery => "perf.rust.query_in_loop",
            Self::PythonHttp => "perf.python.http_request_in_loop",
            Self::RustHttp => "perf.rust.http_request_in_loop",
        }
    }

    pub(super) fn network(self) -> bool {
        matches!(
            self,
            Self::PhpHttp
                | Self::CppHttp
                | Self::CHttp
                | Self::RubyHttp
                | Self::JavaHttp
                | Self::GoHttp
                | Self::PythonHttp
                | Self::RustHttp
                | Self::EcmaHttp(_)
        )
    }

    pub(super) fn file_read(self) -> bool {
        matches!(
            self,
            Self::PhpFile
                | Self::CppFile
                | Self::CFile
                | Self::RubyFile
                | Self::JavaFile
                | Self::GoFile
                | Self::PythonFile
                | Self::RustFile
                | Self::EcmaFile(_)
        )
    }
    fn performance(self) -> bool {
        self.file_read() || self.network()
    }

    pub(super) fn enabled(self, cfg: &Config) -> bool {
        if self.performance() {
            cfg.advisory.performance == PerformanceMode::Full
        } else {
            cfg.advisory.database
        }
    }
}

pub(super) struct File<'s, 't> {
    root: Node<'t>,
    bytes: &'s [u8],
    python: OnceCell<PythonReads<'s, 't>>,
    has_cfg: OnceCell<bool>,
    rust_blocking: OnceCell<crate::advisory::rust_concurrency::BlockingSites>,
    pub full: bool,
    pub(super) database: bool,
}

impl<'s, 't> File<'s, 't> {
    pub(super) fn new(root: Node<'t>, bytes: &'s [u8], cfg: &Config) -> Self {
        Self {
            root,
            bytes,
            python: OnceCell::new(),
            has_cfg: OnceCell::new(),
            rust_blocking: OnceCell::new(),
            full: cfg.advisory.performance == PerformanceMode::Full,
            database: cfg.advisory.database,
        }
    }
}

struct Site<'a, 't> {
    node: Node<'t>,
    function: Node<'t>,
    bytes: &'a [u8],
    imports: &'a Imports<'a>,
    python: Option<&'a dyn PythonReadSites<'t>>,
    rust_path: &'a dyn Fn(Node<'t>, &str) -> Option<String>,
}

impl<'a, 't> Site<'a, 't> {
    fn text(&self, node: Node<'_>) -> &'a str {
        text(node, self.bytes)
    }
    fn rust_path(&self, at: Node<'t>, raw: &str) -> Option<String> {
        (self.rust_path)(at, raw)
    }
}

struct Read<'t> {
    kind: Kind,
    inputs: Vec<Node<'t>>,
}

/// Bit positions are summary formal indices and body-local loop indices.
/// Raw expressions, URLs and SQL literals never enter these proofs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Input {
    pub params: u32,
    pub items: u64,
}

impl Input {
    fn merge(&mut self, other: Self) {
        self.params |= other.params;
        self.items |= other.items;
    }

    pub(super) fn depends_on(self, region: u16) -> bool {
        self.items & 1u64.checked_shl(u32::from(region)).unwrap_or(0) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Source {
    pub op: u16,
    pub kind: Kind,
    pub input: Input,
    pub independent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Arguments {
    pub awaited: bool,
    pub independent: bool,
    pub inputs: Vec<Input>,
}

impl Arguments {
    pub(super) fn map(&self, params: u32, offset: usize) -> Input {
        let mut result = Input::default();
        for (i, input) in self.inputs.iter().enumerate() {
            if params & 1u32.checked_shl((i + offset) as u32).unwrap_or(0) != 0 {
                result.merge(*input);
            }
        }
        result
    }
}

#[derive(Default)]
pub(super) struct Proofs {
    pub sources: Vec<Source>,
    pub blocks: Vec<Block>,
    pub synchronous: Vec<Option<Box<async_work::Invocation>>>,
    pub async_body: bool,
    pub arguments: Vec<Option<Box<Arguments>>>,
}

pub(super) fn capture<'t>(
    function: Node<'t>,
    file: &File<'_, 't>,
    imports: &Imports<'_>,
    types: &RefCell<TypeScope<'_>>,
    summary: &FuncSummary,
    facts: &FunctionFacts,
    bound: bool,
) -> Proofs {
    let bytes = file.bytes;
    let mut proofs = Proofs {
        sources: Vec::new(),
        blocks: Vec::new(),
        synchronous: vec![None; facts.operations.len()],
        async_body: inputs::async_body(function, bytes),
        arguments: vec![None; facts.operations.len()],
    };
    // Materializing a QuerySet can be both a collection operation and a
    // database read. A bound Python function alias can be a callback.
    let is_python = summary.lang == "python";
    let candidate = |op: &Operation| {
        matches!(op.kind, OperationKind::Call | OperationKind::Io)
            || file.full && op.kind == OperationKind::Blocking
            || is_python
                && (op.kind == OperationKind::Callback
                    || file.database
                        && matches!(op.kind, OperationKind::Copy | OperationKind::LinearScan))
    };
    if !matches!(function.kind(), "function_item" | "function_definition")
        || !facts.operations.iter().any(candidate)
    {
        return proofs;
    }
    let standard = |node, name: &str| types.borrow_mut().unshadowed(node, name);
    let Some(scope) = inputs::Scope::new(function, bytes, facts, summary, &standard) else {
        return proofs;
    };
    for (index, op) in facts.operations.iter().enumerate() {
        if !candidate(op) {
            continue;
        }
        let Some(node) =
            function.named_descendant_for_byte_range(op.span.start as usize, op.span.end as usize)
        else {
            continue;
        };
        let Some(call) = call(node, bytes) else {
            continue;
        };
        if op.span != Span::from(node)
            || !is_python
                && *file.has_cfg.get_or_init(|| {
                    std::str::from_utf8(bytes).is_ok_and(|source| source.contains("cfg"))
                })
                && crate::advisory::rust_concurrency::disabled_by_cfg(node, bytes)
        {
            continue;
        }
        let python = (is_python
            && (matches!(
                call.leaf,
                "get"
                    | "head"
                    | "request"
                    | "execute"
                    | "to_thread"
                    | "sleep"
                    | "urlopen"
                    | "post"
                    | "put"
                    | "patch"
                    | "options"
                    | "delete"
                    | "send"
            ) || call.function.kind() == "identifier"))
            .then(|| {
                file.python
                    .get_or_init(|| PythonReads::new(file.root, file.bytes))
                    as &dyn PythonReadSites<'t>
            });
        let c = Site {
            node,
            function,
            bytes,
            imports,
            python,
            rust_path: &|at, raw| types.borrow_mut().path(at, raw),
        };
        // Sync edges must include constants and no-argument calls. Their
        // blocking behavior is independent of loop and input identities.
        if file.full && scope.eager(node, bound, proofs.async_body) {
            let blocking = if is_python {
                python
                    .and_then(|p| p.blocking(node))
                    .and_then(Blocking::python)
            } else if !proofs.async_body {
                file.rust_blocking
                    .get_or_init(|| {
                        crate::advisory::rust_concurrency::BlockingSites::collect(
                            file.root, file.bytes,
                        )
                    })
                    .get(node)
                    .map(Blocking::Rust)
            } else {
                None
            };
            let guard = |sleep| {
                async_work::Guard::capture(function, node, bytes, sleep, |arg| scope.actual(arg))
            };
            if let Some(kind) = blocking {
                if let Some(guard) = guard(kind == Blocking::Sleep) {
                    proofs.blocks.push(Block {
                        op: index as u16,
                        kind,
                        guard,
                    });
                }
            } else if op.kind == OperationKind::Call
                && scope.callable(call.function)
                && let Some(guard) = guard(false)
            {
                proofs.synchronous[index] = Some(Box::new(async_work::Invocation::new(
                    guard,
                    call.args,
                    |arg| scope.actual(arg),
                )));
            }
        }
        if !scope.eligible(node, op, bound) {
            continue;
        }
        let independent = |python_file| {
            file.full
                && proofs.async_body
                && async_work::independent(function, node, bytes, op, facts, summary, python_file)
                && (is_python || standard(node, "Vec") && standard(node, "vec"))
        };
        let read = if is_python {
            file.database
                .then(|| django::classify(&c))
                .flatten()
                .or_else(|| python.and_then(|_| python::classify(&c, &scope, file.database)))
                .or_else(|| {
                    if !file.full || !proofs.async_body || !async_work::awaited(node) {
                        return None;
                    }
                    let path = python?.async_file_read(node)?;
                    Some(Read {
                        kind: Kind::PythonFile,
                        inputs: vec![path],
                    })
                })
        } else {
            rust::classify(&c).or_else(|| {
                if file.full && proofs.async_body {
                    rust::async_file(&c)
                } else {
                    None
                }
            })
        };
        if let Some(read) = read {
            if (if read.kind.performance() {
                file.full
            } else {
                file.database
            }) && let Some(input) = scope.inputs(&read.inputs, op)
                && input != Input::default()
            {
                let independent =
                    read.kind.performance() && independent(read.kind == Kind::PythonFile);
                if read.kind.file_read() && !independent {
                    continue;
                }
                proofs.sources.push(Source {
                    independent,
                    op: index as u16,
                    kind: read.kind,
                    input,
                });
            }
            continue;
        }
        if op.kind == OperationKind::Call
            && scope.callable(call.function)
            && let Some(mut args) = scope.arguments(node, &call, op)
        {
            args.independent = args.awaited && independent(false);
            proofs.arguments[index] = Some(Box::new(args));
        }
    }
    proofs
}

pub(super) fn review_local(
    path: &Path,
    cfg: &Config,
    summaries: &[FuncSummary],
    diags: &mut Vec<Diag>,
) {
    for summary in summaries {
        let Some(facts) = summary
            .performance
            .as_deref()
            .filter(|f| f.is_current() && !f.incomplete)
        else {
            continue;
        };
        let Some(project) = facts.project.as_ref() else {
            continue;
        };
        // Let the existing AST rule keep ownership of direct warnings.
        // Supplement previously unmodeled synchronous client calls.
        if project.async_body && cfg.advisory.performance == PerformanceMode::Full {
            for block in &project.blocks {
                let Some(op) = facts.operations.get(block.op as usize) else {
                    continue;
                };
                let id = block.kind.id();
                if cfg.analysis.disabled_rules.iter().any(|r| r == id)
                    || diags.iter().any(|d| {
                        d.id == id
                            && (d.line, d.col) == (op.span.line as usize, op.span.col as usize)
                    })
                {
                    continue;
                }
                diags.push(block.kind.diagnostic(summary, op, facts, false, Vec::new()));
            }
        }
        for source in &project.reads {
            // Direct Django queries already have an AST rule with its own
            // evaluation, suppression and cache semantics.
            if source.kind == Kind::Django
                || !source.kind.enabled(cfg)
                || cfg
                    .analysis
                    .disabled_rules
                    .iter()
                    .any(|id| id == source.kind.id())
            {
                continue;
            }
            let Some(op) = facts.operations.get(source.op as usize) else {
                continue;
            };
            let Some(index) = op.repeated_by.filter(|i| source.input.depends_on(*i)) else {
                continue;
            };
            let Some(region) = facts.loops.get(index as usize) else {
                continue;
            };
            let d = local::Report {
                summary,
                region,
                site: op.span,
                units: Bound::Fixed(1),
                conditional: op.conditional,
                trace: Vec::new(),
            }
            .render_read(path, source.kind, source.independent);
            if source.kind == Kind::PythonHttp
                && let Some(existing) = diags.iter_mut().find(|other| {
                    matches!(
                        other.id.as_str(),
                        "perf.python.http_client_per_iteration"
                            | "perf.python.http_repeated_request"
                    ) && (other.line, other.col) == (d.line, d.col)
                })
            {
                existing
                    .evidence
                    .get_or_insert_with(Default::default)
                    .performance = d.evidence.and_then(|e| e.performance);
                continue;
            }
            diags.push(d);
        }
    }
}
