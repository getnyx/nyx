//! Structural performance analysis for supported languages. Fact extraction borrows
//! the parsed tree, the body-local CFG and the SSA maps of the existing pass.
//! It never runs the target, re-lowers a body or asks a solver for a bound.

pub(crate) mod async_work;
mod c;
mod c_family;
mod cpp;
mod cpu;
pub use cpu::CpuProfile;
pub(crate) use cpu::{
    capture_manifest, collect_profiles, cpu_enabled, exclude_dynamic_methods, link_cpu, render_cpu,
};
mod ecma;
mod extract;
mod flow;
mod go;
mod io;
mod java;
mod local;
mod model;
mod php;
mod project;
mod ruby;
pub(crate) use project::{ProjectScan, review_project};
mod order;
pub(crate) use order::group_by_driver;
mod site;
pub(crate) mod storage;
mod syntax;
pub(crate) use syntax::python_captures;

pub use model::*;
pub(crate) use site::identify_sites;

use crate::cfg::FileCfg;
use crate::patterns::Severity;
use crate::summary::{FuncSummary, GlobalSummaries, ssa_summary::SsaFuncSummary};
use crate::symbol::FuncKey;
use crate::taint::ssa_transfer::CalleeSsaBody;
use crate::utils::{
    Config,
    config::{AnalysisMode, PerformanceMode},
};
use std::collections::HashMap;
use tree_sitter::Tree;

fn structural_enabled(cfg: &Config) -> bool {
    (cfg.advisory.performance != PerformanceMode::Off || cfg.advisory.database)
        && cfg.scanner.mode != AnalysisMode::Ast
        && Severity::Low <= cfg.scanner.min_severity
}

pub(crate) fn enabled(cfg: &Config, lang: &str) -> bool {
    (structural_enabled(cfg) && matches!(lang, "python" | "rust")) || review_enabled(cfg, lang)
}

pub(crate) fn project_enabled(cfg: &Config) -> bool {
    (cfg.advisory.performance == PerformanceMode::Full || cfg.advisory.database)
        && structural_enabled(cfg)
}

pub(crate) fn review_enabled(cfg: &Config, lang: &str) -> bool {
    project_enabled(cfg)
        && (matches!(
            lang,
            "python" | "rust" | "go" | "java" | "php" | "ruby" | "c" | "cpp"
        ) || ecma::supports(lang))
}

pub(crate) struct ReviewContext<'a> {
    pub global: Option<&'a GlobalSummaries>,
    pub full_path: Option<&'a std::path::Path>,
    pub cfg: &'a Config,
}

pub(crate) fn review(
    root: tree_sitter::Node<'_>,
    bytes: &[u8],
    path: &std::path::Path,
    cfg: &Config,
    summaries: &[FuncSummary],
    findings: &mut Vec<crate::commands::scan::Diag>,
) {
    if cfg.advisory.performance == PerformanceMode::Full {
        local::review(root, bytes, path, cfg, summaries, findings);
    }
    io::review_local(path, cfg, summaries, findings);
}

/// Both maps are borrowed before build_eligible_bodies applies its export
/// policy. Use the entire structural identity, including overloads and closures.
/// Within one file the only difference between keys is namespace normalization.
pub(crate) fn attach(
    file: &FileCfg,
    tree: &Tree,
    bytes: &[u8],
    summaries: &mut [FuncSummary],
    lowered: &HashMap<FuncKey, CalleeSsaBody>,
    ssa: &HashMap<FuncKey, SsaFuncSummary>,
    context: ReviewContext<'_>,
) {
    // Trivial methods can compete with a resolved Java helper even when
    // their own bodies contain no work. Preserve their package for the join.
    if summaries.first().is_some_and(|s| s.lang == "java") {
        let package = project::java_package(tree.root_node(), bytes);
        for summary in summaries.iter_mut() {
            summary.module_path.clone_from(&package);
        }
    }
    if bytes.len() > u32::MAX as usize || summaries.is_empty() || lowered.is_empty() {
        return;
    }
    let Some(namespace) = lowered.keys().next().map(|key| key.namespace.as_str()) else {
        return;
    };
    let mut by_identity = HashMap::with_capacity(summaries.len());
    for body in file.function_bodies() {
        if let Some(key) = &body.meta.func_key {
            by_identity.insert(
                (
                    key.name.as_str(),
                    key.container.as_str(),
                    key.arity.unwrap_or(body.meta.param_count),
                    key.disambig,
                    key.kind,
                ),
                (body, key),
            );
        }
    }
    let imports = std::cell::OnceCell::new();
    let reads = io::File::new(tree.root_node(), bytes, context.cfg);
    let types = std::cell::OnceCell::new();
    let digest = std::cell::OnceCell::new();
    let source_hash = || {
        *digest.get_or_init(|| {
            let hash = blake3::hash(bytes);
            u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap())
        })
    };
    for summary in summaries {
        let Some(&(body, original)) = by_identity.get(&(
            summary.name.as_str(),
            summary.container.as_str(),
            summary.param_count,
            summary.disambig,
            summary.kind,
        )) else {
            continue;
        };
        let mut key = original.clone();
        let (start, end) = body.meta.span;
        let Some(text) = bytes.get(start..end) else {
            continue;
        };
        // A static C or C++ definition is a translation-unit local name, even
        // when its body is too small to export a performance effect.
        if matches!(summary.lang.as_str(), "c" | "cpp") {
            summary.module_path = tree
                .root_node()
                .named_descendant_for_byte_range(start, end)
                .and_then(|node| {
                    let linkage = if summary.lang == "cpp" {
                        project::cpp_linkage
                    } else {
                        project::c_linkage
                    };
                    linkage(
                        node,
                        bytes,
                        imports.get_or_init(|| syntax::Imports::new(tree.root_node(), bytes)),
                    )
                });
        }
        // PHP can switch namespaces within a file. Keep the declaration
        // context even on cheap functions and reused snapshots.
        if summary.lang == "php" {
            summary.module_path = tree
                .root_node()
                .named_descendant_for_byte_range(start, end)
                .and_then(|node| {
                    project::php_namespace(
                        node,
                        bytes,
                        imports.get_or_init(|| syntax::Imports::new(tree.root_node(), bytes)),
                    )
                });
        }
        key.set_namespace(namespace);
        // A caller can pass an incomplete or stale project to the standalone
        // API. Require the same source (including imports) and function span.
        // Keyed reads participate in incremental verification.
        if let Some(facts) = context
            .global
            .and_then(|gs| gs.get(&key))
            .and_then(|s| s.performance.as_ref())
            && facts.is_current()
            && facts.source_hash == source_hash()
            && (facts.span.start as usize, facts.span.end as usize) == (start, end)
        {
            summary.performance = Some(std::sync::Arc::clone(facts));
            continue;
        }
        let inspect_calls = (matches!(summary.lang.as_str(), "go" | "java" | "php" | "c" | "cpp")
            || ecma::supports(&summary.lang))
            && text.contains(&b'(');
        if summary.lang != "ruby"
            && !inspect_calls
            && !syntax::candidate(text, !summary.callees.is_empty())
            // Nested calls inside arithmetic may have no standalone CFG
            // call site. Let the extractor locate the actual operations.
            && !(reads.full && local::recursion::candidate(text, &summary.name))
            && !ssa.get(&key).is_some_and(|s| {
                !s.points_to.is_empty() || !s.field_points_to.param_field_writes.is_empty()
            })
        {
            continue;
        }
        let Some(lowered) = lowered.get(&key) else {
            continue;
        };
        let Some(node) = tree.root_node().named_descendant_for_byte_range(start, end) else {
            continue;
        };
        if node.has_error() || syntax::trivial_body(node) {
            continue;
        }
        let imports = imports.get_or_init(|| syntax::Imports::new(tree.root_node(), bytes));
        let facts = extract::analyze(node, bytes, body, lowered, ssa.get(&key), summary, imports);
        summary.performance = facts.map(|mut snapshot| {
            snapshot.source_hash = source_hash();
            if let Some(path) = context.full_path
                && !snapshot.incomplete
                && !snapshot.operations.is_empty()
            {
                let types = types.get_or_init(|| {
                    std::cell::RefCell::new(crate::advisory::rust_memory::TypeScope::new(
                        bytes, path,
                    ))
                });
                snapshot.project =
                    project::capture(node, bytes, imports, types, summary, &snapshot, &reads);
            }
            std::sync::Arc::new(snapshot)
        });
    }
}
