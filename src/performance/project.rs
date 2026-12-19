//! Join the source proofs with resolved sites after the two file passes.
//! No project finding is stored in an individual caller's replay unit.
mod blocking;
mod propagation;
mod reads;
mod report;
mod resolution;
pub(super) use resolution::{
    CBindings, CppBindings, EcmaBindings, GoBindings, JavaClasses, PhpNames, RubyBindings,
    c_linkage, cpp_linkage, java_package, php_namespace,
};
#[cfg(test)]
mod tests;

use super::{
    async_work, io,
    local::{self, Export, ExportKind},
    model::*,
    syntax::{self, Imports},
};
use crate::{
    advisory::rust_memory::TypeScope,
    callgraph::{CallGraph, CallGraphAnalysis},
    commands::scan::Diag,
    database::index::Indexer,
    errors::NyxResult,
    summary::{FuncSummary, GlobalSummaries},
    utils::Config,
};
use petgraph::graph::NodeIndex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::LazyLock,
};
use tree_sitter::Node;

/// Keep the formal-to-actual mapping in Operation.arguments. One mask bit
/// per positional argument records whether it is stable across the region.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Call {
    op: u16,
    // None retains a synchronous or awaited edge without granting a
    // reusable cost proof. Some(0) can still forward a constant cost.
    stable: Option<u32>,
    synchronous: Option<Box<async_work::Invocation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    io: Option<Box<io::Arguments>>,
    reference: Reference,
    statement: Option<(u32, u32)>,
    /// A hash of this call alone, independent of a helper's line numbers.
    site_hash: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Reference {
    Go {
        module: Option<String>,
        package: String,
        name: String,
    },
    Ecma {
        module: String,
        exported: String,
    },
    EcmaLocal(u32),
    Local(String),
    Python(String),
    Rust(String),
    Method(String),
    Java {
        class: String,
        name: String,
    },
    Cpp {
        name: String,
        declaration: resolution::CppFunction,
    },
    C {
        name: String,
        declaration: resolution::CFunction,
    },
    Ruby {
        owner: Option<String>,
        name: String,
    },
    Php {
        class: Option<String>,
        name: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProjectFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    java_method: Option<resolution::JavaMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    c_function: Option<resolution::CFunction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpp_function: Option<resolution::CppFunction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ruby_method: Option<resolution::RubyMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    php_target: Option<resolution::PhpTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ecma_exports: Vec<String>,
    exports: Vec<Export>,
    calls: Vec<Call>,
    pub(super) reads: Vec<io::Source>,
    pub(super) async_body: bool,
    pub(super) blocks: Vec<async_work::Block>,
    /// Export index and exact method location used by the Rust clone rule.
    #[serde(default, skip_serializing_if = "slice_empty")]
    clone_sites: Box<[(u16, u32, u32)]>,
}

fn slice_empty<T>(items: &[T]) -> bool {
    items.is_empty()
}

pub(super) fn capture<'t>(
    function: Node<'t>,
    bytes: &[u8],
    imports: &Imports<'_>,
    types: &RefCell<TypeScope<'_>>,
    summary: &FuncSummary,
    facts: &FunctionFacts,
    file: &io::File<'_, 't>,
) -> Option<Box<ProjectFacts>> {
    // A later assignment or import can replace a Python function entirely.
    // Retain loops in the original body but never resolve calls to it by name.
    let bound = summary.lang != "python"
        || !summary.container.is_empty()
        || imports.local_function(&summary.name);
    let ecma = super::ecma::supports(&summary.lang);
    let (exports, proofs, mut reads) = if summary.lang == "cpp" {
        super::cpp::proofs(function, bytes, imports, summary, facts, file)
    } else if summary.lang == "c" {
        super::c::proofs(function, bytes, imports, summary, facts, file)
    } else if summary.lang == "ruby" {
        super::ruby::proofs(function, bytes, imports, summary, facts, file)
    } else if summary.lang == "php" {
        super::php::proofs(function, bytes, imports, summary, facts, file)
    } else if summary.lang == "java" {
        super::java::proofs(function, bytes, imports, summary, facts, file)
    } else if summary.lang == "go" {
        super::go::proofs(function, bytes, imports, summary, facts, file)
    } else if ecma {
        super::ecma::proofs(function, bytes, imports, summary, facts, file)
    } else {
        let (mut exports, proofs) = if file.full {
            local::proofs(function, bytes, imports, types, summary, facts)
        } else {
            Default::default()
        };
        if !bound {
            exports.clear();
        }
        (
            exports,
            proofs,
            io::capture(function, file, imports, types, summary, facts, bound),
        )
    };
    let mut calls = Vec::with_capacity(proofs.len());
    let mut proofs = proofs.into_iter().peekable();
    for (index, io) in reads.arguments.into_iter().enumerate() {
        let proof = proofs.next_if(|p| usize::from(p.op) == index);
        let synchronous = reads.synchronous[index].take();
        if proof.is_none() && io.is_none() && synchronous.is_none() {
            continue;
        }
        let op = &facts.operations[index];
        if !bound && op.repeated_by.is_none() && synchronous.is_none() {
            continue;
        }
        let Some(node) =
            function.named_descendant_for_byte_range(op.span.start as usize, op.span.end as usize)
        else {
            continue;
        };
        let Some(call) = syntax::call(node, bytes) else {
            continue;
        };
        // The argument map is positional. Do not zip it across splats or
        // keyword arguments, or interpret a generator as multiple actuals.
        if Span::from(node) != op.span
            || (summary.lang == "ruby"
                && (super::ruby::args(call.args).is_none()
                    || node.child_by_field_name("block").is_some()))
            || call.args.kind() == "generator_expression"
            || syntax::children(call.args).any(|n| {
                matches!(
                    n.kind(),
                    "keyword_argument"
                        | "list_splat"
                        | "dictionary_splat"
                        | "spread_element"
                        | "variadic_argument"
                )
            })
        {
            continue;
        }
        let Some(reference) = resolution::reference(&call, bytes, imports, summary) else {
            continue;
        };
        let site_hash = short_hash(blake3::hash(&bytes[node.byte_range()]));
        let statement = syntax::statement_anchor(node).map(|n| {
            let span = Span::from(n);
            (span.line, span.col)
        });
        calls.push(Call {
            op: index as u16,
            synchronous,
            stable: proof.map(|p| p.stable),
            io,
            reference,
            site_hash,
            statement,
        });
    }
    if exports.is_empty() && calls.is_empty() && reads.sources.is_empty() && reads.blocks.is_empty()
    {
        return None;
    }
    let clone_sites = exports
        .iter()
        .filter_map(|export| {
            if summary.lang != "rust"
                || !matches!(export.kind, ExportKind::Copy | ExportKind::ReadCopy)
            {
                return None;
            }
            let span = facts.operations[usize::from(export.op)].span;
            let node =
                function.named_descendant_for_byte_range(span.start as usize, span.end as usize)?;
            let method = syntax::call(node, bytes)?
                .function
                .child_by_field_name("field")?;
            let point = Span::from(method);
            (syntax::text(method, bytes) == "clone").then_some((export.op, point.line, point.col))
        })
        .collect();
    Some(Box::new(ProjectFacts {
        cpp_function: (summary.lang == "cpp")
            .then(|| resolution::cpp_function(function, bytes, imports))
            .flatten(),
        c_function: (summary.lang == "c")
            .then(|| resolution::c_function(function, bytes, imports))
            .flatten(),
        ruby_method: (summary.lang == "ruby")
            .then(|| resolution::ruby_method(function, bytes, imports, facts, &reads.sources))
            .flatten(),
        php_target: (summary.lang == "php")
            .then(|| resolution::php_target(function, bytes, imports))
            .flatten(),
        java_method: (summary.lang == "java")
            .then(|| resolution::java_method(function, bytes, imports))
            .flatten(),
        go_package: if summary.lang == "go" && function.kind() == "function_declaration" {
            GoBindings::get(imports, function, bytes)
                .package()
                .map(str::to_owned)
        } else {
            None
        },
        ecma_exports: if ecma {
            resolution::ecma_exports(function, bytes, imports)
        } else {
            Vec::new()
        },
        exports,
        calls,
        clone_sites,
        reads: reads.sources,
        async_body: reads.async_body,
        blocks: reads.blocks,
    }))
}

/// A direct helper can expose typed scans and reductions. Callers pass
/// actual argument identities separately from the mask of stable inputs.
pub(super) fn simple_proofs(
    facts: &FunctionFacts,
    full: bool,
    classify: impl Fn(usize, &Operation) -> Option<Export>,
) -> (Vec<Export>, Vec<local::CallProof>) {
    if !full {
        return Default::default();
    }
    let helper = facts.loops.is_empty()
        && facts.mutated.is_empty()
        && facts.operations.iter().all(|op| {
            matches!(
                op.kind,
                OperationKind::LinearScan
                    | OperationKind::Compute
                    | OperationKind::Copy
                    | OperationKind::KeyLookup
            )
        });
    let mut exports = Vec::new();
    let mut proofs = Vec::new();
    for (i, op) in facts.operations.iter().enumerate() {
        if helper && let Some(witness) = classify(i, op) {
            exports.push(witness);
        }
        if op.kind != OperationKind::Call || op.repeated_by != op.enclosing_loop ||
            op.repeated_by.is_some_and(|index| {
                matches!(facts.loops[index as usize].bound, Bound::Fixed(n) if n <= local::SMALL)
            }) {
            continue;
        }
        let mut stable = 0;
        for (i, arg) in op.arguments.iter().take(32).enumerate() {
            if matches!(arg, Value::Param(_)) && !facts.mutated.contains(arg) {
                stable |= 1u32 << i;
            }
        }
        proofs.push(local::CallProof {
            op: i as u16,
            stable,
        });
    }
    (exports, proofs)
}

fn short_hash(hash: blake3::Hash) -> u64 {
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap())
}

pub(crate) struct ProjectScan<'a> {
    pub root: &'a Path,
    pub files: &'a [PathBuf],
    pub summaries: &'a GlobalSummaries,
    pub graph: &'a CallGraph,
    pub analysis: &'a CallGraphAnalysis,
    pub file_hash: &'a dyn Fn(&Path) -> Option<blake3::Hash>,
}

struct Function<'a> {
    summary: &'a FuncSummary,
    facts: &'a FunctionFacts,
    project: &'a ProjectFacts,
    path: &'a str,
    sibling: u32,
}

type Functions<'a> = HashMap<NodeIndex, Function<'a>>;

fn relative_path<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    // A scan can target one file. Keep its basename in the trace and
    // use that same key for binding local definitions.
    if path == root {
        return path.file_name().map(Path::new);
    }
    path.strip_prefix(root).ok()
}

fn hash_path(fingerprint: &mut blake3::Hasher, path: &Path) {
    let bytes = path.as_os_str().as_encoded_bytes();
    fingerprint.update(&(bytes.len() as u64).to_le_bytes());
    fingerprint.update(bytes);
}

fn signature(value: &impl Serialize) -> NyxResult<[u8; 32]> {
    // Named fields preserve omitted options and disambiguate identities.
    let bytes = rmp_serde::to_vec_named(value)
        .map_err(|err| format!("could not fingerprint performance summary: {err}"))?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

/// Source text in lowercase, with the other spellings of an ASCII name
/// undone: `\u0066` and `\u{66}` escapes, and full-width letters. PHP names
/// ignore case.
// shortcut: other characters Python folds into ASCII, such as U+00AA, are kept, fold with NFKC tables if such source shows up.
fn folded(text: &[u8]) -> String {
    static ESCAPE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\\u+(?:\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4}))").unwrap());
    let text = String::from_utf8_lossy(text);
    let text = ESCAPE.replace_all(&text, |found: &regex::Captures| {
        let digits = found.get(1).or(found.get(2)).map_or("", |m| m.as_str());
        u32::from_str_radix(digits, 16)
            .ok()
            .and_then(char::from_u32)
            .map_or_else(|| found[0].to_owned(), String::from)
    });
    text.chars()
        .map(|c| match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        })
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The ASCII words of source text. A byte order mark or a no-break space next
/// to a name must not become part of it, so other bytes separate words.
fn identifiers(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
        .filter(|word| !word.is_empty())
}

pub(crate) fn review_project(
    scan: ProjectScan<'_>,
    cfg: &Config,
    index: Option<&Indexer>,
    existing: &mut [Diag],
) -> NyxResult<Vec<Diag>> {
    // Most projects have no candidate repeated calls. Avoid rereading source
    // in that case, including on projects with only local performance checks.
    const MAX_DEFINITIONS: usize = 262_144;
    const MAX_CALLS: usize = 131_072;
    let mut definitions = 0;
    let mut calls = 0;
    let mut functions = Functions::new();
    let mut has_loop = false;
    let mut has_async = false;
    let mut has_blocking = false;
    let mut has_export = false;
    for (key, summary) in scan.summaries.iter() {
        if !super::review_enabled(cfg, &summary.lang) {
            continue;
        }
        definitions += 1;
        if definitions > MAX_DEFINITIONS {
            return Ok(Vec::new());
        }
        let Some(facts) = summary.performance.as_deref() else {
            continue;
        };
        let Some(project) = facts.project.as_deref() else {
            continue;
        };
        calls += project.calls.len();
        if calls > MAX_CALLS {
            return Ok(Vec::new());
        }
        if !facts.is_current()
            || facts.incomplete
            || summary.name.len() > 256
            || summary.container.len() > 512
            || summary.param_names.iter().any(|n| n.len() > 256)
            || summary.file_path.len() > 4096
        {
            continue;
        }
        let Some(&id) = scan.graph.index.get(key) else {
            continue;
        };
        let path = Path::new(&summary.file_path);
        // Pass 1 failed on this file, so these facts are left from an earlier scan.
        if (scan.file_hash)(path).is_none() {
            continue;
        }
        let Some(path) = relative_path(path, scan.root).and_then(Path::to_str) else {
            continue;
        };
        let valid_op = |op: u16| facts.operations.get(usize::from(op));
        if project
            .calls
            .iter()
            .any(|c| valid_op(c.op).is_none_or(|op| op.kind != OperationKind::Call))
            || project.exports.iter().any(|e| valid_op(e.op).is_none())
            || project.reads.iter().any(|s| valid_op(s.op).is_none())
            || project.blocks.iter().any(|s| valid_op(s.op).is_none())
        {
            return Ok(Vec::new());
        }
        has_async |= project.async_body && project.calls.iter().any(|c| c.synchronous.is_some());
        has_blocking |= !project.async_body && !project.blocks.is_empty();
        has_loop |= project
            .calls
            .iter()
            .any(|c| facts.operations[usize::from(c.op)].repeated_by.is_some());
        has_export |= !project.exports.is_empty()
            || project
                .reads
                .iter()
                .any(|r| r.kind.enabled(cfg) && r.input.params != 0);
        functions.insert(
            id,
            Function {
                summary,
                facts,
                project,
                path,
                sibling: 0,
            },
        );
    }
    if !(has_loop && has_export || has_async && has_blocking) {
        return Ok(Vec::new());
    }

    let mut rust = resolution::RustModules::default();
    let mut links = resolution::link(&scan, &functions, &mut rust);
    if links.is_empty() {
        return Ok(Vec::new());
    }
    // As for local sites, disambiguate overloads in source order. Include
    // siblings without work so editing one of them cannot renumber another.
    // The graph node index and the file-wide DFS index are both unsuitable
    // as identities in a saved triage decision.
    let mut siblings = scan
        .summaries
        .iter()
        .filter_map(|(key, s)| {
            super::review_enabled(cfg, &s.lang).then_some((
                (&s.file_path, &s.container, &s.name, s.param_count),
                key.disambig,
                key,
            ))
        })
        .collect::<Vec<_>>();
    siblings.sort_unstable_by_key(|&(name, order, _)| (name, order));
    for group in siblings.chunk_by(|a, b| a.0 == b.0) {
        for (ordinal, &(_, _, key)) in group.iter().enumerate().skip(1) {
            if let Some(id) = scan.graph.index.get(key)
                && let Some(f) = functions.get_mut(id)
            {
                f.sibling = ordinal as u32;
            }
        }
    }
    drop(siblings);
    let mut ruby = resolution::RubyClasses::linked(&functions, &links);
    let mut php = resolution::PhpClasses::linked(&functions, &links);
    // A new sibling definition, new import or a previously missing file can
    // change resolution without changing the caller. Check every participating
    // language file before a cache lookup, including files with no exports.
    let mut paths = scan
        .files
        .iter()
        .filter(|p| {
            matches!(
                crate::utils::ext::lowercase_ext(p),
                Some(
                    "py" | "pyi" | "rs" | "ts" | "js" | "go" | "java" | "php" | "rb" | "c" | "cpp"
                )
            )
        })
        .collect::<Vec<_>>();
    paths.sort_unstable();
    paths.dedup();
    let mut hashes = HashMap::with_capacity(paths.len());
    let mut fingerprint = blake3::Hasher::new();
    if index.is_some() {
        hash_path(&mut fingerprint, scan.root);
        fingerprint.update(cfg.analysis_cache_key().as_bytes());
        fingerprint.update(&MODEL_VERSION.to_le_bytes());
    }
    for path in paths {
        let Some(expected) = (scan.file_hash)(path) else {
            // Pass 1 could not read or analyze this file, so what it defines
            // is unknown. An unreadable file is read as empty: it is outside
            // the scan, like an ignored file.
            let text = std::fs::read(path).unwrap_or_default();
            let source = &mut text.as_slice();
            // Reading from memory cannot fail.
            if ruby.needs_check(path) {
                let _ = ruby.check(path, source, &mut links);
            } else if php.needs_check(path) {
                let _ = php.check(path, source, &mut links);
            } else if let Some(relative) = relative_path(path, scan.root)
                && rust.needs_check(relative)
            {
                let _ = rust.check(relative, source, &mut links);
            }
            // A callee whose name or class is a word of the text may have a
            // second definition here.
            let lower = folded(&text);
            let words: HashSet<&[u8]> = identifiers(lower.as_bytes()).collect();
            // A name without a word in it, such as a Ruby operator, is taken as found.
            let found = |name: &str| {
                let name = folded(name.as_bytes());
                !name.is_empty() && identifiers(name.as_bytes()).all(|word| words.contains(word))
            };
            let mut named = HashMap::new();
            links.retain(|_, link| {
                let target = functions[&link.target].summary;
                // `Foo<T>` is declared as `Foo`.
                let class = target.container.split('<').next().unwrap_or_default();
                let class = class.rsplit(['.', ':', '\\']).next().unwrap_or_default();
                !*named
                    .entry((target.name.as_str(), class))
                    .or_insert_with(|| found(&target.name) || found(class))
            });
            if links.is_empty() {
                return Ok(Vec::new());
            }
            if index.is_some() {
                fingerprint.update(b"unanalyzed");
                hash_path(&mut fingerprint, path);
                fingerprint.update(blake3::hash(&text).as_bytes());
            }
            continue;
        };
        let Ok(mut source) = std::fs::File::open(path) else {
            return Ok(Vec::new());
        };
        let live = if ruby.needs_check(path) {
            ruby.check(path, &mut source, &mut links)
        } else if php.needs_check(path) {
            php.check(path, &mut source, &mut links)
        } else if let Some(relative) = relative_path(path, scan.root)
            && rust.needs_check(relative)
        {
            rust.check(relative, &mut source, &mut links)
        } else {
            let mut hash = blake3::Hasher::new();
            std::io::copy(&mut source, &mut hash).map(|_| hash.finalize())
        };
        if live.ok() != Some(expected) || links.is_empty() {
            return Ok(Vec::new());
        }
        hashes.insert(path.as_path(), short_hash(expected));
        if index.is_some() {
            hash_path(&mut fingerprint, path);
            fingerprint.update(expected.as_bytes());
        }
    }
    drop(ruby);
    drop(php);
    let mut digests = Vec::with_capacity(functions.len());
    for (&id, f) in &functions {
        if hashes.get(Path::new(&f.summary.file_path)) != Some(&f.facts.source_hash) {
            return Ok(Vec::new());
        }
        if index.is_none() {
            continue;
        }
        // Node indices depend on parallel insertion order. Only canonical
        // function identities and source-ordered call resolutions are stable.
        let targets: Vec<_> = f
            .project
            .calls
            .iter()
            .map(|site| {
                links
                    .get(&(id, site.op))
                    .map(|link| (&scan.graph.graph[link.target], link.offset))
            })
            .collect();
        digests.push(signature(&(
            &scan.graph.graph[id],
            &f.summary.param_names,
            f.sibling,
            f.facts,
            targets,
        ))?);
    }
    digests.sort_unstable();
    for digest in digests {
        fingerprint.update(&digest);
    }
    let fingerprint = fingerprint.finalize();
    let mut findings =
        crate::advisory::cached_project_findings(index, "performance", &fingerprint, || {
            propagation::analyze(&scan, &functions, &links)
        })?;
    findings.retain(|d| !cfg.analysis.disabled_rules.contains(&d.id));
    blocking::merge(existing, &mut findings);
    report::merge_clones(&functions, existing, &mut findings);
    Ok(findings)
}
