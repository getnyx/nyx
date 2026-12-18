//! Retain exact source bindings. An unqualified unique name in another
//! module is not evidence that it was imported here.
mod c;
mod cpp;
mod ecma;
mod go;
mod java;
mod modules;
mod php;
mod ruby;
mod rust;
pub(in crate::performance) use c::{CBindings, c_linkage};
pub(super) use c::{CFunction, c_function};
pub(in crate::performance) use cpp::{CppBindings, cpp_linkage};
pub(super) use cpp::{CppFunction, cpp_function};
pub(in crate::performance) use ecma::EcmaBindings;
pub(super) use ecma::ecma_exports;
pub(in crate::performance) use go::GoBindings;
pub(in crate::performance) use java::{JavaClasses, java_package};
pub(super) use java::{JavaMethod, java_method};
pub(super) use php::{PhpClasses, PhpTarget, php_target};
pub(in crate::performance) use php::{PhpNames, php_namespace};
pub(in crate::performance) use ruby::RubyBindings;
pub(super) use ruby::{RubyClasses, RubyMethod, ruby_method};
pub(super) use rust::RustModules;

use super::*;
use petgraph::visit::EdgeRef;

pub(super) fn reference(
    call: &syntax::Call<'_, '_>,
    bytes: &[u8],
    imports: &Imports<'_>,
    summary: &FuncSummary,
) -> Option<Reference> {
    if summary.lang == "c" {
        return CBindings::get(imports, call.function, bytes).reference(call, bytes);
    }
    if summary.lang == "cpp" {
        return CppBindings::get(imports, call.function, bytes).reference(call, bytes);
    }
    if summary.lang == "ruby" {
        return RubyBindings::get(imports, call.function, bytes).reference(call, bytes);
    }
    if summary.lang == "go" {
        return GoBindings::get(imports, call.function, bytes).reference(call, bytes);
    }
    if summary.lang == "java" {
        return JavaClasses::get(imports, call.function, bytes).reference(call, bytes, imports);
    }
    if summary.lang == "php" {
        return PhpNames::get(imports, call.function, bytes).reference(call, bytes);
    }
    if matches!(summary.lang.as_str(), "javascript" | "typescript") {
        return EcmaBindings::get(imports, call.function, bytes).reference(call, bytes);
    }
    let raw = syntax::text(call.function, bytes);
    // Bound retained names and reject dynamic callee expressions.
    if raw.is_empty()
        || raw.len() > 512
        || !raw
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '.' | ':'))
    {
        return None;
    }
    let result = if summary.lang == "python" {
        if raw.starts_with("self.")
            && summary
                .param_names
                .first()
                .is_some_and(|name| name == "self")
        {
            if raw.matches('.').count() != 1
                || !imports.unshadowed_method(call.function, bytes, call.leaf)
            {
                return None;
            }
            Reference::Method(call.leaf.into())
        } else if let Some(path) = imports.resolve(raw) {
            if path.len() > 512 {
                return None;
            }
            Reference::Python(path)
        } else if call.receiver.is_none() && imports.local_function(raw) {
            Reference::Local(raw.into())
        } else {
            return None;
        }
    } else if call.receiver.is_some() {
        if !raw.starts_with("self.") || raw.matches('.').count() != 1 {
            return None;
        }
        Reference::Method(call.leaf.into())
    } else {
        rust::reference(call.function, raw, bytes, imports, summary)?
    };
    Some(result)
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Link {
    pub target: NodeIndex,
    /// A method's implicit receiver occupies a formal, not an actual argument.
    pub offset: usize,
}

/// Missing links represent unknown effects. Never combine candidate bodies
/// from a dispatch fan-out or select one by iteration order.
pub(super) type Links = HashMap<(NodeIndex, u16), Link>;

type Definitions<'a> = HashMap<&'a Path, HashMap<(&'a str, &'a str), Option<NodeIndex>>>;

pub(super) fn link(
    scan: &ProjectScan<'_>,
    functions: &Functions<'_>,
    rust: &mut RustModules,
) -> Links {
    let mut definitions = Definitions::new();
    // A second Rust module file makes the binding ambiguous even if it
    // contains no functions, or none of them have performance facts. So does
    // a Python file that pass 1 could not read or analyze.
    for file in scan.files {
        let ext = file.extension();
        if (ext.is_some_and(|ext| ext == "rs")
            || ext.is_some_and(|ext| ext == "py") && (scan.file_hash)(file).is_none())
            && let Some(path) = relative_path(file, scan.root)
        {
            definitions.entry(path).or_default();
        }
    }
    // Include cheap and skipped functions too. Their names can make a
    // previously unique target ambiguous even when they have no exports.
    for (key, summary) in scan.summaries.iter() {
        if !matches!(summary.lang.as_str(), "python" | "rust") {
            continue;
        }
        let Some(path) = relative_path(Path::new(&summary.file_path), scan.root) else {
            continue;
        };
        definitions
            .entry(path)
            .or_default()
            .entry((&key.container, &key.name))
            .and_modify(|slot| *slot = None)
            .or_insert_with(|| scan.graph.index.get(key).copied());
    }
    let modules = modules::Modules::new(scan, functions);
    let c = c::Symbols::new(scan, functions);
    let cpp = cpp::Symbols::new(scan, functions);
    let mut packages = go::Packages::new(scan, functions);
    let java = java::Methods::new(scan, functions);
    let php = php::Symbols::new(scan, functions);
    let ruby = ruby::Methods::new(scan, functions);
    let mut links = Links::new();
    for (&id, caller) in functions {
        if caller.project.calls.is_empty() {
            continue;
        }
        // Index by BOTH the ordinal and location. A stale edge with only the
        // same spelling cannot transfer a cost to a different call.
        let mut edges = HashMap::new();
        for edge in scan.graph.graph.edges(id) {
            let meta = edge.weight();
            if let Some(span) = meta.span {
                edges
                    .entry((meta.ordinal, span))
                    .and_modify(|slot| *slot = None)
                    .or_insert_with(|| (!meta.speculative).then(|| edge.target()));
            }
        }
        for site in &caller.project.calls {
            let op = &caller.facts.operations[usize::from(site.op)];
            let edge = op.ordinal.and_then(|ordinal| {
                edges
                    .get(&(ordinal, (op.span.line, op.span.col)))
                    .or_else(|| edges.get(&(ordinal, site.statement?)))
            });
            let path = Path::new(caller.path);
            let (target, offset) = match &site.reference {
                Reference::C { name, declaration } => {
                    let Some(target) = c.resolve(caller, name, *declaration, functions) else {
                        continue;
                    };
                    (target, 0)
                }
                Reference::Cpp { name, declaration } => {
                    let Some(target) = cpp.resolve(caller, name, *declaration, functions) else {
                        continue;
                    };
                    (target, 0)
                }
                Reference::Ruby { owner, name } => {
                    let Some(target) = ruby.resolve(caller, owner.as_deref(), name) else {
                        continue;
                    };
                    (target, 0)
                }
                Reference::Php { class, name } => {
                    let Some(target) = php.resolve(caller, class.as_deref(), name) else {
                        continue;
                    };
                    (target, 0)
                }
                Reference::Java { class, name } => {
                    let Some(target) = java.resolve(caller, class, name) else {
                        continue;
                    };
                    (target, 0)
                }
                Reference::Go { .. } => {
                    let Some(target) = packages.resolve(path, &site.reference, functions) else {
                        continue;
                    };
                    (target, 0)
                }
                Reference::EcmaLocal(_) | Reference::Ecma { .. } => {
                    let Some(id) = modules.resolve(path, &site.reference) else {
                        continue;
                    };
                    (id, 0)
                }
                Reference::Method(name) => {
                    if caller.summary.container.is_empty() {
                        continue;
                    }
                    let Some(id) = at(&definitions, path, &caller.summary.container, name) else {
                        continue;
                    };
                    (id, 1)
                }
                Reference::Local(name) => {
                    let Some(id) = at(&definitions, path, "", name) else {
                        continue;
                    };
                    (id, 0)
                }
                Reference::Python(reference) => {
                    let Some(id) = python(&definitions, path, reference) else {
                        continue;
                    };
                    (id, 0)
                }
                Reference::Rust(reference) => {
                    let Some(id) = rust.resolve(&definitions, path, reference, (id, site.op))
                    else {
                        continue;
                    };
                    (id, 0)
                }
            };
            // Explicit imports refine missing or ambiguous graph edges (e.g.
            // aliases or calls nested in an assignment). Bare calls may not
            // override a contradictory resolution or dynamic dispatch.
            if matches!(site.reference, Reference::Method(_) | Reference::Local(_))
                && edge.is_some_and(|e| *e != Some(target))
            {
                continue;
            }
            let Some(callee) = functions.get(&target) else {
                continue;
            };
            if callee.summary.lang != caller.summary.lang
                || op.arguments.len() + offset != callee.summary.param_names.len()
            {
                continue;
            }
            links.insert((id, site.op), Link { target, offset });
        }
    }
    links
}

fn at(defs: &Definitions<'_>, path: &Path, container: &str, name: &str) -> Option<NodeIndex> {
    *defs.get(path)?.get(&(container, name))?
}

fn unique(defs: &Definitions<'_>, mut files: Vec<PathBuf>, name: &str) -> Option<NodeIndex> {
    files.sort_unstable();
    files.dedup();
    let mut paths = files.iter().filter(|p| defs.contains_key(p.as_path()));
    let target = paths.next()?;
    if paths.next().is_some() {
        return None;
    }
    at(defs, target, "", name)
}

fn python(defs: &Definitions<'_>, caller: &Path, reference: &str) -> Option<NodeIndex> {
    let dots = reference.bytes().take_while(|b| *b == b'.').count();
    let (module, name) = reference[dots..]
        .rsplit_once('.')
        .unwrap_or(("", &reference[dots..]));
    if dots == 0 && module.is_empty() {
        return None;
    }
    let mut dir = caller.parent()?;
    for _ in 1..dots {
        dir = dir.parent()?;
    }
    let mut files = Vec::new();
    for base in std::iter::once(dir).chain((dots == 0).then_some(Path::new(""))) {
        let path = base.join(module.replace('.', "/"));
        if !module.is_empty() {
            files.push(path.with_extension("py"));
        }
        files.push(path.join("__init__.py"));
    }
    unique(defs, files, name)
}
