//! Textual macro scope inherited by out-of-line Rust modules.
use super::source::ParsedSource;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use tree_sitter::Node;

/// Check possible declaring files once per file with a confirmed candidate.
/// A macro defined before a module declaration is visible within that module.
pub(super) fn inherits_format(file: &Path, root: Option<&Path>) -> bool {
    inherits_format_with_targets(file, root, &[])
}

/// A renderer's own format macro needs an unambiguous Cargo module scope.
pub(super) fn renderer_format_uncertain(file: &Path, root: Option<&Path>) -> bool {
    let Some(root) = root else { return true };
    if !file.starts_with(root) {
        return true;
    }
    let Some(targets) = cargo_targets(file, root) else {
        return true;
    };
    may_relocate_module(file, root, &targets)
        || inherits_format_with_targets(file, Some(root), &targets)
}

fn inherits_format_with_targets(file: &Path, root: Option<&Path>, targets: &[PathBuf]) -> bool {
    inherits(file, root, targets, |path, descendants| {
        check_source(path, declares_macros, |scope, bytes| {
            declares_after_format(scope, descendants, bytes)
        })
    })
}

/// [`inherits_format`] over the declaring files parsed once per scan.
#[cfg(not(feature = "dynamic"))]
pub(super) fn inherits_format_in(
    file: &Path,
    root: Option<&Path>,
    scopes: &super::RustCrateScopes,
) -> bool {
    inherits(file, root, &[], |path, descendants| {
        check_crate_source(scopes, path, declares_macros, |scope, bytes| {
            declares_after_format(scope, descendants, bytes)
        })
    })
}

fn declares_macros(bytes: &[u8]) -> bool {
    bytes.contains(&b'!') || bytes.contains(&b'#')
}

fn inherits(
    file: &Path,
    root: Option<&Path>,
    targets: &[PathBuf],
    ambiguous: impl Fn(&Path, &[&std::ffi::OsStr]) -> bool,
) -> bool {
    let Some(root) = root else { return true };
    if !file.starts_with(root) {
        return false;
    }
    let Some(mut dir) = file.parent() else {
        return true;
    };
    let Some(mut child) = file.file_stem() else {
        return true;
    };
    if child == "mod" {
        let Some(parent) = dir.parent() else {
            return true;
        };
        let Some(name) = dir.file_name() else {
            return true;
        };
        child = name;
        dir = parent;
    }
    let mut descendants = Vec::new();
    for _ in 0..32 {
        if !dir.starts_with(root) {
            return false;
        }
        descendants.push(child);
        let module_file = dir.with_extension("rs");
        let conventional = [
            dir.join("lib.rs"),
            dir.join("main.rs"),
            dir.join("mod.rs"),
            module_file,
        ];
        let other_targets = targets.iter().filter(|path| path.parent() == Some(dir));
        for parent in conventional.iter().chain(other_targets) {
            if parent != file && parent.starts_with(root) && ambiguous(parent, &descendants) {
                return true;
            }
        }
        if dir == root {
            return false;
        }
        let Some(parent) = dir.parent() else {
            return false;
        };
        let Some(name) = dir.file_name() else {
            return false;
        };
        child = name;
        dir = parent;
    }
    true
}

/// A Cargo target can reach the file through a module path override at any
/// depth. Such a route can carry textual macros missed by a directory walk.
fn may_relocate_module(file: &Path, root: &Path, targets: &[PathBuf]) -> bool {
    use std::collections::BTreeSet;
    const MAX_FILES: usize = 128;
    const MAX_DECLARATIONS: usize = 256;
    const MAX_PENDING: usize = 1024;

    let mut pending: Vec<_> = targets
        .iter()
        .filter(|path| *path != file)
        .map(|path| {
            let outside = path
                .parent()
                .is_some_and(|parent| !file.starts_with(parent));
            (path.clone(), outside)
        })
        .collect();
    if pending.is_empty() {
        return false;
    }
    let (Ok(file), Ok(root)) = (file.canonicalize(), root.canonicalize()) else {
        return true;
    };
    let mut visited = BTreeSet::new();
    let mut declarations = 0;
    while let Some((path, redirected)) = pending.pop() {
        let path = match path.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        if path == file {
            if redirected {
                return true;
            }
            continue;
        }
        if !path.starts_with(&root) {
            return true;
        }
        if !visited.insert((path.clone(), redirected)) {
            continue;
        }
        if visited.len() > MAX_FILES {
            return true;
        }
        if check_source(
            &path,
            |bytes| bytes.windows(3).any(|w| w == b"mod") || declares_macros(bytes),
            |scope, bytes| {
                let mut scopes = vec![scope];
                while let Some(scope) = scopes.pop() {
                    for item in scope.named_children(&mut scope.walk()) {
                        let item = if item.kind() == "expression_statement" {
                            item.named_child(0).unwrap_or(item)
                        } else {
                            item
                        };
                        match item.kind() {
                            "mod_item" => {
                                declarations += 1;
                                if declarations > MAX_DECLARATIONS {
                                    return true;
                                }
                                if let Some(body) = item.child_by_field_name("body") {
                                    scopes.push(body);
                                    continue;
                                }
                                let Some((children, overridden)) =
                                    super::rust_crate_scope::module_paths(&path, item, bytes)
                                else {
                                    return true;
                                };
                                if pending.len() + children.len() > MAX_PENDING {
                                    return true;
                                }
                                pending.extend(
                                    children
                                        .into_iter()
                                        .map(|child| (child, redirected || overridden)),
                                );
                            }
                            "macro_invocation" => return true,
                            "extern_crate_declaration"
                                if crate::rust_resolve::has_uncertain_attribute(item, bytes) =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                false
            },
        ) {
            return true;
        }
    }
    false
}

/// Cargo's named and discovered targets can declare siblings just like
/// lib.rs and main.rs. Missing crate context leaves macro scope uncertain.
fn cargo_targets(file: &Path, root: &Path) -> Option<Vec<PathBuf>> {
    const MAX_TARGETS: usize = 128;
    const MAX_DIRECTORY_ENTRIES: usize = 512;
    let Some(package) = crate::rust_resolve::find_crate_root(file, Some(root)) else {
        return (!super::rust_crate_scope::partial_rust_tree(root)).then(Vec::new);
    };
    crate::summary::deps::note_opaque();
    let manifest = super::rust_crate_scope::cargo_manifest(&package.join("Cargo.toml"))?;
    let mut paths = Vec::new();
    let pkg = manifest.get("package");
    let build = pkg.and_then(|p| p.get("build"));
    let build = match build.and_then(toml::Value::as_bool) {
        Some(false) => None,
        _ if pkg.is_some() => Some(build.and_then(toml::Value::as_str).unwrap_or("build.rs")),
        _ => None,
    };
    for path in super::rust_crate_scope::declared_target_paths(&manifest).chain(build) {
        let target = package.join(path);
        if paths.len() == MAX_TARGETS
            || !target.starts_with(root)
            || target.components().any(|part| part == Component::ParentDir)
        {
            return None;
        }
        paths.push(target);
    }
    if let Some(pkg) = pkg {
        for (target, setting) in [("src/lib.rs", "autolib"), ("src/main.rs", "autobins")] {
            let path = package.join(target);
            if pkg.get(setting).and_then(toml::Value::as_bool) != Some(false) && path.is_file() {
                if paths.len() == MAX_TARGETS {
                    return None;
                }
                paths.push(path);
            }
        }
        for (directory, kind, setting) in [
            ("src/bin", "bin", "autobins"),
            ("examples", "example", "autoexamples"),
            ("tests", "test", "autotests"),
            ("benches", "bench", "autobenches"),
        ] {
            let dir = package.join(directory);
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            let named = manifest.get(kind).and_then(toml::Value::as_array);
            let auto = pkg
                .get(setting)
                .and_then(toml::Value::as_bool)
                .unwrap_or_else(|| {
                    named.is_none()
                        || pkg
                            .get("edition")
                            .and_then(toml::Value::as_str)
                            .is_some_and(|e| e != "2015")
                });
            for (i, entry) in entries.enumerate() {
                if i == MAX_DIRECTORY_ENTRIES {
                    return None;
                }
                let path = entry.ok()?.path();
                let (target, name) = if path.extension().is_some_and(|ext| ext == "rs") {
                    (path.clone(), path.file_stem())
                } else {
                    let main = path.join("main.rs");
                    if !main.is_file() {
                        continue;
                    }
                    (main, path.file_name())
                };
                if target == file {
                    continue;
                }
                let entry = named.into_iter().flatten().find(|t| {
                    t.get("name")
                        .and_then(toml::Value::as_str)
                        .map(std::ffi::OsStr::new)
                        == name
                });
                if entry.map_or(auto, |target| target.get("path").is_none()) {
                    if paths.len() == MAX_TARGETS {
                        return None;
                    }
                    paths.push(target);
                }
            }
        }
    }
    Some(paths)
}

/// An inline module or a path override can select a different type from the
/// same-named sibling on disk. A partial source tree may omit its declaring file.
pub(crate) fn file_module_overridden(dir: &Path, name: &str, root: Option<&Path>) -> bool {
    matches!(file_module(dir, &[name], root), Declaration::Replaced)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Declaration {
    Missing,
    External,
    Replaced,
}

fn declaration(mut scope: Node, names: &[&str], bytes: &[u8]) -> Declaration {
    for (i, &name) in names.iter().enumerate().rev() {
        if crate::rust_resolve::uncertain_module_body(scope, bytes)
            || crate::rust_resolve::parse_scope_uses(bytes, scope)
                .aliases
                .keys()
                .any(|key| key.trim_start_matches("r#") == name)
        {
            return Declaration::Replaced;
        }
        let mut walk = scope.walk();
        let mut items = scope.named_children(&mut walk).filter(|item| {
            item.kind() == "mod_item"
                && crate::patterns::rust::name_field(*item, "name", bytes) == Some(name)
        });
        let Some(item) = items.next() else {
            return Declaration::Missing;
        };
        if items.next().is_some() || crate::rust_resolve::has_uncertain_attribute(item, bytes) {
            return Declaration::Replaced;
        }
        match (item.child_by_field_name("body"), i) {
            (None, 0) => return Declaration::External,
            (Some(_), 0) => return Declaration::Replaced,
            (Some(inline), _) => scope = inline,
            (None, _) => return Declaration::Missing,
        }
    }
    Declaration::Missing
}

fn file_module(dir: &Path, names: &[&str], root: Option<&Path>) -> Declaration {
    let mut found = Declaration::Missing;
    for path in [
        dir.join("lib.rs"),
        dir.join("main.rs"),
        dir.join("mod.rs"),
        dir.with_extension("rs"),
    ] {
        if root.is_some_and(|root| !path.starts_with(root)) {
            continue;
        }
        if check_source(
            &path,
            |_| true,
            |scope, bytes| {
                match declaration(scope, names, bytes) {
                    Declaration::Replaced => return true,
                    Declaration::External => found = Declaration::External,
                    Declaration::Missing => (),
                }
                false
            },
        ) {
            return Declaration::Replaced;
        }
    }
    found
}

/// Resolve the module containing a response decision or constructor. Loose files
/// use the sibling convention. Within a crate, every out-of-line declaration
/// must select the file that supplied the summary.
pub(crate) fn unambiguous_response_module(
    file: &Path,
    root: Option<&Path>,
    allow_entrypoint: bool,
) -> bool {
    let Some(root) = root else { return false };
    if super::rust_crate_scope::partial_rust_tree(root) {
        return false;
    }
    let package = crate::rust_resolve::find_crate_root(file, Some(root));
    let src = package.as_ref().map(|dir| dir.join("src"));
    let standalone = || {
        allow_entrypoint
            && package
                .as_ref()
                .is_some_and(|dir| super::rust_crate_scope::cargo_target_entrypoint(file, dir))
    };
    let (Some(mut dir), Some(mut child)) =
        (file.parent(), file.file_stem().and_then(|s| s.to_str()))
    else {
        return false;
    };
    if src.as_ref().is_some_and(|src| !file.starts_with(src)) {
        return standalone();
    }
    if matches!(child, "lib" | "main") && src.as_deref().is_none_or(|src| dir == src) {
        return true;
    }
    if child == "mod" {
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|s| s.to_str()))
        else {
            return false;
        };
        dir = parent;
        child = name;
    }
    let mut names = Vec::new();
    while dir.starts_with(root) {
        // An inline parent has no source file here. Retain its descendants to
        // check their declarations in the next enclosing source file.
        names.push(child);
        match file_module(dir, &names, Some(root)) {
            Declaration::Replaced => return standalone(),
            Declaration::External => names.clear(),
            Declaration::Missing => (),
        }
        if dir == root || src.as_deref() == Some(dir) {
            return src.is_none() || names.is_empty() || standalone();
        }
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|s| s.to_str()))
        else {
            return false;
        };
        dir = parent;
        child = name;
    }
    false
}

/// An inner macro_use on an out-of-line module can export its textual macros
/// to subsequent items in its parent. Comments and inner attributes of nested
/// modules do not export anything to that parent.
#[cfg(not(feature = "dynamic"))]
pub(super) fn may_export_macros(path: &Path) -> bool {
    check_source(
        path,
        |_| true,
        |scope, bytes| {
            scope.named_children(&mut scope.walk()).any(|item| {
                // An inner procedural attribute can replace the whole module.
                item.kind() == "inner_attribute_item"
                    && crate::rust_resolve::uncertain_attribute(item, bytes)
                    || item.kind() == "shebang"
            })
        },
    )
}

/// What a module scope declares, independent of the route searched below it.
#[cfg(not(feature = "dynamic"))]
#[derive(Debug)]
pub(super) struct ScopeFacts {
    uncertain: bool,
    aliases: std::collections::BTreeSet<String>,
    /// Position and declaration of the first module item of each name.
    modules: std::collections::BTreeMap<String, (usize, Declaration)>,
    /// Position of the first item that could change the macros or modules
    /// that a later module declaration sees.
    first_block: usize,
    crate_macros: bool,
}

#[cfg(not(feature = "dynamic"))]
impl ScopeFacts {
    fn new(scope: Node, bytes: &[u8], dir: &Path, scopes: &super::RustCrateScopes) -> Self {
        use crate::rust_resolve::{uncertain_attribute, uncertain_module_body};
        let mut modules = std::collections::BTreeMap::new();
        let mut first_block = usize::MAX;
        for (i, item) in scope.named_children(&mut scope.walk()).enumerate() {
            let blocks = match item.kind() {
                "attribute_item" => {
                    uncertain_attribute(item, bytes)
                        && !item
                            .named_child(0)
                            .and_then(|attr| attr.named_child(0))
                            .is_some_and(|name| name.utf8_text(bytes) == Ok("cfg"))
                }
                "mod_item" => match crate::patterns::rust::name_field(item, "name", bytes) {
                    None => true,
                    Some(name) => {
                        let body = item.child_by_field_name("body");
                        let declared = if body.is_some()
                            || crate::rust_resolve::has_uncertain_attribute(item, bytes)
                        {
                            Declaration::Replaced
                        } else {
                            Declaration::External
                        };
                        modules
                            .entry(name.to_owned())
                            .and_modify(|(_, d)| *d = Declaration::Replaced)
                            .or_insert((i, declared));
                        body.is_none() && !scopes.plain_format_module(dir, name)
                            || body.is_some_and(|body| uncertain_module_body(body, bytes))
                    }
                },
                _ => false,
            };
            if blocks {
                first_block = first_block.min(i);
            }
        }
        ScopeFacts {
            uncertain: uncertain_module_body(scope, bytes),
            aliases: crate::rust_resolve::parse_scope_uses(bytes, scope)
                .aliases
                .keys()
                .map(|key| key.trim_start_matches("r#").to_owned())
                .collect(),
            modules,
            first_block,
            crate_macros: imports_crate_macros(scope, bytes),
        }
    }

    /// [`declaration`] of one name in this scope.
    fn declaration(&self, name: &str) -> Declaration {
        if self.uncertain || self.aliases.contains(name) {
            return Declaration::Replaced;
        }
        self.modules
            .get(name)
            .map_or(Declaration::Missing, |&(_, declared)| declared)
    }
}

#[cfg(not(feature = "dynamic"))]
fn scope_facts(
    scope: Node,
    bytes: &[u8],
    file: &Path,
    dir: &Path,
    scopes: &super::RustCrateScopes,
) -> std::sync::Arc<ScopeFacts> {
    scopes.scope_facts((file.to_owned(), dir.to_owned(), scope.id()), || {
        ScopeFacts::new(scope, bytes, dir, scopes)
    })
}

/// `scope` is a node of the tree that [`check_crate_source`] keeps for `file`.
#[cfg(not(feature = "dynamic"))]
#[allow(clippy::too_many_arguments)]
fn declared_siblings(
    scope: Node,
    bytes: &[u8],
    file: &Path,
    dir: &Path,
    names: &[&str],
    owner: &str,
    scopes: &super::RustCrateScopes,
) -> bool {
    let Some((&child, parents)) = names.split_last() else {
        return false;
    };
    let facts = scope_facts(scope, bytes, file, dir, scopes);
    if facts.uncertain || parents.is_empty() && facts.declaration(owner) != Declaration::External {
        return false;
    }
    // Every item before the route's declaration must leave its macros and
    // module paths alone.
    let Some(&(index, _)) = facts.modules.get(child) else {
        return false;
    };
    if facts.first_block < index {
        return false;
    }
    let Some(item) = scope.named_children(&mut scope.walk()).nth(index) else {
        return false;
    };
    if crate::rust_resolve::has_uncertain_attribute(item, bytes) {
        return false;
    }
    if parents.is_empty() {
        return facts.declaration(child) == Declaration::External;
    }
    let subdir = dir.join(child);
    if let Some(body) = item.child_by_field_name("body") {
        return declared_siblings(body, bytes, file, &subdir, parents, owner, scopes);
    }
    if facts.declaration(child) != Declaration::External {
        return false;
    }
    let flat = subdir.with_extension("rs");
    let nested = subdir.join("mod.rs");
    let path = match (flat.is_file(), nested.is_file()) {
        (true, false) => flat,
        (false, true) => nested,
        _ => return false,
    };
    let mut proven = false;
    check_crate_source(
        scopes,
        &path,
        |_| true,
        |body, bytes| {
            proven = declared_siblings(body, bytes, &path, &subdir, parents, owner, scopes);
            false
        },
    );
    proven
}

/// Both siblings must be declared by the same compiled library. A source
/// directory by itself cannot establish which macro its caller inherits.
#[cfg(not(feature = "dynamic"))]
pub(super) fn direct_library_siblings(
    file: &Path,
    getter: &Path,
    root: &Path,
    scopes: &super::RustCrateScopes,
) -> bool {
    crate::summary::deps::note_opaque();
    let Some(package) = crate::rust_resolve::find_crate_root(file, Some(root)) else {
        return false;
    };
    let src = package.join("src");
    let Some(parent) = file.parent().and_then(|p| p.strip_prefix(&src).ok()) else {
        return false;
    };
    let (Some(route), Some(owner)) = (
        file.file_stem().and_then(|s| s.to_str()),
        getter.file_stem().and_then(|s| s.to_str()),
    ) else {
        return false;
    };
    if !package.starts_with(root)
        || matches!(route, "lib" | "main" | "mod")
        || file.with_extension("").join("mod.rs").exists()
        || !getter.is_file()
        || getter.with_extension("").join("mod.rs").exists()
        || src.join("lib.rs") == getter
    {
        return false;
    }
    let Some(manifest) = super::rust_crate_scope::cargo_manifest(&package.join("Cargo.toml"))
    else {
        return false;
    };
    let Some(pkg) = manifest.get("package") else {
        return false;
    };
    let lib = manifest.get("lib");
    if lib.is_none() && pkg.get("autolib").and_then(toml::Value::as_bool) == Some(false)
        || lib
            .and_then(|lib| lib.get("path"))
            .and_then(toml::Value::as_str)
            .is_some_and(|path| package.join(path) != src.join("lib.rs"))
    {
        return false;
    }
    let mut names = vec![route];
    for part in parent.iter().rev() {
        let Some(name) = part.to_str() else {
            return false;
        };
        names.push(name);
    }
    let lib = src.join("lib.rs");
    let mut both = false;
    check_crate_source(
        scopes,
        &lib,
        |_| true,
        |scope, bytes| {
            both = names.len() <= 32
                && !scope_facts(scope, bytes, &lib, &src, scopes).crate_macros
                && declared_siblings(scope, bytes, &lib, &src, &names, owner, scopes);
            false
        },
    );
    // The stored method summary describes source syntax. An attribute can
    // replace or remove that implementation before the compiler selects it.
    both && !check_source(getter, |bytes| bytes.contains(&b'#'), unknown_attribute)
}

/// `#[macro_use] extern crate` fills the macro prelude of the whole crate,
/// wherever the item appears in the crate root, and can shadow std's macros.
#[cfg(not(feature = "dynamic"))]
fn imports_crate_macros(root: Node, bytes: &[u8]) -> bool {
    let mut nodes = vec![root];
    while let Some(node) = nodes.pop() {
        if node.kind() == "extern_crate_declaration"
            && crate::rust_resolve::has_uncertain_attribute(node, bytes)
        {
            return true;
        }
        nodes.extend(node.named_children(&mut node.walk()));
    }
    false
}

#[cfg(not(feature = "dynamic"))]
fn unknown_attribute(root: Node, bytes: &[u8]) -> bool {
    let mut nodes = vec![root];
    while let Some(node) = nodes.pop() {
        if matches!(node.kind(), "attribute_item" | "inner_attribute_item")
            && crate::rust_resolve::uncertain_attribute(node, bytes)
        {
            return true;
        }
        nodes.extend(node.named_children(&mut node.walk()));
    }
    false
}

fn check_source(
    path: &Path,
    relevant: impl Fn(&[u8]) -> bool,
    check: impl FnOnce(Node, &[u8]) -> bool,
) -> bool {
    load_source(path, &relevant).check(relevant, check)
}

/// A declaring file as the lexical checks see it.
#[derive(Debug)]
pub(super) enum Source {
    Absent,
    /// Unreadable, too large or not a regular file.
    Opaque,
    Irrelevant,
    /// The tree is missing when the file is not plain Rust or has parse errors.
    Read(Vec<u8>, Option<tree_sitter::Tree>),
}

impl Source {
    /// Whether the file may change the result: absent and irrelevant files
    /// cannot, unparsed ones may, and a parsed one answers `check`.
    fn check(
        &self,
        relevant: impl Fn(&[u8]) -> bool,
        check: impl FnOnce(Node, &[u8]) -> bool,
    ) -> bool {
        match self {
            Source::Absent | Source::Irrelevant => false,
            Source::Opaque => true,
            Source::Read(bytes, _) if !relevant(bytes) => false,
            Source::Read(_, None) => true,
            Source::Read(bytes, Some(tree)) => {
                let _valid = crate::cfg::ValidSourceGuard::new(bytes);
                check(tree.root_node(), bytes)
            }
        }
    }
}

fn load_source(path: &Path, relevant: impl Fn(&[u8]) -> bool) -> Source {
    const MAX_BYTES: u64 = 256 * 1024;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::summary::deps::note_is_file(path, false);
            return Source::Absent;
        }
        Err(_) => {
            crate::summary::deps::note_opaque();
            return Source::Opaque;
        }
    };
    // The lexical proof depends on the declaring file's contents.
    crate::summary::deps::note_opaque();
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Source::Opaque;
    }
    let mut bytes = Vec::new();
    if std::fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .is_err()
        || bytes.len() as u64 > MAX_BYTES
    {
        return Source::Opaque;
    }
    if !relevant(&bytes) {
        return Source::Irrelevant;
    }
    let tree = match ParsedSource::try_new(&bytes, path, None) {
        Ok(Some(source)) if !source.tree.root_node().has_error() => Some(source.tree.clone()),
        _ => None,
    };
    Source::Read(bytes, tree)
}

/// Every candidate in a crate reads the same root and declaring files, so
/// one scan reads and parses each of them once. Each read is recorded as
/// [`load_source`] records it.
#[cfg(not(feature = "dynamic"))]
fn check_crate_source(
    scopes: &super::RustCrateScopes,
    path: &Path,
    relevant: impl Fn(&[u8]) -> bool,
    check: impl FnOnce(Node, &[u8]) -> bool,
) -> bool {
    // The compiler rejects a source file that is not UTF-8, so its tree
    // proves nothing about the crate.
    let source = scopes.crate_source(path, || match load_source(path, |_| true) {
        Source::Read(bytes, Some(_)) if std::str::from_utf8(&bytes).is_err() => {
            Source::Read(bytes, None)
        }
        source => source,
    });
    match &*source {
        Source::Absent => crate::summary::deps::note_is_file(path, false),
        _ => crate::summary::deps::note_opaque(),
    }
    source.check(relevant, check)
}

fn declares_after_format(scope: Node, descendants: &[&std::ffi::OsStr], bytes: &[u8]) -> bool {
    let Some((child, rest)) = descendants.split_last() else {
        return false;
    };
    let mut rebound = false;
    let mut cursor = scope.walk();
    for item in scope.named_children(&mut cursor) {
        match item.kind() {
            "macro_definition" => {
                rebound |= item
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(bytes).ok())
                    .is_some_and(|name| name.trim_start_matches("r#") == "format");
            }
            "attribute_item" => {
                let attribute = item.named_child(0);
                let name = attribute
                    .and_then(|n| n.named_child(0))
                    .and_then(|n| n.utf8_text(bytes).ok());
                // A path override can also redirect the sibling holding the
                // getter or constructor whose summary confirmed this finding.
                let conditional = attribute.filter(|_| name == Some("cfg_attr"));
                if name == Some("path")
                    || conditional.is_some_and(|attr| has_attribute_token(attr, "path", bytes))
                {
                    return true;
                }
                rebound |= name == Some("macro_use")
                    || conditional
                        .is_some_and(|attr| has_attribute_token(attr, "macro_use", bytes));
            }
            "macro_invocation" => rebound = true,
            "expression_statement"
                if item
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "macro_invocation") =>
            {
                rebound = true;
            }
            "mod_item"
                if item
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(bytes).ok())
                    .is_some_and(|name| name.trim_start_matches("r#") == *child)
                    && (rebound
                        || item
                            .child_by_field_name("body")
                            .is_some_and(|body| declares_after_format(body, rest, bytes))) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// cfg_attr can nest attributes. Only identifier tokens introduce an attribute.
fn has_attribute_token(attribute: Node, name: &str, bytes: &[u8]) -> bool {
    let mut stack = vec![attribute];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier"
            && node
                .utf8_text(bytes)
                .is_ok_and(|text| text.trim_start_matches("r#") == name)
        {
            return true;
        }
        if matches!(node.kind(), "attribute" | "token_tree") {
            stack.extend(node.named_children(&mut node.walk()));
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn declared_cargo_targets_contribute_textual_macro_scope() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let src = root.join("src");
        fs::create_dir(&src).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            r#"
[package]
name = "presenter"
version = "0.1.0"
edition = "2024"
autobins = false

[[bin]]
name = "presenter"
path = "src/presentation.rs"
"#,
        )
        .unwrap();
        let parent = src.join("presentation.rs");
        let child = src.join("view.rs");
        fs::write(
            &child,
            "pub fn caption() -> String { format!(\"Caption\") }",
        )
        .unwrap();
        let format = "macro_rules! format { ($($t:tt)*) => { String::new() } }";
        fs::write(&parent, format!("{format}\nmod view;\nfn main() {{}}")).unwrap();
        assert!(renderer_format_uncertain(&child, Some(root)));
        fs::write(&parent, format!("mod view;\n{format}\nfn main() {{}}")).unwrap();
        assert!(!renderer_format_uncertain(&child, Some(root)));
        assert!(renderer_format_uncertain(&child, Some(&src)));
    }

    #[test]
    fn discovered_cargo_targets_can_declare_modules() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"presenter\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let bins = root.join("src/bin");
        fs::create_dir_all(&bins).unwrap();
        fs::write(
            bins.join("presenter.rs"),
            "macro_rules! format { ($($t:tt)*) => { String::new() } } mod view; fn main() {}",
        )
        .unwrap();
        let child = bins.join("view.rs");
        fs::write(
            &child,
            "pub fn caption() -> String { format!(\"Caption\") }",
        )
        .unwrap();
        assert!(renderer_format_uncertain(&child, Some(root)));
    }

    #[test]
    fn a_cargo_target_can_relocate_a_module_outside_its_directory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir(root.join("tools")).unwrap();
        fs::create_dir(root.join("views")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            r#"
[package]
name = "presenter"
version = "0.1.0"
edition = "2024"

[[bin]]
name = "presenter"
path = "tools/presentation.rs"
"#,
        )
        .unwrap();
        fs::write(
            root.join("tools/presentation.rs"),
            r#"
macro_rules! format { ($($t:tt)*) => { String::new() } }
#[path = "../views/caption.rs"]
mod view;
fn main() {}
"#,
        )
        .unwrap();
        let selected = root.join("views/caption.rs");
        let other = root.join("views/footer.rs");
        for file in [&selected, &other] {
            fs::write(file, "pub fn text() -> String { format!(\"Caption\") }").unwrap();
        }
        assert!(renderer_format_uncertain(&selected, Some(root)));
        assert!(!renderer_format_uncertain(&other, Some(root)));

        fs::write(
            root.join("tools/presentation.rs"),
            "macro_rules! format { ($($t:tt)*) => { String::new() } } mod bridge; fn main() {}",
        )
        .unwrap();
        fs::create_dir(root.join("views/nested")).unwrap();
        fs::write(
            root.join("tools/bridge.rs"),
            "#[path = \"../views/nested/mod.rs\"] mod view;",
        )
        .unwrap();
        fs::write(root.join("views/nested/mod.rs"), "mod caption;").unwrap();
        let nested = root.join("views/nested/caption.rs");
        fs::write(&nested, "pub fn text() -> String { format!(\"Caption\") }").unwrap();
        assert!(renderer_format_uncertain(&nested, Some(root)));
        assert!(!renderer_format_uncertain(&other, Some(root)));
    }

    #[test]
    fn conventional_and_relocated_routes_keep_separate_macro_proofs() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let src = root.join("src");
        fs::create_dir_all(src.join("views")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"presenter\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            src.join("main.rs"),
            "mod ordinary; macro_rules! format { ($($t:tt)*) => { String::new() } } mod bridge; fn main() {}",
        )
        .unwrap();
        fs::write(
            src.join("bridge.rs"),
            "#[path = \"views/caption.rs\"] mod view;",
        )
        .unwrap();
        let ordinary = src.join("ordinary.rs");
        let relocated = src.join("views/caption.rs");
        for file in [&ordinary, &relocated] {
            fs::write(file, "pub fn text() -> String { format!(\"Caption\") }").unwrap();
        }
        assert!(renderer_format_uncertain(&relocated, Some(root)));
        assert!(!renderer_format_uncertain(&ordinary, Some(root)));
    }
}
