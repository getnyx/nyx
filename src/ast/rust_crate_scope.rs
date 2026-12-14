//! Crate-root extern names and Cargo dependency aliases.
#[path = "rust_borrow_modules.rs"]
mod borrow_modules;
use crate::patterns::rust::{conditional_item, has_item_macro, name_field};
pub(super) use borrow_modules::module_paths;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, serde::Serialize)]
struct Prelude {
    opaque: bool,
    aliases: BTreeMap<String, bool>,
    children: BTreeSet<PathBuf>,
}

impl Prelude {
    fn standard(&self, name: &str, declared_child: bool) -> bool {
        let builtin = matches!(name, "core" | "std");
        self.aliases
            .get(name)
            .map_or(!self.opaque && builtin, |standard| {
                *standard && (builtin || declared_child)
            })
    }
}

#[derive(Debug, Default, serde::Serialize)]
pub struct RustCrateScopes {
    roots: BTreeMap<PathBuf, BTreeMap<PathBuf, Prelude>>,
    uncertain_vector_modules: BTreeSet<PathBuf>,
    // Every reader marks its pass-2 result opaque, so this list stays out of
    // the cache key and adding a file keeps the other files' cached results.
    #[cfg(not(feature = "dynamic"))]
    #[serde(skip)]
    plain_format_modules: BTreeSet<PathBuf>,
    #[cfg(not(feature = "dynamic"))]
    #[serde(skip)]
    format_sources: ScanMemo<PathBuf, super::rust_format_scope::Source>,
    #[cfg(not(feature = "dynamic"))]
    #[serde(skip)]
    format_scopes: ScanMemo<(PathBuf, PathBuf, usize), super::rust_format_scope::ScopeFacts>,
    partial_borrow_root: bool,
    relocated_borrow_files: BTreeSet<PathBuf>,
    #[serde(skip)]
    explicit_targets: BTreeSet<PathBuf>,
    dependencies: BTreeMap<PathBuf, BTreeSet<String>>,
    auth_manifests: BTreeMap<PathBuf, AuthCargoManifest>,
    map_root_scopes: BTreeMap<PathBuf, bool>,
}

/// Values computed once per scan and shared by the files that need them.
#[cfg(not(feature = "dynamic"))]
#[derive(Debug)]
struct ScanMemo<K, V>(std::sync::Mutex<BTreeMap<K, std::sync::Arc<V>>>);

#[cfg(not(feature = "dynamic"))]
impl<K, V> Default for ScanMemo<K, V> {
    fn default() -> Self {
        ScanMemo(std::sync::Mutex::new(BTreeMap::new()))
    }
}

#[cfg(not(feature = "dynamic"))]
impl<K: Ord + Clone, V> ScanMemo<K, V> {
    fn get<Q>(&self, key: &Q, compute: impl FnOnce() -> V) -> std::sync::Arc<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        let lock = || {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some(value) = lock().get(key) {
            return std::sync::Arc::clone(value);
        }
        // Computed outside the lock; a concurrent duplicate is discarded.
        let value = std::sync::Arc::new(compute());
        std::sync::Arc::clone(lock().entry(key.to_owned()).or_insert(value))
    }
}

pub(super) fn partial_rust_tree(root: &Path) -> bool {
    root.ancestors().skip(1).any(|dir| {
        ["Cargo.toml", "lib.rs", "main.rs", "mod.rs"]
            .iter()
            .any(|name| {
                let path = dir.join(name);
                let found = path.is_file();
                crate::summary::deps::note_is_file(&path, found);
                found
            })
    })
}

impl RustCrateScopes {
    pub(crate) fn check_borrow_root(
        &mut self,
        root: &Path,
        files: &[PathBuf],
        redirects: &[&PathBuf],
    ) {
        self.partial_borrow_root = partial_rust_tree(root);
        if !self.partial_borrow_root {
            match borrow_modules::relocated(self, root, files, redirects) {
                Some(relocated) => self.relocated_borrow_files = relocated,
                None => self.partial_borrow_root = true,
            }
        }
    }

    pub(crate) fn standard_storage_scope(&self, file: &Path) -> bool {
        !self.partial_borrow_root
            && !self.relocated_borrow_files.contains(file)
            && self.standard_map_scope(file)
    }

    pub(crate) fn collect_vector_modules(&mut self, root: &Path, files: &[&PathBuf]) {
        // Scanning only a package's subtree can omit its macro imports and
        // declaring modules. This also applies to loose Rust module trees.
        if partial_rust_tree(root) {
            self.uncertain_vector_modules.insert(root.to_owned());
        }
        for file in files {
            if self.uncertain_vector_modules.contains(root) {
                break;
            }
            let checked = std::fs::read(file)
                .ok()
                .and_then(|bytes| self.record_vector_modules(root, file, &bytes));
            if checked.is_none() {
                self.uncertain_vector_modules.insert(root.to_owned());
                break;
            }
        }
    }

    fn record_vector_modules(&mut self, root: &Path, file: &Path, bytes: &[u8]) -> Option<()> {
        let dir = file.parent()?;
        let tree = crate::ast::rust_include_tree(bytes, file, root)?;
        let tree = tree.root_node();
        let mut external_module = false;
        let mut opaque = tree.has_error();
        let mut redirect = false;
        let mut pending = vec![tree];
        while let Some(node) = pending.pop() {
            match node.kind() {
                "mod_item" => external_module |= node.child_by_field_name("body").is_none(),
                "macro_definition" | "macro_invocation" => opaque = true,
                "source_file" | "declaration_list" if has_item_macro(node) => {
                    // An item macro can emit a module declaration with a path
                    // attribute. Its target may lie outside this directory.
                    self.uncertain_vector_modules.insert(root.to_owned());
                    return Some(());
                }
                "attribute_item" | "inner_attribute_item" => {
                    opaque = true;
                    redirect |= node
                        .utf8_text(bytes)
                        .is_ok_and(|attr| attr.contains("path"));
                }
                _ => {}
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        if external_module && opaque {
            self.uncertain_vector_modules
                .insert(if redirect { root } else { dir }.to_owned());
        }
        Some(())
    }

    fn record_manifests(&mut self, scan_root: &Path, dir: &Path, checked: &mut BTreeSet<PathBuf>) {
        for parent in dir.ancestors().take_while(|p| p.starts_with(scan_root)) {
            if !checked.insert(parent.to_owned()) {
                break;
            }
            let manifest = parent.join("Cargo.toml");
            if let Ok(meta) = manifest.symlink_metadata() {
                let table = meta.is_file().then(|| cargo_manifest(&manifest)).flatten();
                self.auth_manifests.insert(
                    parent.to_owned(),
                    table
                        .as_ref()
                        .map(AuthCargoManifest::new)
                        .unwrap_or_default(),
                );
                if let Some(table) = &table {
                    self.explicit_targets
                        .extend(declared_target_paths(table).map(|path| parent.join(path)));
                    if let Some(path) = table
                        .get("package")
                        .and_then(|pkg| pkg.get("build"))
                        .and_then(toml::Value::as_str)
                    {
                        self.explicit_targets.insert(parent.join(path));
                    }
                }
                let blocked = table
                    .as_ref()
                    .map(cargo_std_dependencies)
                    .unwrap_or_else(|| ["core".to_owned(), "std".to_owned()].into());
                self.dependencies.insert(parent.to_path_buf(), blocked);
            }
        }
    }

    /// Manifest identity is independent of whether Rust includes can be resolved.
    pub(crate) fn collect_auth_dependencies(files: &[PathBuf]) -> Option<Self> {
        let mut scopes = Self::default();
        scopes.record_auth_ancestors(files);
        scopes.has_auth_dependency_names().then_some(scopes)
    }

    /// Cargo's package and workspace manifests can sit above the selected source
    /// directory. Read only manifests here so other Rust scope proofs still use
    /// the original scan boundary.
    pub(crate) fn record_auth_ancestors(&mut self, files: &[PathBuf]) {
        let mut checked = BTreeSet::new();
        let mut workspace_checked = BTreeSet::new();
        for file in files {
            if crate::ast::lang_slug_for_path(file) != Some("rust") {
                continue;
            }
            let Some(package) = file.ancestors().skip(1).find(|dir| {
                self.auth_manifests.contains_key(*dir)
                    || checked.insert(dir.to_path_buf()) && self.record_auth_manifest(dir)
            }) else {
                continue;
            };
            let manifest = &self.auth_manifests[package];
            if manifest.deps.is_empty()
                || manifest.workspace_deps.is_some()
                || !workspace_checked.insert(package.to_owned())
            {
                continue;
            }
            if let Some(workspace) = &manifest.workspace {
                if let Ok(workspace) = package.join(workspace).canonicalize()
                    && package
                        .canonicalize()
                        .is_ok_and(|package| package.starts_with(&workspace))
                    && !self.auth_manifests.contains_key(&workspace)
                    && checked.insert(workspace.clone())
                {
                    self.record_auth_manifest(&workspace);
                }
                continue;
            }
            for parent in package.ancestors().skip(1) {
                if !self.auth_manifests.contains_key(parent) && checked.insert(parent.to_owned()) {
                    self.record_auth_manifest(parent);
                }
                if self
                    .auth_manifests
                    .get(parent)
                    .is_some_and(|manifest| manifest.workspace_deps.is_some())
                {
                    break;
                }
            }
        }
    }

    fn record_auth_manifest(&mut self, dir: &Path) -> bool {
        let path = dir.join("Cargo.toml");
        let Ok(metadata) = path.symlink_metadata() else {
            return false;
        };
        let manifest = metadata.is_file().then(|| cargo_manifest(&path)).flatten();
        self.auth_manifests.insert(
            dir.to_owned(),
            manifest
                .as_ref()
                .map(AuthCargoManifest::new)
                .unwrap_or_default(),
        );
        true
    }

    pub(crate) fn record(
        &mut self,
        scan_root: &Path,
        file: &Path,
        bytes: &[u8],
        checked: &mut BTreeSet<PathBuf>,
        parsed: Option<&tree_sitter::Tree>,
    ) {
        let Some(dir) = file.parent() else {
            return;
        };
        self.record_manifests(scan_root, dir, checked);
        let entrypoint = matches!(
            file.file_name().and_then(|n| n.to_str()),
            Some("main.rs" | "lib.rs")
        );
        let entrypoint = entrypoint
            || self.explicit_targets.contains(file)
            || dir
                .ancestors()
                .find(|ancestor| self.dependencies.contains_key(*ancestor))
                .is_some_and(|package| {
                    (dir == package && file.file_name().is_some_and(|name| name == "build.rs"))
                        || dir.strip_prefix(package).is_ok_and(|rel| {
                            ["src/bin", "tests", "benches", "examples"]
                                .iter()
                                .any(|path| rel == Path::new(path))
                        })
                });
        let Ok(text) = std::str::from_utf8(bytes) else {
            return;
        };
        if !(entrypoint || text.contains("extern") && text.contains("mod")) {
            return;
        }
        let owned;
        let tree = if let Some(tree) = parsed {
            Some(tree)
        } else {
            owned = crate::ast::rust_include_tree(bytes, file, scan_root);
            owned.as_ref()
        };
        let Some(tree) = tree.map(|tree| tree.root_node()) else {
            self.map_root_scopes.insert(dir.to_owned(), false);
            self.roots.entry(dir.to_owned()).or_default().insert(
                file.to_owned(),
                Prelude {
                    opaque: true,
                    ..Default::default()
                },
            );
            return;
        };
        let mut prelude = Prelude {
            opaque: tree.has_error() || has_item_macro(tree),
            ..Default::default()
        };
        // In Rust 2015, a child's use declaration starts in its crate root.
        // Record possible root-level rebinding once, outside the per-file CFG.
        let mut map_shadow = text.contains("prelude_import");
        for item in tree.named_children(&mut tree.walk()) {
            map_shadow = map_shadow
                || match item.kind() {
                    "use_declaration" => {
                        crate::rust_resolve::use_may_bind_standard_crate(item, bytes)
                    }
                    "mod_item" | "struct_item" | "enum_item" | "trait_item" | "type_item"
                    | "union_item" => {
                        matches!(name_field(item, "name", bytes), Some("std" | "core"))
                    }
                    _ => false,
                };
            if item.kind() == "extern_crate_declaration"
                && let Some(name) = name_field(item, "name", bytes)
            {
                let alias = name_field(item, "alias", bytes).unwrap_or(name);
                let standard = matches!(name, "std" | "core")
                    && !self.dependency(file, name)
                    && !conditional_item(item, bytes);
                prelude
                    .aliases
                    .entry(alias.to_owned())
                    .and_modify(|s| *s &= standard)
                    .or_insert(standard);
            }
            if item.kind() == "mod_item"
                && item.child_by_field_name("body").is_none()
                && !std::iter::successors(item.prev_named_sibling(), |n| n.prev_named_sibling())
                    .find(|n| !n.is_extra())
                    .is_some_and(|n| n.kind() == "attribute_item")
                && let Some(name) = name_field(item, "name", bytes)
            {
                prelude.children.insert(dir.join(format!("{name}.rs")));
                prelude.children.insert(dir.join(name).join("mod.rs"));
            }
        }
        if entrypoint || !prelude.children.is_empty() {
            let standard = !map_shadow
                && ["std", "core"]
                    .into_iter()
                    .all(|head| prelude.standard(head, true));
            self.map_root_scopes
                .entry(dir.to_owned())
                .and_modify(|ok| *ok &= standard)
                .or_insert(standard);
        }
        if entrypoint || (!prelude.aliases.is_empty() && !prelude.children.is_empty()) {
            self.roots
                .entry(dir.to_owned())
                .or_default()
                .insert(file.to_owned(), prelude);
        }
    }

    pub(crate) fn has_bindings(&self) -> bool {
        if self.partial_borrow_root {
            return true;
        }
        !self.uncertain_vector_modules.is_empty()
            || !self.roots.is_empty()
            || self.dependencies.values().any(|deps| !deps.is_empty())
            || self.map_root_scopes.values().any(|standard| !standard)
    }

    pub(crate) fn has_auth_dependency_names(&self) -> bool {
        self.auth_manifests
            .values()
            .any(|manifest| !manifest.deps.is_empty() || !manifest.auth_overrides.is_empty())
    }

    pub(crate) fn retain_only_auth_dependencies(self) -> Self {
        Self {
            auth_manifests: self.auth_manifests,
            ..Self::default()
        }
    }

    pub(crate) fn auth_dependency_names(
        &self,
        file: &Path,
    ) -> Option<BTreeMap<String, Option<String>>> {
        let package = file
            .ancestors()
            .find(|dir| self.auth_manifests.contains_key(*dir))?;
        let manifest = self.auth_manifests.get(package)?;
        let workspace = if let Some(workspace) = &manifest.workspace {
            let workspace = package.join(workspace).canonicalize().ok();
            workspace
                .as_ref()
                .and_then(|path| self.auth_manifests.get(path))
        } else {
            package.ancestors().find_map(|dir| {
                self.auth_manifests
                    .get(dir)
                    .filter(|manifest| manifest.workspace_deps.is_some())
            })
        };
        let is_overridden = |package: &str| {
            manifest.auth_overrides.contains(package)
                || workspace.is_some_and(|manifest| manifest.auth_overrides.contains(package))
        };
        let mut names: BTreeMap<_, _> = manifest
            .deps
            .iter()
            .map(|(alias, source)| {
                let package = match source {
                    Some(AuthDependency::Package(package)) => Some(package),
                    Some(AuthDependency::Workspace(key)) => workspace
                        .and_then(|manifest| manifest.workspace_deps.as_ref())
                        .and_then(|deps| deps.get(key)),
                    None => None,
                }
                .filter(|package| !is_overridden(package))
                .cloned();
                (alias.clone(), package)
            })
            .collect();
        for package in manifest.auth_overrides.iter().chain(
            workspace
                .into_iter()
                .flat_map(|manifest| &manifest.auth_overrides),
        ) {
            names.entry(package.clone()).or_insert(None);
        }
        (!names.is_empty()).then_some(names)
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(self)
    }

    #[cfg(not(feature = "dynamic"))]
    pub(crate) fn collect_format_modules(
        &mut self,
        files: &[PathBuf],
        possible_exports: &[&PathBuf],
    ) {
        self.plain_format_modules.extend(
            files
                .iter()
                .filter(|p| p.extension().is_some_and(|ext| ext == "rs"))
                .cloned(),
        );
        for file in possible_exports {
            if super::rust_format_scope::may_export_macros(file) {
                self.plain_format_modules.remove(file.as_path());
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    pub(super) fn crate_source(
        &self,
        path: &Path,
        load: impl FnOnce() -> super::rust_format_scope::Source,
    ) -> std::sync::Arc<super::rust_format_scope::Source> {
        self.format_sources.get(path, load)
    }

    /// Facts of a scope node in a tree that [`Self::crate_source`] keeps
    /// alive for the scan, keyed by its file, directory and node.
    #[cfg(not(feature = "dynamic"))]
    pub(super) fn scope_facts(
        &self,
        key: (PathBuf, PathBuf, usize),
        compute: impl FnOnce() -> super::rust_format_scope::ScopeFacts,
    ) -> std::sync::Arc<super::rust_format_scope::ScopeFacts> {
        self.format_scopes.get(&key, compute)
    }

    #[cfg(not(feature = "dynamic"))]
    pub(super) fn plain_format_module(&self, dir: &Path, name: &str) -> bool {
        let module = dir.join(name);
        self.plain_format_modules
            .contains(&module.with_extension("rs"))
            || self.plain_format_modules.contains(&module.join("mod.rs"))
    }

    pub(crate) fn standard_vector_scope(&self, file: &Path) -> bool {
        !file
            .ancestors()
            .any(|p| self.uncertain_vector_modules.contains(p))
            && self.standard_crate(file, "std") != Some(false)
    }

    pub(crate) fn dependency(&self, file: &Path, name: &str) -> bool {
        file.ancestors()
            .find_map(|dir| self.dependencies.get(dir))
            .is_some_and(|deps| deps.contains(name))
    }

    pub(crate) fn standard_map_scope(&self, file: &Path) -> bool {
        !self.dependency(file, "std")
            && !self.dependency(file, "core")
            && file
                .ancestors()
                .find_map(|dir| self.map_root_scopes.get(dir))
                .copied()
                .unwrap_or(true)
    }

    pub(crate) fn standard_crate(&self, file: &Path, head: &str) -> Option<bool> {
        if self.dependency(file, head) {
            return Some(false);
        }
        let roots = file.ancestors().find_map(|dir| self.roots.get(dir))?;
        if let Some(prelude) = roots.get(file) {
            return Some(prelude.standard(head, true));
        }
        Some(
            roots
                .values()
                .all(|prelude| prelude.standard(head, prelude.children.contains(file))),
        )
    }
}

fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

// A dependency's local name is the name Cargo enters in the external prelude.
pub(super) fn cargo_manifest(path: &Path) -> Option<toml::Table> {
    let bytes = read_bounded(path, 1024 * 1024)?;
    std::str::from_utf8(&bytes).ok()?.parse().ok()
}

pub(super) fn declared_target_paths(table: &toml::Table) -> impl Iterator<Item = &str> {
    ["bin", "example", "test", "bench"]
        .into_iter()
        .filter_map(|kind| table.get(kind).and_then(toml::Value::as_array))
        .flatten()
        .chain(table.get("lib"))
        .filter_map(|target| target.get("path")?.as_str())
}

pub(super) fn cargo_target_entrypoint(file: &Path, package: &Path) -> bool {
    crate::summary::deps::note_opaque();
    let Some(table) = cargo_manifest(&package.join("Cargo.toml")) else {
        return false;
    };
    if declared_target_paths(&table).any(|path| package.join(path) == file) {
        return true;
    }
    let Ok(relative) = file.strip_prefix(package.join("src/bin")) else {
        return false;
    };
    let name = match relative.components().count() {
        1 => relative.file_stem(),
        2 if relative.file_name().is_some_and(|n| n == "main.rs") => {
            relative.parent().and_then(Path::file_name)
        }
        _ => return false,
    }
    .and_then(|name| name.to_str());
    let Some(pkg) = table.get("package") else {
        return false;
    };
    if let Some(bins) = table.get("bin").and_then(toml::Value::as_array)
        && let Some(target) = bins
            .iter()
            .find(|bin| bin.get("name").and_then(toml::Value::as_str) == name)
    {
        return target.get("path").is_none();
    }
    pkg.get("autobins")
        .and_then(toml::Value::as_bool)
        .unwrap_or_else(|| {
            table.get("bin").is_none()
                || pkg
                    .get("edition")
                    .and_then(toml::Value::as_str)
                    .is_some_and(|edition| edition != "2015")
        })
}

fn cargo_dependency_tables(manifest: &toml::Table) -> impl Iterator<Item = &toml::Table> {
    let targets = manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|targets| targets.values().filter_map(toml::Value::as_table));
    std::iter::once(manifest).chain(targets).flat_map(|table| {
        [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "dev_dependencies",
            "build_dependencies",
        ]
        .into_iter()
        .filter_map(|kind| table.get(kind).and_then(toml::Value::as_table))
    })
}

fn cargo_std_dependencies(manifest: &toml::Table) -> BTreeSet<String> {
    cargo_dependency_tables(manifest)
        .flat_map(|deps| deps.keys())
        .filter(|name| matches!(name.as_str(), "std" | "core"))
        .cloned()
        .collect()
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
enum AuthDependency {
    Package(String),
    Workspace(String),
}

#[derive(Debug, Default, serde::Serialize)]
struct AuthCargoManifest {
    deps: BTreeMap<String, Option<AuthDependency>>,
    workspace: Option<PathBuf>,
    workspace_deps: Option<BTreeMap<String, String>>,
    auth_overrides: BTreeSet<String>,
}

impl AuthCargoManifest {
    fn new(manifest: &toml::Table) -> Self {
        let mut auth_overrides = cargo_auth_overrides(manifest);
        auth_overrides.retain(|name| modeled_package(name));
        let mut deps = BTreeMap::new();
        let mut relevant = BTreeSet::new();
        for (name, spec) in cargo_dependency_tables(manifest).flatten() {
            let alias = name.replace('-', "_");
            let package = dependency_package(name, spec);
            let inherited = spec.get("workspace").and_then(toml::Value::as_bool) == Some(true);
            if inherited || modeled_package(&alias) || modeled_package(package) {
                relevant.insert(alias.clone());
            }
            let source = default_registry_source(spec).then(|| {
                if inherited {
                    AuthDependency::Workspace(name.clone())
                } else {
                    AuthDependency::Package(package.to_owned())
                }
            });
            match deps.entry(alias) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(source);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) if slot.get() != &source => {
                    slot.insert(None);
                }
                _ => {}
            }
        }
        deps.retain(|alias, _| relevant.contains(alias));
        let workspace = manifest
            .get("package")
            .and_then(|p| p.get("workspace"))
            .and_then(toml::Value::as_str)
            .map(PathBuf::from);
        let workspace_deps = manifest.get("workspace").map(|workspace| {
            workspace
                .get("dependencies")
                .and_then(toml::Value::as_table)
                .into_iter()
                .flatten()
                .filter(|(_, spec)| default_registry_source(spec))
                .map(|(name, spec)| (name.clone(), dependency_package(name, spec).to_owned()))
                .collect()
        });
        Self {
            deps,
            workspace,
            workspace_deps,
            auth_overrides,
        }
    }
}

fn modeled_package(name: &str) -> bool {
    matches!(
        name,
        "std"
            | "bcrypt"
            | "argon2"
            | "pwhash"
            | "libpasta"
            | "tracing"
            | "log"
            | "libc"
            | "rusqlite"
    )
}

/// A package name identifies the modeled API only when Cargo uses the default registry.
fn default_registry_source(spec: &toml::Value) -> bool {
    ["path", "git", "registry-index"]
        .into_iter()
        .all(|key| spec.get(key).is_none())
        && spec
            .get("registry")
            .is_none_or(|registry| registry.as_str() == Some("crates-io"))
}

fn cargo_auth_overrides(manifest: &toml::Table) -> BTreeSet<String> {
    let mut overridden = BTreeSet::new();
    if let Some(sources) = manifest.get("patch").and_then(toml::Value::as_table) {
        for (source, patches) in sources {
            // Alternate registry sources already lack default-registry provenance.
            if matches!(
                source.trim_end_matches('/'),
                "crates-io"
                    | "https://github.com/rust-lang/crates.io-index"
                    | "https://index.crates.io"
                    | "sparse+https://index.crates.io"
            ) && let Some(patches) = patches.as_table()
            {
                overridden.extend(
                    patches
                        .iter()
                        .map(|(name, spec)| dependency_package(name, spec).to_owned()),
                );
            }
        }
    }
    if let Some(replacements) = manifest.get("replace").and_then(toml::Value::as_table) {
        for id in replacements.keys() {
            // Cargo package IDs can prefix the original name and version with a source URL.
            let name_version = id
                .rsplit_once('#')
                .map_or(id.as_str(), |(_, package)| package);
            if let Some((name, _)) = name_version.split_once([':', '@']) {
                overridden.insert(name.to_owned());
            }
        }
    }
    overridden
}

fn dependency_package<'a>(name: &'a str, spec: &'a toml::Value) -> &'a str {
    spec.get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(name)
}

#[cfg(test)]
mod auth_dependency_tests {
    use super::*;

    #[test]
    fn auth_crate_names_follow_cargo_package_identity() {
        let manifest = r#"
            [dependencies]
            bcrypt = { package = "site-policy", version = "1" }
            password-service = { package = "bcrypt", version = "1", registry = "crates-io" }
            custom-bcrypt = { package = "bcrypt", version = "1", registry = "internal" }
            local-argon = { package = "argon2", git = "https://example.invalid/argon2" }
            audit = { package = "site-audit", version = "1" }
            log = { workspace = true }

            [target.'cfg(unix)'.dependencies]
            audit = { package = "tracing", version = "1" }

            [workspace.dependencies]
            log = { package = "site-log", version = "1" }
            local-bcrypt = { package = "bcrypt", path = "policy" }
        "#
        .parse()
        .unwrap();
        let manifest = AuthCargoManifest::new(&manifest);
        assert_eq!(
            manifest.deps["bcrypt"],
            Some(AuthDependency::Package("site-policy".into()))
        );
        assert_eq!(
            manifest.deps["password_service"],
            Some(AuthDependency::Package("bcrypt".into()))
        );
        assert_eq!(manifest.deps["audit"], None);
        assert_eq!(manifest.deps["custom_bcrypt"], None);
        assert_eq!(manifest.deps["local_argon"], None);
        assert_eq!(
            manifest.deps["log"],
            Some(AuthDependency::Workspace("log".into()))
        );
        let workspace_deps = manifest.workspace_deps.unwrap();
        assert_eq!(workspace_deps["log"], "site-log");
        assert!(!workspace_deps.contains_key("local-bcrypt"));
    }
}
