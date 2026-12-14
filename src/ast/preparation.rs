//! Scan-local reuse of parsing and CFG construction across unindexed passes.

use super::parsed_file::{JsContext, ParsedFile};
use super::paths::scan_relative_path;
use super::source::ParsedSource;
use crate::cfg::{FileCfg, JsHttpContracts, NodeInfo};
use crate::resolve::{ModuleGraph, extract_resolved_imports};
use crate::utils::Config;
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// An admission budget, not a measurement of live heap bytes. Take both the
// tree size and the number of graph nodes into account, including space for
// graph edges and the strings and vectors owned by those nodes.
const PREPARATION_BUDGET: usize = 64 * 1024 * 1024;
const MIN_PREPARATION_WEIGHT: usize = 4096;

pub(crate) struct Capture {
    remaining: AtomicUsize,
    files: Mutex<FxHashMap<PathBuf, Snapshot>>,
}

impl Capture {
    pub(crate) fn from_env() -> Option<Self> {
        // The Keycloak A/B showed a small wall-time gain with higher peak RSS.
        // Keep the memory trade-off opt-in.
        let enabled = std::env::var("NYX_REUSE_PASS2_PREPARATION").as_deref() == Ok("1");
        enabled.then(|| Self::with_budget(PREPARATION_BUDGET))
    }

    fn with_budget(budget: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(budget),
            files: Mutex::new(FxHashMap::default()),
        }
    }

    pub(crate) fn finish(self) -> PreparedFiles {
        PreparedFiles {
            files: self.files.into_inner().unwrap_or_else(|e| e.into_inner()),
            hits: AtomicUsize::new(0),
        }
    }

    fn record(&self, parsed: &ParsedFile<'_>, cfg: &Config) {
        if self.remaining.load(Ordering::Relaxed) < MIN_PREPARATION_WEIGHT {
            return;
        }
        let source = &parsed.source;
        let js = if matches!(source.lang_slug, "javascript" | "typescript") {
            let Some(graph) = &cfg.module_graph else {
                return;
            };
            if cfg.js_http_contracts.is_some() && parsed.js_context.contract_path.is_none() {
                return;
            }
            Some(JsInputs {
                graph: Arc::clone(graph),
                contracts: cfg.js_http_contracts.clone(),
                context: parsed.js_context.clone(),
            })
        } else {
            None
        };
        let cfg_nodes = parsed
            .file_cfg
            .bodies
            .iter()
            .map(|body| body.graph.node_count())
            .sum::<usize>();
        let rules = &parsed.lang_rules;
        let label_weight =
            rules.extra_labels.len() * std::mem::size_of::<crate::labels::RuntimeLabelRule>();
        let rules_weight = rules
            .extra_labels
            .iter()
            .flat_map(|rule| &rule.matchers)
            .chain(&rules.terminators)
            .chain(&rules.event_handlers)
            .map(|text| text.len() + std::mem::size_of::<String>())
            .sum::<usize>()
            .saturating_add(label_weight)
            .saturating_add(
                rules
                    .return_models
                    .iter()
                    .map(|(name, positions)| {
                        name.len()
                            + std::mem::size_of::<String>()
                            + std::mem::size_of_val(positions.as_ref())
                    })
                    .sum::<usize>(),
            );
        let weight = source
            .bytes
            .len()
            .saturating_mul(8)
            .saturating_add(
                source
                    .tree
                    .root_node()
                    .descendant_count()
                    .saturating_mul(128),
            )
            .saturating_add(cfg_nodes.saturating_mul(std::mem::size_of::<NodeInfo>() + 256))
            .saturating_add(rules_weight)
            .max(MIN_PREPARATION_WEIGHT);
        let mut remaining = self.remaining.load(Ordering::Relaxed);
        loop {
            let Some(updated) = remaining.checked_sub(weight) else {
                return;
            };
            match self.remaining.compare_exchange_weak(
                remaining,
                updated,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => remaining = actual,
            }
        }
        let snapshot = Snapshot {
            js,
            digest: blake3::hash(source.bytes),
            tree: source.tree.clone(),
            language: source.ts_lang.clone(),
            slug: source.lang_slug,
            cfg: Arc::clone(&parsed.file_cfg),
            rules: parsed.lang_rules.clone(),
            has_rules: parsed.has_lang_rules,
        };
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(source.path.to_path_buf(), snapshot);
    }
}

pub(crate) struct PreparedFiles {
    files: FxHashMap<PathBuf, Snapshot>,
    hits: AtomicUsize,
}

impl PreparedFiles {
    pub(crate) fn counts(&self) -> (usize, usize) {
        (self.files.len(), self.hits.load(Ordering::Relaxed))
    }
}

struct JsInputs {
    graph: Arc<ModuleGraph>,
    contracts: Option<Arc<JsHttpContracts>>,
    context: JsContext,
}

impl JsInputs {
    // Identical importer bytes can resolve differently after files are added
    // or removed. Recheck even imports that had no target on the first pass.
    fn validate(&self, cfg: &Config, path: &Path, bytes: &[u8], snapshot: &Snapshot) -> bool {
        if !cfg
            .module_graph
            .as_ref()
            .is_some_and(|g| Arc::ptr_eq(g, &self.graph))
        {
            return false;
        }
        match (&self.contracts, &cfg.js_http_contracts) {
            (None, None) => {}
            (Some(old), Some(current))
                if Arc::ptr_eq(old, current)
                    && path.canonicalize().ok() == self.context.contract_path => {}
            _ => return false,
        }
        // The resolver retries failed canonicalizations. A newly resolvable
        // path can select different TS settings even for an import-free file.
        if snapshot.slug == "typescript"
            && self.graph.emits_decorator_metadata(path) != self.context.decorator_metadata
        {
            return false;
        }
        #[cfg(not(feature = "dynamic"))]
        if let Some(emit) = self.context.provider_metadata
            && self.graph.emits_provider_metadata(path) != emit
        {
            return false;
        }
        let bindings =
            extract_resolved_imports(&snapshot.tree, bytes, path, &self.graph, snapshot.slug);
        if bindings != snapshot.cfg.resolved_imports {
            return false;
        }
        // Preserve the import table write performed by build_file_cfg.
        if !bindings.is_empty() {
            self.graph
                .record_imports_for_file(path.to_path_buf(), bindings);
        }
        true
    }
}

struct Snapshot {
    js: Option<JsInputs>,
    digest: blake3::Hash,
    tree: tree_sitter::Tree,
    language: tree_sitter::Language,
    slug: &'static str,
    cfg: Arc<FileCfg>,
    rules: crate::labels::LangAnalysisRules,
    has_rules: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum Preparation<'a> {
    Fresh,
    Record(&'a Capture),
    Reuse(&'a PreparedFiles),
}

impl Preparation<'_> {
    pub(crate) fn reuse(files: Option<&PreparedFiles>) -> Preparation<'_> {
        files.map_or(Preparation::Fresh, Preparation::Reuse)
    }

    pub(super) fn load<'a>(
        self,
        bytes: &'a [u8],
        path: &'a Path,
        cfg: &Config,
        scan_root: Option<&Path>,
    ) -> Option<ParsedFile<'a>> {
        let Self::Reuse(cache) = self else {
            return None;
        };
        let snapshot = cache.files.get(path)?;
        if snapshot.digest != blake3::hash(bytes) {
            return None;
        }
        if let Some(js) = &snapshot.js
            && !js.validate(cfg, path, bytes, snapshot)
        {
            return None;
        }
        cache.hits.fetch_add(1, Ordering::Relaxed);
        let source = ParsedSource::from_tree(
            snapshot.tree.clone(),
            snapshot.language.clone(),
            snapshot.slug,
            bytes,
            path,
            scan_relative_path(path, scan_root),
        );
        Some(ParsedFile {
            source,
            file_cfg: Arc::clone(&snapshot.cfg),
            lang_rules: snapshot.rules.clone(),
            has_lang_rules: snapshot.has_rules,
            js_context: snapshot
                .js
                .as_ref()
                .map(|js| js.context.clone())
                .unwrap_or_default(),
            body_const_facts_cache: std::cell::OnceCell::new(),
            c_file_constants: std::cell::OnceCell::new(),
        })
    }

    pub(super) fn record(self, parsed: &ParsedFile<'_>, cfg: &Config) {
        if let Self::Record(capture) = self {
            capture.record(parsed, cfg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass2_reuses_unchanged_preparations_and_rejects_same_size_edits() {
        let path = Path::new("Example.java");
        let code = b"class Example { int value() { return 1; } }";
        let edited = b"class Example { int value() { return 2; } }";
        let capture = Capture::with_budget(PREPARATION_BUDGET);
        let config = Config::default();
        let parsed = ParsedFile::from_source(
            ParsedSource::try_new(code, path, None).unwrap().unwrap(),
            &config,
        );
        capture.record(&parsed, &config);
        let cfg = Arc::clone(&parsed.file_cfg);
        drop(parsed);

        let prepared = capture.finish();
        let load = Preparation::Reuse(&prepared);
        let reused = load.load(code, path, &config, None).unwrap();
        assert!(Arc::ptr_eq(&reused.file_cfg, &cfg));
        drop(reused);
        assert!(load.load(edited, path, &config, None).is_none());
        assert_eq!(prepared.counts(), (1, 1));
    }

    fn js_config() -> Config {
        Config {
            module_graph: Some(Arc::new(ModuleGraph::empty())),
            ..Config::default()
        }
    }

    fn prepare(code: &[u8], path: &Path, cfg: &Config, mode: Preparation<'_>) -> Arc<FileCfg> {
        let parsed = ParsedFile::try_prepare(code, path, cfg, None, mode)
            .unwrap()
            .unwrap();
        mode.record(&parsed, cfg);
        parsed.file_cfg
    }

    #[test]
    fn import_target_changes_force_fresh_preparation_and_hits_restore_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.ts");
        let js = dir.path().join("dep.js");
        let ts = dir.path().join("dep.ts");
        let code = b"import { value } from './dep'; export const result = value;";
        let cfg = js_config();
        let graph = cfg.module_graph.as_ref().unwrap();
        std::fs::write(&js, "export const value = 1;").unwrap();
        let capture = Capture::with_budget(PREPARATION_BUDGET);
        let original = prepare(code, &path, &cfg, Preparation::Record(&capture));
        let prepared = capture.finish();
        let reuse = Preparation::Reuse(&prepared);
        assert_eq!(
            original.resolved_imports[0].resolved_file.as_ref(),
            Some(&js)
        );

        // The original target still exists, but the resolver prefers dep.ts.
        std::fs::write(&ts, "export const value = 2;").unwrap();
        let changed = prepare(code, &path, &cfg, reuse);
        assert!(!Arc::ptr_eq(&changed, &original));
        assert_eq!(
            changed.resolved_imports[0].resolved_file.as_ref(),
            Some(&ts)
        );
        assert_eq!(graph.imports_for(&path), changed.resolved_imports);

        std::fs::remove_file(ts).unwrap();
        assert!(Arc::ptr_eq(&prepare(code, &path, &cfg, reuse), &original));
        assert_eq!(graph.imports_for(&path), original.resolved_imports);
        std::fs::remove_file(js).unwrap();
        let missing = prepare(code, &path, &cfg, reuse);
        assert!(missing.resolved_imports[0].resolved_file.is_none());
        assert_eq!(prepared.counts(), (1, 1));
    }

    #[test]
    fn unresolved_imports_are_dependencies_and_require_the_same_graph() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.js");
        let code = b"const dep = require('./dep');";
        let cfg = js_config();
        let capture = Capture::with_budget(PREPARATION_BUDGET);
        let original = prepare(code, &path, &cfg, Preparation::Record(&capture));
        assert!(original.resolved_imports[0].resolved_file.is_none());
        let prepared = capture.finish();
        let reuse = Preparation::Reuse(&prepared);
        assert!(Arc::ptr_eq(&prepare(code, &path, &cfg, reuse), &original));
        assert!(reuse.load(code, &path, &js_config(), None).is_none());
        assert!(reuse.load(code, &path, &Config::default(), None).is_none());
        let dep = dir.path().join("dep.js");
        std::fs::write(&dep, "module.exports = 42;").unwrap();
        let changed = prepare(code, &path, &cfg, reuse);
        assert_eq!(
            changed.resolved_imports[0].resolved_file.as_ref(),
            Some(&dep)
        );
        assert_eq!(prepared.counts(), (1, 1));
    }

    #[cfg(unix)]
    #[test]
    fn contract_lookup_rejects_an_importer_symlink_retargeted_to_identical_bytes() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.tsx");
        let code = b"export const view = <div />;";
        for name in ["first.tsx", "second.tsx"] {
            std::fs::write(dir.path().join(name), code).unwrap();
        }
        symlink("first.tsx", &path).unwrap();
        let mut cfg = js_config();
        cfg.js_http_contracts = Some(Arc::default());
        let capture = Capture::with_budget(PREPARATION_BUDGET);
        let original = prepare(code, &path, &cfg, Preparation::Record(&capture));
        let prepared = capture.finish();
        let reuse = Preparation::Reuse(&prepared);
        assert!(Arc::ptr_eq(&prepare(code, &path, &cfg, reuse), &original));
        std::fs::remove_file(&path).unwrap();
        symlink("second.tsx", &path).unwrap();
        assert!(reuse.load(code, &path, &cfg, None).is_none());
        assert_eq!(prepared.counts(), (1, 1));
    }

    #[cfg(unix)]
    #[test]
    fn newly_resolved_typescript_metadata_invalidates_an_import_free_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sub = root.join("project");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(
            sub.join("tsconfig.json"),
            r#"{"compilerOptions":{"experimentalDecorators":true,"emitDecoratorMetadata":true}}"#,
        )
        .unwrap();
        let graph = Arc::new(crate::resolve::build_module_graph(std::slice::from_ref(
            &root,
        )));
        let cfg = Config {
            module_graph: Some(Arc::clone(&graph)),
            ..Config::default()
        };
        let path = root.join("entry.ts");
        let code = b"export class Example {}";
        // The importer disappeared after its bytes were read.
        assert!(!graph.emits_decorator_metadata(&path));
        let capture = Capture::with_budget(PREPARATION_BUDGET);
        prepare(code, &path, &cfg, Preparation::Record(&capture));
        let prepared = capture.finish();
        std::fs::write(sub.join("entry.ts"), code).unwrap();
        std::os::unix::fs::symlink(sub.join("entry.ts"), &path).unwrap();
        assert!(graph.emits_decorator_metadata(&path));
        assert!(
            Preparation::Reuse(&prepared)
                .load(code, &path, &cfg, None)
                .is_none()
        );
        assert_eq!(prepared.counts(), (1, 0));
    }
}
