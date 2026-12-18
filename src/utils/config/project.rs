//! Project configuration is a restricted overlay. Never deserialize an
//! untrusted repository file directly into the operator's full Config.
use super::{Config, FunctionModel, ScanProfile, validate_models};
use crate::errors::{NyxError, NyxResult};
use crate::patterns::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub severity: BTreeMap<String, Severity>,
    pub overrides: Vec<PathOverride>,
    pub exceptions: Vec<Exception>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathOverride {
    pub paths: Vec<String>,
    pub severity: BTreeMap<String, Severity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub fingerprint: String,
    pub reason: String,
    pub expires: String,
}

impl Exception {
    pub fn expiry(&self) -> Result<time::Date, time::error::Parse> {
        time::Date::parse(
            &self.expires,
            time::macros::format_description!("[year]-[month]-[day]"),
        )
    }
}

impl Policy {
    pub fn is_empty(&self) -> bool {
        self.severity.is_empty() && self.overrides.is_empty() && self.exceptions.is_empty()
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        let check_ids = |map: &BTreeMap<String, Severity>| {
            if map
                .keys()
                .any(|id| id.is_empty() || id.chars().any(char::is_whitespace))
            {
                return Err("severity requires nonempty rule IDs without whitespace".to_owned());
            }
            Ok(())
        };
        check_ids(&self.severity)?;
        for entry in &self.overrides {
            if entry.paths.is_empty() || entry.severity.is_empty() {
                return Err("each override requires paths and severity entries".into());
            }
            check_ids(&entry.severity)?;
            for path in &entry.paths {
                if path.trim().is_empty()
                    || path.contains('\\')
                    || path.starts_with('/')
                    || path.split('/').any(|part| matches!(part, ".." | "." | ""))
                    || Path::new(path).is_absolute()
                {
                    return Err(format!("expected a relative path glob, got {path:?}"));
                }
                glob::Pattern::new(path).map_err(|e| format!("invalid path glob {path:?}: {e}"))?;
            }
        }
        let mut seen = HashSet::new();
        for e in &self.exceptions {
            if e.fingerprint.len() != 64
                || !e
                    .fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || !seen.insert(&e.fingerprint)
            {
                return Err(
                    "each exception needs a unique 64-digit lowercase hex fingerprint".into(),
                );
            }
            if e.reason.trim().is_empty() {
                return Err("an exception needs a nonempty reason".into());
            }
            e.expiry().map_err(|_| {
                format!("invalid expires date {:?}, expected YYYY-MM-DD", e.expires)
            })?;
        }
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Project {
    extends: Vec<PathBuf>,
    scanner: toml::Table,
    output: toml::Table,
    advisory: toml::Table,
    performance: toml::Table,
    analysis: Analysis,
    profiles: BTreeMap<String, toml::Table>,
    policy: Policy,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Analysis {
    engine: toml::Table,
    languages: BTreeMap<String, Language>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Language {
    models: Vec<FunctionModel>,
}

// Only copy explicitly supplied keys. Reusing the section's deserializer
// keeps defaults, enum spellings and field types in one place.
fn overlay<T: Serialize + serde::de::DeserializeOwned>(
    section: &str,
    target: &mut T,
    fields: toml::Table,
    allowed: &[&str],
) -> NyxResult<()> {
    if fields.is_empty() {
        return Ok(());
    }
    let mut merged = toml::Table::try_from(&*target).map_err(|e| e.to_string())?;
    for (key, value) in fields {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unsupported project setting {section}.{key}").into());
        }
        if key.starts_with("excluded_")
            && let (Some(toml::Value::Array(existing)), toml::Value::Array(items)) =
                (merged.get_mut(&key), &value)
        {
            let mut seen: HashSet<String> = existing
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            for item in items {
                let item = item
                    .as_str()
                    .ok_or_else(|| format!("{section}.{key} must contain strings"))?;
                if seen.insert(item.to_owned()) {
                    existing.push(item.into());
                }
            }
            continue;
        }
        merged.insert(key, value);
    }
    *target = merged.try_into().map_err(|e| format!("{section}: {e}"))?;
    Ok(())
}

impl Project {
    fn apply(self, cfg: &mut Config) -> NyxResult<()> {
        overlay(
            "scanner",
            &mut cfg.scanner,
            self.scanner,
            &[
                "mode",
                "min_severity",
                "include_nonprod",
                "max_file_size_mb",
                "excluded_extensions",
                "excluded_directories",
                "excluded_files",
            ],
        )?;
        overlay(
            "output",
            &mut cfg.output,
            self.output,
            &[
                "default_format",
                "max_results",
                "min_score",
                "min_confidence",
                "require_converged",
                "include_quality",
                "show_all",
                "max_low",
                "max_low_per_file",
                "max_low_per_rule",
                "rollup_examples",
                "show_chain_constituents",
            ],
        )?;
        overlay(
            "advisory",
            &mut cfg.advisory,
            self.advisory,
            &["database", "infrastructure", "apis", "performance"],
        )?;
        overlay(
            "performance",
            &mut cfg.performance,
            self.performance,
            &["max_depth"],
        )?;
        if self.analysis.engine.contains_key("parse_timeout_ms")
            && self.analysis.engine["parse_timeout_ms"]
                .as_integer()
                .is_none_or(|v| v <= 0)
        {
            return Err("project parse_timeout_ms must be positive".into());
        }
        overlay(
            "analysis.engine",
            &mut cfg.analysis.engine,
            self.analysis.engine,
            &["parse_timeout_ms", "max_worklist_iterations"],
        )?;
        for (lang, policy) in self.analysis.languages {
            validate_models(&lang, &policy.models)
                .map_err(|err| format!("analysis.languages.{lang}.models: {err}"))?;
            if policy.models.is_empty() {
                continue;
            }
            let models = &mut cfg.analysis.languages.entry(lang).or_default().models;
            let merged: BTreeMap<_, _> = std::mem::take(models)
                .into_iter()
                .chain(policy.models)
                .map(|model| (model.function.clone(), model))
                .collect();
            models.extend(merged.into_values());
        }
        for (name, values) in self.profiles {
            let profile: &mut ScanProfile = cfg.profiles.entry(name.clone()).or_default();
            overlay(
                &format!("profiles.{name}"),
                profile,
                values,
                &[
                    "mode",
                    "min_severity",
                    "max_file_size_mb",
                    "include_nonprod",
                    "default_format",
                    "max_results",
                    "min_score",
                    "show_all",
                    "include_quality",
                    "max_depth",
                ],
            )?;
        }
        cfg.policy.severity.extend(self.policy.severity);
        cfg.policy.overrides.extend(self.policy.overrides);
        cfg.policy.exceptions.extend(self.policy.exceptions);
        cfg.validate().map_err(NyxError::ConfigValidation)
    }
}

const MAX_FILES: usize = 16;
const MAX_BYTES: u64 = 1024 * 1024;

struct Loader {
    root: PathBuf,
    active: HashSet<PathBuf>,
    loaded: Vec<PathBuf>,
}

impl Loader {
    fn load(&mut self, file: &Path, cfg: &mut Config) -> NyxResult<()> {
        let path = file
            .canonicalize()
            .map_err(|e| format!("{}: {e}", file.display()))?;
        if !path.starts_with(&self.root) || path.extension().is_none_or(|ext| ext != "toml") {
            return Err(format!(
                "configuration must be a .toml file inside {}",
                self.root.display()
            )
            .into());
        }
        if self.loaded.contains(&path) {
            return Ok(());
        }
        if self.active.len() + self.loaded.len() >= MAX_FILES {
            return Err(format!("configuration exceeds {MAX_FILES} files").into());
        }
        if !self.active.insert(path.clone()) {
            return Err(format!("configuration inheritance cycle at {}", path.display()).into());
        }
        let meta = fs::metadata(&path)?;
        if !meta.is_file() || meta.len() > MAX_BYTES {
            return Err(
                format!("{} must be a regular file of at most 1 MiB", path.display()).into(),
            );
        }
        let mut project: Project = toml::from_str(&fs::read_to_string(&path)?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        for parent in std::mem::take(&mut project.extends) {
            if parent.is_absolute() || parent.extension().is_none_or(|ext| ext != "toml") {
                return Err(format!(
                    "extends needs relative .toml paths, got {}",
                    parent.display()
                )
                .into());
            }
            self.load(&path.parent().unwrap().join(parent), cfg)?;
        }
        project
            .apply(cfg)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        self.active.remove(&path);
        self.loaded.push(path);
        Ok(())
    }
}

impl Config {
    /// Read nyx.toml at the scan root (or beside a single file). An explicit
    /// path replaces automatic discovery and must exist.
    pub fn apply_project(
        &mut self,
        target: &Path,
        explicit: Option<&Path>,
    ) -> NyxResult<Vec<PathBuf>> {
        let dir = if target.is_file() {
            target.parent().unwrap_or(Path::new("."))
        } else {
            target
        };
        let file = explicit.map_or_else(|| dir.join("nyx.toml"), Path::to_owned);
        if explicit.is_none() {
            match file.symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
        }
        let parent = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut loader = Loader {
            root: parent.canonicalize()?,
            active: HashSet::new(),
            loaded: Vec::new(),
        };
        let mut updated = self.clone();
        loader.load(&file, &mut updated)?;
        *self = updated;
        Ok(loader.loaded)
    }
}
