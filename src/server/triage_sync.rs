//! Triage sync: read/write `.nyx/triage.json` in the project root.
//!
//! This file is designed to be committed to version control so that triage
//! decisions travel with the code and are shared across team members.
//!
//! The file uses **portable fingerprints**, computed with paths relative to the
//! project root, so they match across machines regardless of where the repo is
//! checked out.

use crate::commands::scan::{Diag, is_terminal_triage_state};
use crate::database::index::{Indexer, TriageSite};
#[cfg(test)]
use crate::server::models::compute_fingerprint;
use crate::server::models::{TriageKeys, compute_portable_fingerprint, relative_path};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_TRIAGE_FILE_BYTES: u64 = 1024 * 1024;

/// On-disk format for `.nyx/triage.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageFile {
    /// Schema version for forward compatibility.
    #[serde(default = "default_version")]
    pub version: u32,
    /// Per-finding triage decisions keyed by portable fingerprint.
    #[serde(default)]
    pub decisions: Vec<TriageDecision>,
    /// Note overrides keyed by portable fingerprint for findings without a decision.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub notes: BTreeMap<String, String>,
    /// Pattern-based suppression rules.
    #[serde(default)]
    pub suppression_rules: Vec<TriageSuppressionRule>,
}

fn default_version() -> u32 {
    1
}

/// A single triage decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageDecision {
    /// Portable fingerprint (rule, relative path and site or evidence).
    pub fingerprint: String,
    /// Triage state: open, investigating, false_positive, accepted_risk, suppressed, fixed.
    pub state: String,
    /// Optional note explaining the decision.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Rule ID for human readability (not used for matching).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_id: String,
    /// Relative file path for human readability (not used for matching).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
}

/// A pattern suppression rule in the sync file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageSuppressionRule {
    /// "fingerprint", "rule", "file", or "rule_in_file".
    pub by: String,
    /// The pattern value.
    pub value: String,
    /// Target state (usually "suppressed").
    #[serde(default = "default_suppressed")]
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

fn default_suppressed() -> String {
    "suppressed".to_string()
}

/// Summary of a triage file applied to a set of current findings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TriageApplySummary {
    pub decisions_applied: usize,
    pub suppression_rules_applied: usize,
    pub inactive_findings: usize,
}

/// Path to the triage sync file for a given scan root.
pub fn triage_file_path(scan_root: &Path) -> Result<PathBuf, String> {
    let root = canonical_scan_root(scan_root)?;
    Ok(triage_file_path_for_root(&root))
}

fn canonical_scan_root(scan_root: &Path) -> Result<PathBuf, String> {
    let canonical_root = scan_root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize scan root: {e}"))?;
    let metadata =
        std::fs::metadata(&canonical_root).map_err(|e| format!("failed to stat scan root: {e}"))?;
    if !metadata.is_dir() {
        return Err("scan root is not a directory".to_string());
    }
    Ok(canonical_root)
}

fn triage_file_path_for_root(root: &Path) -> PathBuf {
    root.join(".nyx").join("triage.json")
}

/// Directory whose `.nyx/triage.json` applies to a scan of `scan_path`.
///
/// A directory scan uses the directory itself.  A single-file scan uses the
/// nearest ancestor that already holds `.nyx/triage.json`, so decisions
/// exported from a project scan keep matching (portable fingerprints are
/// relative to that root).  The search stops at the enclosing repository
/// root (a directory containing `.git`) and falls back to the file's parent
/// directory when no triage file is found.
pub fn triage_root_for_scan_path(scan_path: &Path) -> PathBuf {
    if !scan_path.is_file() {
        return scan_path.to_path_buf();
    }
    let Some(parent) = scan_path.parent() else {
        return scan_path.to_path_buf();
    };
    let mut dir = Some(parent);
    while let Some(d) = dir {
        if triage_file_path_for_root(d).is_file() {
            return d.to_path_buf();
        }
        if d.join(".git").exists() {
            break;
        }
        dir = d.parent();
    }
    parent.to_path_buf()
}

fn validate_existing_path_within_root(path: &Path, root: &Path) -> Result<(), String> {
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize triage file path: {e}"))?;
    if !canonical.starts_with(root) {
        return Err("triage file path escapes scan root".to_string());
    }

    let metadata =
        std::fs::metadata(&canonical).map_err(|e| format!("failed to stat triage file: {e}"))?;
    if !metadata.is_file() {
        return Err("triage file path is not a regular file".to_string());
    }

    Ok(())
}

/// Compute and validate the triage file path for a given scan root.
fn validated_triage_file_path(scan_root: &Path) -> Result<PathBuf, String> {
    let root = canonical_scan_root(scan_root)?;
    let path = triage_file_path_for_root(&root);

    if let Some(parent) = path.parent()
        && parent.exists()
    {
        let canonical_parent = parent
            .canonicalize()
            .map_err(|e| format!("failed to canonicalize triage directory: {e}"))?;
        if !canonical_parent.starts_with(&root) {
            return Err("triage directory escapes scan root".to_string());
        }
        let metadata = std::fs::metadata(&canonical_parent)
            .map_err(|e| format!("failed to stat triage directory: {e}"))?;
        if !metadata.is_dir() {
            return Err("triage directory is not a directory".to_string());
        }
    }

    if path.exists() {
        validate_existing_path_within_root(&path, &root)?;
    }

    Ok(path)
}

/// Load triage decisions from `.nyx/triage.json`.
pub fn load_triage_file(scan_root: &Path) -> Option<TriageFile> {
    load_triage_file_checked(scan_root).ok().flatten()
}

pub fn load_triage_file_checked(scan_root: &Path) -> Result<Option<TriageFile>, String> {
    let path = validated_triage_file_path(scan_root)?;
    if !path.exists() {
        return Ok(None);
    }

    let content = read_bounded_text_file(&path, MAX_TRIAGE_FILE_BYTES)?;
    let parsed =
        serde_json::from_str(&content).map_err(|e| format!("failed to parse triage file: {e}"))?;
    Ok(Some(parsed))
}

/// Save triage decisions to `.nyx/triage.json`.
/// Creates the `.nyx` directory if it doesn't exist.
pub fn save_triage_file(scan_root: &Path, file: &TriageFile) -> Result<(), String> {
    let path = validated_triage_file_path(scan_root)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create .nyx directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(file)
        .map_err(|e| format!("failed to serialize triage file: {e}"))?;
    if json.len() as u64 > MAX_TRIAGE_FILE_BYTES {
        return Err(format!("triage file exceeds {MAX_TRIAGE_FILE_BYTES} bytes"));
    }
    std::fs::write(&path, json).map_err(|e| format!("failed to write triage file: {e}"))?;
    Ok(())
}

fn validate_triage_state(state: &str) -> Result<(), String> {
    if crate::server::models::is_valid_triage_state(state) {
        Ok(())
    } else {
        Err(format!("invalid triage state in .nyx/triage.json: {state}"))
    }
}

fn suppression_rule_matches(rule: &TriageSuppressionRule, d: &Diag, rel_path: &str) -> bool {
    match rule.by.as_str() {
        "rule" => rule.value == d.id,
        "file" => rule.value == d.path || rule.value == rel_path,
        "rule_in_file" => {
            rule.value == format!("{}:{}", d.id, d.path)
                || rule.value == format!("{}:{rel_path}", d.id)
        }
        _ => false,
    }
}

/// Apply a loaded triage file directly to diagnostics.
///
/// This is the CLI-facing equivalent of [`import_triage`]: it uses the same
/// portable fingerprint format as the server sync file, but annotates the
/// in-memory findings instead of first writing through SQLite.
pub fn apply_triage_to_diags(
    findings: &mut [Diag],
    scan_root: &Path,
    file: &TriageFile,
) -> Result<TriageApplySummary, String> {
    let mut decisions: HashMap<&str, &TriageDecision> = HashMap::new();
    for decision in &file.decisions {
        validate_triage_state(&decision.state)?;
        decisions.insert(decision.fingerprint.as_str(), decision);
    }
    let mut suppressions = HashMap::new();
    for rule in &file.suppression_rules {
        validate_triage_state(&rule.state)?;
        if rule.by == "fingerprint" {
            suppressions.entry(rule.value.as_str()).or_insert(rule);
        }
    }

    let mut summary = TriageApplySummary::default();
    for d in findings {
        let local = (!suppressions.is_empty()).then(|| TriageKeys::local(d));
        let mut note = None;
        let review = if !crate::advisory::is_domain_rule(&d.id) {
            let portable = compute_portable_fingerprint(d, scan_root);
            note = file.notes.get(&portable);
            if let Some(decision) = decisions.get(portable.as_str()) {
                summary.decisions_applied += 1;
                Some((&decision.state, &decision.note))
            } else {
                let path = relative_path(d, scan_root);
                file.suppression_rules
                    .iter()
                    .find(|rule| {
                        if rule.by == "fingerprint" {
                            rule.value == portable
                                || local
                                    .as_ref()
                                    .is_some_and(|keys| keys.primary == rule.value)
                        } else {
                            suppression_rule_matches(rule, d, &path)
                        }
                    })
                    .map(|rule| {
                        summary.suppression_rules_applied += 1;
                        (&rule.state, &rule.note)
                    })
            }
        } else {
            TriageKeys::portable_read_keys(d, scan_root)
                .enumerate()
                .find_map(|(index, (key, windows))| {
                    let key = key.as_str();
                    let windows = windows.as_deref();
                    note = note
                        .or_else(|| file.notes.get(key))
                        .or_else(|| file.notes.get(windows?));
                    if let Some(decision) = decisions.get(key).or_else(|| decisions.get(windows?)) {
                        summary.decisions_applied += 1;
                        return Some((&decision.state, &decision.note));
                    }
                    // Accept local keys from hand-written files and older exports.
                    let rule = suppressions
                        .get(key)
                        .or_else(|| suppressions.get(windows?))
                        .or_else(|| suppressions.get(local.as_ref()?.iter().nth(index)?))?;
                    summary.suppression_rules_applied += 1;
                    Some((&rule.state, &rule.note))
                })
                .or_else(|| {
                    let path = relative_path(d, scan_root);
                    let rule = file
                        .suppression_rules
                        .iter()
                        .find(|rule| suppression_rule_matches(rule, d, &path))?;
                    summary.suppression_rules_applied += 1;
                    Some((&rule.state, &rule.note))
                })
        };
        if let Some((state, reason)) = review {
            d.triage_state.clone_from(state);
            d.triage_note.clone_from(reason);
        }
        if let Some(note) = note {
            d.triage_note.clone_from(note);
        }
        if is_terminal_triage_state(&d.triage_state) {
            summary.inactive_findings += 1;
        }
    }

    Ok(summary)
}

/// Load `.nyx/triage.json`, if present, and apply it to diagnostics.
pub fn apply_triage_file_to_diags(
    findings: &mut [Diag],
    scan_root: &Path,
) -> Result<TriageApplySummary, String> {
    let Some(file) = load_triage_file_checked(scan_root)? else {
        return Ok(TriageApplySummary::default());
    };
    apply_triage_to_diags(findings, scan_root, &file)
}

fn read_bounded_text_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("failed to open file: {e}"))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("failed to stat file: {e}"))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "triage file exceeds {max_bytes} bytes and was rejected"
        ));
    }

    let mut reader = std::io::BufReader::new(file).take(max_bytes);
    let mut content = String::new();
    reader
        .read_to_string(&mut content)
        .map_err(|e| format!("failed to read triage file: {e}"))?;
    Ok(content)
}

/// Export current DB triage state to a `TriageFile`.
///
/// Resolves portable fingerprints from current findings and saved triage sites.
pub fn export_triage(
    pool: &Pool<SqliteConnectionManager>,
    findings: &[Diag],
    scan_root: &Path,
) -> Result<TriageFile, String> {
    let idx = Indexer::from_pool("_triage", pool).map_err(|e| e.to_string())?;
    export_triage_from_index(&idx, findings, scan_root, None, false)
}

fn export_triage_from_index<'a>(
    idx: &Indexer,
    findings: impl IntoIterator<Item = &'a Diag>,
    scan_root: &Path,
    previous: Option<TriageFile>,
    remember_sites: bool,
) -> Result<TriageFile, String> {
    let mut triage_map = idx.get_all_triage_states().map_err(|e| e.to_string())?;
    let suppression_rules = idx.get_suppression_rules().map_err(|e| e.to_string())?;
    let sites = idx.get_triage_sites(scan_root).map_err(|e| e.to_string())?;
    let notes = idx
        .portable_triage_notes(scan_root)
        .map_err(|e| e.to_string())?;

    // A different review mode or file selection can omit previously reviewed
    // sites. Keep those decisions until a database entry supersedes them.
    let mut earlier = BTreeMap::new();
    let mut earlier_notes = BTreeMap::new();
    let mut earlier_suppressions = HashSet::new();
    if let Some(file) = previous {
        for decision in file.decisions {
            earlier.insert(decision.fingerprint.clone(), decision);
        }
        earlier_notes = file.notes;
        earlier_suppressions.extend(
            file.suppression_rules
                .into_iter()
                .filter(|rule| rule.by == "fingerprint")
                .map(|rule| rule.value),
        );
    }

    let mut decisions = Vec::new();
    let mut pending_suppressions: HashSet<_> = suppression_rules
        .iter()
        .filter(|rule| rule.suppress_by == "fingerprint")
        .map(|rule| rule.match_value.as_str())
        .collect();
    let mut portable_suppressions = HashMap::new();
    let mut historical_sites: Vec<_> = sites.iter().collect();
    historical_sites.sort_unstable_by(|a, b| {
        a.1.portable_fingerprint
            .cmp(&b.1.portable_fingerprint)
            .then_with(|| a.0.cmp(b.0))
    });
    let matches = findings
        .into_iter()
        .flat_map(|d| TriageSite::for_finding(d, scan_root))
        .chain(
            historical_sites
                .into_iter()
                .map(|(fp, site)| (fp.clone(), site.clone())),
        );
    for (local_fp, site) in matches {
        if triage_map.is_empty() && pending_suppressions.is_empty() {
            break;
        }
        let state = triage_map.remove(&local_fp);
        let has_suppression = pending_suppressions.remove(local_fp.as_str());
        if remember_sites && (state.is_some() || has_suppression) && !sites.contains_key(&local_fp)
        {
            idx.remember_triage_site(scan_root, &local_fp, &site)
                .map_err(|e| e.to_string())?;
        }
        if has_suppression {
            portable_suppressions.insert(local_fp.clone(), site.portable_fingerprint.clone());
        }
        // A legacy key may match many sites. Export each decision once.
        if let Some((state, note, _)) = state {
            // Explicit open decisions also carry reopens and cleared notes.
            for key in site.portable_keys() {
                earlier.remove(key);
                earlier_notes.remove(key);
            }
            decisions.push(TriageDecision {
                fingerprint: site.portable_fingerprint,
                state,
                note,
                rule_id: site.rule_id,
                path: site.path,
            });
        }
    }
    decisions.extend(earlier.into_values());
    earlier_notes.extend(notes);

    // Export live rules. Older imports can already store the portable key as
    // their match value even when they had no site metadata.
    let rules = suppression_rules
        .iter()
        .filter_map(|r| {
            Some(TriageSuppressionRule {
                by: r.suppress_by.clone(),
                value: if r.suppress_by == "fingerprint" {
                    portable_suppressions.remove(&r.match_value).or_else(|| {
                        earlier_suppressions
                            .remove(&r.match_value)
                            .then(|| r.match_value.clone())
                    })?
                } else {
                    r.match_value.clone()
                },
                state: r.state.clone(),
                note: r.note.clone(),
            })
        })
        .collect();

    Ok(TriageFile {
        version: 1,
        notes: earlier_notes,
        decisions,
        suppression_rules: rules,
    })
}

/// Import triage decisions from a `TriageFile` into the DB.
///
/// Matches portable fingerprints against current findings, then upserts
/// triage states for matches. Returns count of decisions applied.
pub fn import_triage(
    pool: &Pool<SqliteConnectionManager>,
    findings: &[Diag],
    scan_root: &Path,
    file: &TriageFile,
) -> Result<usize, String> {
    let idx = Indexer::from_pool("_triage", pool).map_err(|e| e.to_string())?;

    let mut found = HashMap::new();
    for d in findings {
        for (local_fp, site) in TriageSite::for_finding(d, scan_root) {
            found.insert(local_fp, (site, d));
        }
    }
    let known = idx.get_triage_sites(scan_root).map_err(|e| e.to_string())?;
    let mut portable_to_local = HashMap::new();
    for (local, site) in known
        .iter()
        .filter(|(_, site)| !site.rule_id.is_empty())
        .chain(found.iter().map(|(key, (site, _))| (key, site)))
    {
        for portable in site.portable_keys() {
            portable_to_local.insert(portable, (local.as_str(), site));
        }
    }
    let mut applied = 0;

    // Import decisions
    for decision in &file.decisions {
        validate_triage_state(&decision.state)?;
        if let Some(&(local_fp, site)) = portable_to_local.get(decision.fingerprint.as_str()) {
            idx.update_triage_states_with_sites(
                [(local_fp, "", Some((scan_root, site)))],
                &decision.state,
                Some(&decision.note),
                "import",
            )
            .map_err(|e| e.to_string())?;
            applied += 1;
        }
    }

    // Import suppression rules
    for rule in &file.suppression_rules {
        validate_triage_state(&rule.state)?;
        if rule.by == "fingerprint" {
            let unresolved = TriageSite {
                portable_fingerprint: rule.value.clone(),
                windows_fingerprint: None,
                rule_id: String::new(),
                path: String::new(),
            };
            let key = rule.value.as_str();
            let (local, site) = portable_to_local
                .get(key)
                .copied()
                .or_else(|| found.get(key).map(|(site, _)| (key, site)))
                .or_else(|| known.get(key).map(|site| (key, site)))
                .unwrap_or((key, &unresolved));
            idx.upsert_suppression_rule_with_site(
                &rule.by,
                local,
                &rule.state,
                Some(&rule.note),
                Some((scan_root, site)),
            )
            .map_err(|e| e.to_string())?;
        } else {
            idx.add_suppression_rule(&rule.by, &rule.value, &rule.state, &rule.note)
                .map_err(|e| e.to_string())?;
        }
    }

    for (fingerprint, note) in &file.notes {
        if let Some(&(local_fp, _)) = portable_to_local.get(fingerprint.as_str())
            && let Some((_, diag)) = found.get(local_fp)
        {
            idx.set_triage_note(local_fp, diag, scan_root, note, "import_note")
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(applied)
}

/// Sync: load `.nyx/triage.json` if it exists and import into DB.
/// Called on server startup and after scan completion.
#[allow(dead_code)]
pub fn sync_from_file(
    pool: &Pool<SqliteConnectionManager>,
    findings: &[Diag],
    scan_root: &Path,
) -> Option<usize> {
    let file = load_triage_file(scan_root)?;
    import_triage(pool, findings, scan_root, &file).ok()
}

/// Sync: export current DB state to `.nyx/triage.json`.
/// Called after triage state changes.
pub fn sync_to_file(
    pool: &Pool<SqliteConnectionManager>,
    findings: &[Diag],
    scan_root: &Path,
) -> Result<(), String> {
    save_current_triage(pool, findings, scan_root).map(|_| ())
}

pub(super) fn save_current_triage<'a>(
    pool: &Pool<SqliteConnectionManager>,
    findings: impl IntoIterator<Item = &'a Diag>,
    scan_root: &Path,
) -> Result<TriageFile, String> {
    let idx = Indexer::from_pool("_triage", pool).map_err(|e| e.to_string())?;
    // Serialize the read and file write with other writers so a slower export
    // cannot overwrite a newer review with an older snapshot.
    let tx = idx.begin_triage_write().map_err(|e| e.to_string())?;
    let previous = load_triage_file_checked(scan_root)?;
    let file = export_triage_from_index(&idx, findings, scan_root, previous, true)?;
    save_triage_file(scan_root, &file)?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_diag(root: &Path, path: &str, rule_id: &str) -> Diag {
        Diag {
            path: root.join(path).to_string_lossy().to_string(),
            id: rule_id.to_string(),
            line: 10,
            col: 2,
            ..Diag::default()
        }
    }

    #[test]
    fn triage_updates_preserve_notes_in_audit_and_portable_exports() {
        let root = tempfile::tempdir().unwrap();
        let pool = Indexer::init_for_test(&root.path().join("triage.db")).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let findings = [
            test_diag(root.path(), "one.rs", "one"),
            test_diag(root.path(), "two.rs", "two"),
        ];
        let [first, second] = findings.each_ref().map(compute_fingerprint);
        idx.set_triage_state(&first, "investigating", "saved note", "set_state")
            .unwrap();
        idx.update_triage_states(
            [
                (first.as_str(), "stale note"),
                (second.as_str(), "inherited note"),
            ],
            "open",
            None,
            "bulk_set_state",
        )
        .unwrap();

        let (audit, _) = idx.get_audit_log(None, 10, 0).unwrap();
        for (fp, expected_note) in [(&first, "saved note"), (&second, "inherited note")] {
            let entry = audit
                .iter()
                .find(|entry| entry.fingerprint == *fp && entry.action == "bulk_set_state")
                .unwrap();
            assert_eq!(entry.note, expected_note);
            assert_eq!(entry.new_state, "open");
        }

        let export = export_triage(&pool, &findings, root.path()).unwrap();
        assert_eq!(export.decisions.len(), 2);
        assert_eq!(export.decisions[0].note, "saved note");
        assert_eq!(export.decisions[1].note, "inherited note");
        idx.update_triage_states(
            [(first.as_str(), "old note")],
            "open",
            Some(""),
            "set_state",
        )
        .unwrap();
        let cleared = export_triage(&pool, &findings, root.path()).unwrap();
        assert_eq!(cleared.decisions[0].state, "open");
        assert!(cleared.decisions[0].note.is_empty());
        idx.update_triage_states([(first.as_str(), "old note")], "fixed", None, "set_state")
            .unwrap();
        assert_eq!(idx.get_triage_state(&first).unwrap().unwrap().1, "");

        import_triage(&pool, &findings, root.path(), &export).unwrap();
        assert_eq!(
            idx.get_triage_state(&first).unwrap().unwrap().1,
            "saved note"
        );
        import_triage(&pool, &findings, root.path(), &cleared).unwrap();
        assert!(idx.get_triage_state(&first).unwrap().unwrap().1.is_empty());
    }

    #[test]
    fn portable_suppression_survives_missing_sites_until_deleted() {
        let root = tempfile::tempdir().unwrap();
        let pool = Indexer::init_for_test(&root.path().join("triage.db")).unwrap();
        let findings = [test_diag(
            root.path(),
            "work.py",
            "perf.python.blocking_sleep",
        )];
        let portable = compute_portable_fingerprint(&findings[0], root.path());
        let file = TriageFile {
            version: 1,
            decisions: Vec::new(),
            notes: BTreeMap::new(),
            suppression_rules: vec![TriageSuppressionRule {
                by: "fingerprint".into(),
                value: portable.clone(),
                state: "suppressed".into(),
                note: "temporary exception".into(),
            }],
        };
        let check_export = || {
            let exported = save_current_triage(&pool, &[], root.path()).unwrap();
            assert_eq!(exported.suppression_rules.len(), 1);
            assert_eq!(exported.suppression_rules[0].value, portable);
            assert_eq!(exported.suppression_rules[0].note, "temporary exception");
        };
        // A rule imported without a matching finding is already portable.
        import_triage(&pool, &[], root.path(), &file).unwrap();
        check_export();
        // Once the site is available, replace the portable-only DB rule.
        import_triage(&pool, &findings, root.path(), &file).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let rules = idx.get_suppression_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].match_value, compute_fingerprint(&findings[0]));
        check_export();

        // Removing the live rule must also remove it from the previous file.
        assert!(idx.delete_suppression_rule(rules[0].id).unwrap());
        let exported = save_current_triage(&pool, &[], root.path()).unwrap();
        assert!(exported.suppression_rules.is_empty());
    }

    #[test]
    fn triage_notes_round_trip_without_creating_a_decision() {
        let root = tempfile::tempdir().unwrap();
        let pool = Indexer::init_for_test(&root.path().join("triage.db")).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let mut findings = [test_diag(root.path(), "one.rs", "example")];
        findings[0].suppressed = true;
        findings[0].triage_note = "previous context".into();
        let fp = compute_fingerprint(&findings[0]);
        let portable = compute_portable_fingerprint(&findings[0], root.path());
        idx.set_triage_note(&fp, &findings[0], root.path(), "", "edit_note")
            .unwrap();

        let export = export_triage(&pool, &findings, root.path()).unwrap();
        assert_eq!(export.notes[&portable], "");
        // Historical notes survive exports even after a later scan reports no match.
        assert_eq!(
            export_triage(&pool, &[], root.path()).unwrap().notes,
            export.notes
        );
        assert!(
            export_triage(&pool, &[], &root.path().join("other-project"))
                .unwrap()
                .notes
                .is_empty()
        );
        assert!(export.decisions.is_empty());
        save_triage_file(root.path(), &export).unwrap();
        let file = load_triage_file_checked(root.path()).unwrap().unwrap();
        apply_triage_to_diags(&mut findings, root.path(), &file).unwrap();
        assert_eq!(findings[0].triage_note, "");
        assert_eq!(findings[0].triage_state, "open");
        assert!(findings[0].suppressed);

        let other = Indexer::init_for_test(&root.path().join("other.db")).unwrap();
        import_triage(&other, &findings, root.path(), &file).unwrap();
        let idx = Indexer::from_pool("_triage", &other).unwrap();
        assert!(idx.get_triage_state(&fp).unwrap().is_none());
        assert_eq!(idx.get_triage_notes().unwrap()[&fp], "");
        idx.update_triage_states(
            [(fp.as_str(), "stale scan note")],
            "investigating",
            None,
            "set_state",
        )
        .unwrap();
        assert_eq!(idx.get_triage_state(&fp).unwrap().unwrap().1, "");
        assert!(idx.get_triage_notes().unwrap().is_empty());
    }

    #[test]
    fn concurrent_triage_edits_preserve_each_field_in_the_db_and_sync_file() {
        let root = tempfile::tempdir().unwrap();
        let pool = Indexer::init_for_test(&root.path().join("triage.db")).unwrap();
        let findings = [test_diag(root.path(), "one.rs", "example")];
        let fp = compute_fingerprint(&findings[0]);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            threads.spawn(|| {
                let idx = Indexer::from_pool("_triage", &pool).unwrap();
                start.wait();
                idx.set_triage_note(&fp, &findings[0], root.path(), "context", "edit_note")
                    .unwrap();
                sync_to_file(&pool, &findings, root.path()).unwrap();
            });
            let idx = Indexer::from_pool("_triage", &pool).unwrap();
            start.wait();
            idx.update_triage_states([(fp.as_str(), "")], "fixed", None, "set_state")
                .unwrap();
            sync_to_file(&pool, &findings, root.path()).unwrap();
        });
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let (status, note, _) = idx.get_triage_state(&fp).unwrap().unwrap();
        assert_eq!((status.as_str(), note.as_str()), ("fixed", "context"));
        let file = load_triage_file_checked(root.path()).unwrap().unwrap();
        assert!(file.notes.is_empty());
        assert_eq!(file.decisions[0].state, "fixed");
        assert_eq!(file.decisions[0].note, "context");
    }

    #[test]
    fn triage_updates_preserve_reapplied_suppression_rule_notes() {
        let root = tempfile::tempdir().unwrap();
        let pool = Indexer::init_for_test(&root.path().join("triage.db")).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        idx.add_suppression_rule("rule", "example", "suppressed", "review context")
            .unwrap();
        idx.upsert_suppression_rule("rule", "example", "suppressed", None)
            .unwrap();
        assert_eq!(
            idx.get_suppression_rules().unwrap()[0].note,
            "review context"
        );
    }

    #[test]
    fn triage_updates_preserve_batch_atomicity_on_audit_failure() {
        let root = tempfile::tempdir().unwrap();
        let pool = Indexer::init_for_test(&root.path().join("triage.db")).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        idx.set_triage_state("first", "investigating", "saved", "set_state")
            .unwrap();
        pool.get()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER reject_audit BEFORE INSERT ON triage_audit_log
             WHEN NEW.fingerprint = 'second' BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
            )
            .unwrap();

        assert!(
            idx.update_triage_states(
                [("first", ""), ("second", "")],
                "fixed",
                None,
                "bulk_set_state"
            )
            .is_err()
        );
        let (state, note, _) = idx.get_triage_state("first").unwrap().unwrap();
        assert_eq!((state.as_str(), note.as_str()), ("investigating", "saved"));
        assert!(idx.get_triage_state("second").unwrap().is_none());
        assert_eq!(idx.get_audit_log(None, 10, 0).unwrap().1, 1);
    }

    #[test]
    fn oversized_triage_files_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let path = triage_file_path(root.path()).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![b'a'; (MAX_TRIAGE_FILE_BYTES as usize) + 1]).unwrap();

        let err = load_triage_file_checked(root.path()).unwrap_err();
        assert!(err.contains("exceeds"));
    }

    #[test]
    fn triage_file_path_uses_canonical_root() {
        let root = tempfile::tempdir().unwrap();
        let requested = root.path().join(".");

        let path = triage_file_path(&requested).unwrap();

        assert_eq!(
            path,
            root.path()
                .canonicalize()
                .unwrap()
                .join(".nyx")
                .join("triage.json")
        );
    }

    #[test]
    fn triage_root_for_directory_scan_is_the_directory() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(triage_root_for_scan_path(root.path()), root.path());
    }

    #[test]
    fn triage_root_for_file_scan_falls_back_to_parent() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("app.js");
        std::fs::write(&file, b"var x = 1;\n").unwrap();
        assert_eq!(triage_root_for_scan_path(&file), root.path());
        // The fallback root must be accepted by the triage loader.
        assert!(load_triage_file_checked(&triage_root_for_scan_path(&file)).is_ok());
    }

    #[test]
    fn triage_root_for_file_scan_finds_project_triage_file() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".nyx")).unwrap();
        std::fs::write(root.path().join(".nyx/triage.json"), b"{}").unwrap();
        let src = root.path().join("src/deep");
        std::fs::create_dir_all(&src).unwrap();
        let file = src.join("app.js");
        std::fs::write(&file, b"var x = 1;\n").unwrap();
        assert_eq!(triage_root_for_scan_path(&file), root.path());
    }

    #[test]
    fn triage_root_search_stops_at_repository_root() {
        let outer = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outer.path().join(".nyx")).unwrap();
        std::fs::write(outer.path().join(".nyx/triage.json"), b"{}").unwrap();
        let repo = outer.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("src")).unwrap();
        let file = repo.join("src/app.js");
        std::fs::write(&file, b"var x = 1;\n").unwrap();
        assert_eq!(triage_root_for_scan_path(&file), repo.join("src"));
    }

    #[test]
    fn apply_triage_to_diags_matches_portable_fingerprints() {
        let root = tempfile::tempdir().unwrap();
        let mut findings = vec![test_diag(root.path(), "src/app.js", "js.security.eval")];
        let fingerprint = compute_portable_fingerprint(&findings[0], root.path());
        let file = TriageFile {
            version: 1,
            notes: BTreeMap::new(),
            decisions: vec![TriageDecision {
                fingerprint,
                state: "false_positive".to_string(),
                note: "framework sanitizer handles this".to_string(),
                rule_id: "js.security.eval".to_string(),
                path: "src/app.js".to_string(),
            }],
            suppression_rules: vec![],
        };

        let summary = apply_triage_to_diags(&mut findings, root.path(), &file).unwrap();

        assert_eq!(summary.decisions_applied, 1);
        assert_eq!(summary.inactive_findings, 1);
        assert_eq!(findings[0].triage_state, "false_positive");
        assert_eq!(findings[0].triage_note, "framework sanitizer handles this");
        assert!(crate::commands::scan::is_inactive_for_cli(&findings[0]));
    }

    #[test]
    fn apply_triage_to_diags_matches_suppression_rules_by_portable_path() {
        let root = tempfile::tempdir().unwrap();
        let mut findings = vec![
            test_diag(root.path(), "src/app.js", "js.security.eval"),
            test_diag(root.path(), "src/other.js", "js.security.eval"),
        ];
        let file = TriageFile {
            version: 1,
            notes: BTreeMap::new(),
            decisions: vec![],
            suppression_rules: vec![TriageSuppressionRule {
                by: "rule_in_file".to_string(),
                value: "js.security.eval:src/app.js".to_string(),
                state: "suppressed".to_string(),
                note: "test-only shim".to_string(),
            }],
        };

        let summary = apply_triage_to_diags(&mut findings, root.path(), &file).unwrap();

        assert_eq!(summary.suppression_rules_applied, 1);
        assert_eq!(summary.inactive_findings, 1);
        assert_eq!(findings[0].triage_state, "suppressed");
        assert_eq!(findings[0].triage_note, "test-only shim");
        assert_eq!(findings[1].triage_state, "open");
    }

    #[test]
    fn advisory_site_rules_keep_precedence_over_ordered_broad_rules() {
        let root = tempfile::tempdir().unwrap();
        let mut finding = test_diag(root.path(), "Dockerfile", "docker.runtime.root_user");
        finding.finding_id = "stage/named/image".into();
        let file: TriageFile = serde_json::from_value(serde_json::json!({
            "suppression_rules": [
                {"by": "file", "value": "Dockerfile", "state": "investigating"},
                {"by": "fingerprint", "value": compute_portable_fingerprint(&finding, root.path())}
            ]
        }))
        .unwrap();

        let summary =
            apply_triage_to_diags(std::slice::from_mut(&mut finding), root.path(), &file).unwrap();
        assert_eq!(summary.inactive_findings, 1);
        assert_eq!(finding.triage_state, "suppressed");
    }

    #[test]
    fn apply_triage_to_diags_rejects_invalid_states() {
        let root = tempfile::tempdir().unwrap();
        let mut findings = vec![test_diag(root.path(), "src/app.js", "js.security.eval")];
        let fingerprint = compute_portable_fingerprint(&findings[0], root.path());
        let file = TriageFile {
            version: 1,
            notes: BTreeMap::new(),
            decisions: vec![TriageDecision {
                fingerprint,
                state: "maybe_later".to_string(),
                note: String::new(),
                rule_id: String::new(),
                path: String::new(),
            }],
            suppression_rules: vec![],
        };

        let err = apply_triage_to_diags(&mut findings, root.path(), &file).unwrap_err();

        assert!(err.contains("invalid triage state"));
    }

    #[cfg(unix)]
    #[test]
    fn load_triage_file_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let escaped = outside.path().join("triage.json");
        std::fs::write(
            &escaped,
            serde_json::to_string(&TriageFile {
                version: 1,
                notes: BTreeMap::new(),
                decisions: vec![],
                suppression_rules: vec![],
            })
            .unwrap(),
        )
        .unwrap();
        symlink(outside.path(), root.path().join(".nyx")).unwrap();

        let err = load_triage_file_checked(root.path()).unwrap_err();
        assert!(err.contains("escapes scan root"));
    }

    #[cfg(unix)]
    #[test]
    fn save_triage_file_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), root.path().join(".nyx")).unwrap();

        let err = save_triage_file(
            root.path(),
            &TriageFile {
                version: 1,
                notes: BTreeMap::new(),
                decisions: vec![],
                suppression_rules: vec![],
            },
        )
        .unwrap_err();

        assert!(err.contains("escapes scan root"));
    }
}
