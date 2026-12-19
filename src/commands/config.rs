use crate::errors::NyxResult;
use crate::utils::config::{CapName, Config, ConfigLabelRule, RuleKind};
use console::style;
use std::fs;
use std::path::Path;

/// Show the configuration as TOML.
///
/// By default emits only the values that differ from `Config::default()`,
/// which answers the common question "what's actually customized here?"
/// without burying the user under hundreds of lines of defaults.  Pass
/// `all=true` to emit the full effective configuration (useful when piping
/// into a starter `nyx.local` file).
///
/// Section headers are highlighted when stdout color is enabled.
/// Ordinary redirection emits plain TOML.
pub fn show(config: &Config, all: bool) -> NyxResult<()> {
    let toml_str = if all {
        toml::to_string_pretty(config).map_err(|e| format!("Failed to serialize config: {e}"))?
    } else {
        diff_from_defaults_toml(config)?
    };

    let highlight = console::colors_enabled();
    if !all {
        let summary = match count_top_level_keys(&toml_str) {
            0 => "Using built-in defaults.".to_string(),
            1 => "1 configuration override.".to_string(),
            count => format!("{count} configuration overrides."),
        };
        let header = format!("# {summary} Run `nyx config show --all` for the full configuration.");
        if highlight {
            println!("{}", style(header).color256(243));
        } else {
            println!("{header}");
        }
    }

    if highlight {
        print_toml_with_highlights(&toml_str);
    } else {
        print!("{toml_str}");
    }
    Ok(())
}

/// Render TOML with section headers highlighted.
fn print_toml_with_highlights(toml_str: &str) {
    for line in toml_str.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            println!("{}", style(line).cyan().bold());
        } else {
            println!("{line}");
        }
    }
}

/// Locate the index of the first `=` outside any quoted segment in a
/// TOML key/value line.  Returns `None` for non-assignment lines.
fn find_top_level_equals(line: &str) -> Option<usize> {
    let mut in_string = false;
    let mut quote_char = '"';
    for (idx, ch) in line.char_indices() {
        if in_string {
            if ch == quote_char {
                in_string = false;
            }
        } else {
            match ch {
                '#' => return None,
                '"' | '\'' => {
                    in_string = true;
                    quote_char = ch;
                }
                '=' => return Some(idx),
                _ => {}
            }
        }
    }
    None
}

/// Diff the user's effective config against `Config::default()` and
/// render the surviving subset as pretty TOML.  Returns the empty
/// string when nothing differs.
fn diff_from_defaults_toml(config: &Config) -> NyxResult<String> {
    // Normalize both sides through the same merge pipeline.  When a
    // user has a `nyx.local` the runtime already runs effective through
    // `merge_configs`; when there's no user file it doesn't, so
    // exclusion arrays stay in their original order and won't compare
    // equal to the merged-default's sorted form.  Re-merging both
    // sides is idempotent for the already-merged case and brings the
    // no-user-file case into the same shape, so the diff is stable.
    let normalized_effective =
        crate::utils::config::merge_configs(Config::default(), config.clone());
    let normalized_default =
        crate::utils::config::merge_configs(Config::default(), Config::default());

    let effective: toml::Value = toml::Value::try_from(&normalized_effective)
        .map_err(|e| format!("Failed to serialize config: {e}"))?;
    let defaults: toml::Value = toml::Value::try_from(&normalized_default)
        .map_err(|e| format!("Failed to serialize default config: {e}"))?;

    let pruned = prune_matching(&effective, &defaults)
        .unwrap_or(toml::Value::Table(toml::value::Table::new()));

    let table = match pruned {
        toml::Value::Table(t) => t,
        _ => toml::value::Table::new(),
    };

    if table.is_empty() {
        return Ok(String::new());
    }

    toml::to_string_pretty(&table)
        .map_err(|e| format!("Failed to serialize diff config: {e}").into())
}

/// Recursively drop entries from `effective` that match `defaults`.
/// Returns `None` when the resulting subtree is empty (so the caller
/// can drop the key entirely).  Non-table values compare by equality;
/// arrays are kept whole when they differ at all (TOML lacks a clean
/// per-element diff representation).
fn prune_matching(effective: &toml::Value, defaults: &toml::Value) -> Option<toml::Value> {
    match (effective, defaults) {
        (toml::Value::Table(eff), toml::Value::Table(def)) => {
            let mut out = toml::value::Table::new();
            for (k, v) in eff {
                match def.get(k) {
                    Some(dv) => {
                        if let Some(diff) = prune_matching(v, dv) {
                            out.insert(k.clone(), diff);
                        }
                    }
                    None => {
                        // Key absent in defaults, keep entirely.
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(toml::Value::Table(out))
            }
        }
        // Identical leaf, drop.
        _ if effective == defaults => None,
        // Differing leaf or shape change, keep the effective value.
        _ => Some(effective.clone()),
    }
}

/// Count individual `key = value` overrides in a TOML string,
/// ignoring section headers, comments, blank lines, and continuation
/// lines from multi-line arrays/tables.
fn count_top_level_keys(toml_str: &str) -> usize {
    let mut count = 0;
    let mut in_multiline = false;
    for line in toml_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            // Section header, not an override on its own.  Reset
            // any stuck multi-line state defensively.
            in_multiline = false;
            continue;
        }
        if in_multiline {
            // Inside a multi-line array/inline table, closing bracket
            // ends it, intermediate lines don't count.
            if trimmed.starts_with(']') || trimmed.starts_with('}') {
                in_multiline = false;
            }
            continue;
        }
        if find_top_level_equals(line).is_some() {
            count += 1;
            // A `key = [` or `key = {` opens a multi-line block whose
            // continuation lines should not be counted as new keys.
            let after_eq = line.split_once('=').map(|x| x.1.trim_start()).unwrap_or("");
            if (after_eq.starts_with('[') && !after_eq.contains(']'))
                || (after_eq.starts_with('{') && !after_eq.contains('}'))
            {
                in_multiline = true;
            }
        }
    }
    count
}

/// Print the configuration directory path.
pub fn path(config_dir: &Path) -> NyxResult<()> {
    println!("{}", config_dir.display());
    Ok(())
}

/// Add a label rule to `nyx.local`.
pub fn add_rule(
    config_dir: &Path,
    lang: &str,
    matcher: &str,
    kind: &str,
    cap: &str,
) -> NyxResult<()> {
    let rule_kind: RuleKind = kind
        .parse()
        .map_err(|e: String| crate::errors::NyxError::Msg(e))?;
    let cap_name: CapName = cap
        .parse()
        .map_err(|e: String| crate::errors::NyxError::Msg(e))?;

    let local_path = config_dir.join("nyx.local");
    let mut config = read_local_config(&local_path)?;

    let lang_cfg = config
        .analysis
        .languages
        .entry(lang.to_string())
        .or_default();

    let new_rule = ConfigLabelRule {
        matchers: vec![matcher.to_string()],
        kind: rule_kind,
        cap: cap_name,
        case_sensitive: false,
    };

    let added = !lang_cfg.rules.contains(&new_rule);
    if added {
        lang_cfg.rules.push(new_rule);
    }

    save_local_config(&local_path, &config)
        .map_err(|error| format!("Could not write {} ({error})", local_path.display()))?;

    if added {
        println!(
            "{} {kind} rule for `{matcher}` ({cap}) in {lang}",
            style("Added").green().bold()
        );
    } else {
        println!("{kind} rule for `{matcher}` ({cap}) is already configured for {lang}");
    }
    Ok(())
}

/// Add a terminator to `nyx.local`.
pub fn add_terminator(config_dir: &Path, lang: &str, name: &str) -> NyxResult<()> {
    let local_path = config_dir.join("nyx.local");
    let mut config = read_local_config(&local_path)?;

    let lang_cfg = config
        .analysis
        .languages
        .entry(lang.to_string())
        .or_default();

    let added = !lang_cfg
        .terminators
        .iter()
        .any(|terminator| terminator == name);
    if added {
        lang_cfg.terminators.push(name.to_string());
    }

    save_local_config(&local_path, &config)
        .map_err(|error| format!("Could not write {} ({error})", local_path.display()))?;

    if added {
        println!(
            "{} terminator `{name}` for {lang}",
            style("Added").green().bold()
        );
    } else {
        println!("Terminator `{name}` is already configured for {lang}");
    }
    Ok(())
}

fn read_local_config(path: &Path) -> NyxResult<Config> {
    if !path.exists() {
        return Ok(Config::default());
    }
    let content = fs::read_to_string(path)
        .map_err(|error| format!("Could not read {} ({error})", path.display()))?;
    toml::from_str(&content)
        .map_err(|error| format!("Could not parse {} ({error})", path.display()).into())
}

/// Patch changed keys in the original document. Re-serializing Config would
/// drop comments, fields unknown to this version, and explicit defaults.
pub(crate) fn save_local_config(path: &Path, config: &Config) -> NyxResult<()> {
    use toml_edit::{DocumentMut, Item, Table, TableLike};

    #[derive(Clone, Copy)]
    enum Scope {
        Config,
        Profiles,
        Nested,
    }

    impl Scope {
        fn child(self, key: &str) -> Self {
            if matches!(self, Self::Config) && key == "profiles" {
                Self::Profiles
            } else {
                Self::Nested
            }
        }
    }

    fn patch(out: &mut dyn TableLike, before: &dyn TableLike, after: &dyn TableLike, scope: Scope) {
        let empty = Table::new();
        for (key, value) in before.iter() {
            if after.contains_key(key) {
                continue;
            }
            if !matches!(scope, Scope::Profiles)
                && let Some(previous) = value.as_table_like()
                && let Some(target) = out.get_mut(key).and_then(Item::as_table_like_mut)
            {
                // A sparse table is absent when its last customized value
                // returns to the default. Remove only previously changed keys.
                patch(target, previous, &empty, scope.child(key));
                if !target.is_empty() {
                    continue;
                }
            }
            out.remove(key);
        }
        for (key, value) in after.iter() {
            let previous = before.get(key);
            if let (Some(target), Some(new)) = (
                out.get_mut(key).and_then(|t| t.as_table_like_mut()),
                value.as_table_like(),
            ) {
                // The source can contain explicit defaults or unknown keys
                // even when its entire subtree is absent from the diff.
                let old = previous.and_then(|t| t.as_table_like()).unwrap_or(&empty);
                patch(target, old, new, scope.child(key));
            } else if !previous.is_some_and(|old| {
                // Converting arrays of tables to inline values includes their
                // contents and nested tables, unlike Item's display form.
                let text = |item: &Item| item.clone().into_value().ok().map(|v| v.to_string());
                text(old) == text(value)
            }) {
                out.insert(key, value.clone());
            }
        }
    }

    let original = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let old: Config = toml::from_str(&original).map_err(|e| e.to_string())?;
    let document = |text: &str| text.parse::<DocumentMut>().map_err(|e| e.to_string());
    let mut edited = document(&original)?;
    // Server callers hold an effective config that can include temporary
    // profile values. Only these three sections are writable through this API.
    let editable = |cfg: &Config| Config {
        analysis: cfg.analysis.clone(),
        profiles: cfg.profiles.clone(),
        server: cfg.server.clone(),
        ..Config::default()
    };
    let before = document(&diff_from_defaults_toml(&editable(&old))?)?;
    let after = document(&diff_from_defaults_toml(&editable(config))?)?;
    patch(
        edited.as_table_mut(),
        before.as_table(),
        after.as_table(),
        Scope::Config,
    );
    let updated = edited.to_string();
    if original != updated {
        toml::from_str::<Config>(&updated).map_err(|e| e.to_string())?;
        fs::write(path, updated)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::config::{PerformanceMode, ScanProfile};

    #[test]
    fn rule_and_profile_edits_preserve_advisory_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nyx.local");
        for (setting, mode) in [
            (r#""auto""#, PerformanceMode::Auto),
            ("true", PerformanceMode::Full),
            ("false", PerformanceMode::Off),
        ] {
            fs::write(
                &path,
                format!(
                    r#"
                [advisory]
                database = true
                performance = {setting}
                [scanner]
                min_severity = "High"
                [output]
                max_results = 5
                [performance]
                worker_threads = 3
                [analysis]
                disabled_rules = ["perf.python.blocking_sleep"]
            "#
                ),
            )
            .unwrap();

            add_rule(
                dir.path(),
                "javascript",
                "escapeHtml",
                "sanitizer",
                "html_escape",
            )
            .unwrap();
            let (mut cfg, _) = Config::load(dir.path()).unwrap();
            assert_eq!(cfg.advisory.performance, mode);
            cfg.apply_profile("ci").unwrap();
            cfg.profiles.insert(
                "custom".into(),
                ScanProfile {
                    quiet: Some(true),
                    ..Default::default()
                },
            );
            save_local_config(&path, &cfg).unwrap();

            let (mut saved, _) = Config::load(dir.path()).unwrap();
            saved.apply_profile("custom").unwrap();
            assert!(saved.output.quiet);
            assert_eq!(saved.advisory.performance, mode);
            assert!(saved.advisory.database);
            assert_eq!(saved.scanner.min_severity, crate::patterns::Severity::High);
            assert_eq!(saved.output.max_results, Some(5));
            assert_eq!(saved.performance.worker_threads, Some(3));
            assert_eq!(
                saved.analysis.disabled_rules,
                ["perf.python.blocking_sleep"]
            );
        }
    }

    #[test]
    fn add_rule_writes_valid_toml() {
        let dir = tempfile::tempdir().unwrap();
        add_rule(
            dir.path(),
            "javascript",
            "escapeHtml",
            "sanitizer",
            "html_escape",
        )
        .unwrap();
        add_rule(
            dir.path(),
            "javascript",
            "escapeText",
            "sanitizer",
            "html_escape",
        )
        .unwrap();

        let content = fs::read_to_string(dir.path().join("nyx.local")).unwrap();
        let config: Config = toml::from_str(&content).unwrap();
        let js = config.analysis.languages.get("javascript").unwrap();
        assert_eq!(js.rules.len(), 2);
        assert_eq!(js.rules[0].matchers, vec!["escapeHtml"]);
        assert_eq!(js.rules[0].kind, RuleKind::Sanitizer);
        assert_eq!(js.rules[0].cap, CapName::HtmlEscape);
        assert_eq!(js.rules[1].matchers, vec!["escapeText"]);
    }

    #[test]
    fn editing_a_rule_preserves_unrelated_user_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nyx.local");
        let original = r#"# local choices
[scanner]
mode = "ast"
[output]
max_low = 73
[analysis.engine]
adaptive_summaries = false
[analysis.languages.python.auth]
enabled = false
[future]
keep_me = true
"#;
        fs::write(&path, original).unwrap();
        add_terminator(dir.path(), "javascript", "finish").unwrap();
        let new = fs::read_to_string(&path).unwrap();
        assert!(new.contains("# local choices"));
        let before: toml::Value = toml::from_str(original).unwrap();
        let mut after: toml::Value = toml::from_str(&new).unwrap();
        after["analysis"]["languages"]
            .as_table_mut()
            .unwrap()
            .remove("javascript");
        assert_eq!(before, after);
    }

    #[test]
    fn editing_keeps_an_explicit_default_in_a_previously_unchanged_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nyx.local");
        let original = "[analysis.engine]\nparse_timeout_ms = 10000 # keep this\n";
        fs::write(&path, original).unwrap();
        add_terminator(dir.path(), "python", "finish").unwrap();
        assert!(fs::read_to_string(path).unwrap().contains(original));
    }

    #[test]
    fn add_rule_deduplicates() {
        let dir = tempfile::tempdir().unwrap();
        add_rule(
            dir.path(),
            "javascript",
            "escapeHtml",
            "sanitizer",
            "html_escape",
        )
        .unwrap();
        add_rule(
            dir.path(),
            "javascript",
            "escapeHtml",
            "sanitizer",
            "html_escape",
        )
        .unwrap();

        let content = fs::read_to_string(dir.path().join("nyx.local")).unwrap();
        let config: Config = toml::from_str(&content).unwrap();
        let js = config.analysis.languages.get("javascript").unwrap();
        assert_eq!(js.rules.len(), 1);
    }

    #[test]
    fn add_terminator_works() {
        let dir = tempfile::tempdir().unwrap();
        add_terminator(dir.path(), "javascript", "process.exit").unwrap();
        add_terminator(dir.path(), "javascript", "finish").unwrap();

        let content = fs::read_to_string(dir.path().join("nyx.local")).unwrap();
        let config: Config = toml::from_str(&content).unwrap();
        let js = config.analysis.languages.get("javascript").unwrap();
        assert_eq!(js.terminators, vec!["process.exit", "finish"]);
    }

    #[test]
    fn saving_server_settings_keeps_operator_config_separate_from_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nyx.local");
        let original = "[output]\nmax_low = 73 # local budget\n[profiles.review]\nmode = 'ast'\n";
        fs::write(&path, original).unwrap();
        let mut effective = read_local_config(&path).unwrap();
        effective.apply_profile("review").unwrap();
        effective
            .profiles
            .get_mut("review")
            .unwrap()
            .include_quality = Some(true);
        effective.server.triage_sync = !effective.server.triage_sync;
        save_local_config(&path, &effective).unwrap();

        let saved_text = fs::read_to_string(&path).unwrap();
        assert!(saved_text.contains("max_low = 73 # local budget"));
        assert!(!saved_text.contains("[scanner]"));
        let saved = read_local_config(&path).unwrap();
        assert_eq!(saved.profiles["review"].include_quality, Some(true));
        assert_eq!(saved.server.triage_sync, effective.server.triage_sync);
    }

    #[test]
    fn resetting_the_last_server_setting_keeps_unrelated_keys_and_deletes_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nyx.local");
        let default = Config::default();
        let original = format!(
            "[server]\ntriage_sync = {}\nport = {} # explicit port\nfuture_key = true\n\
             [profiles.retired]\nmode = 'ast'\nfuture_key = true\n",
            !default.server.triage_sync, default.server.port
        );
        fs::write(&path, original).unwrap();
        let mut effective = read_local_config(&path).unwrap();
        effective.server.triage_sync = default.server.triage_sync;
        effective.profiles.remove("retired");
        save_local_config(&path, &effective).unwrap();

        let saved_text = fs::read_to_string(&path).unwrap();
        assert!(saved_text.contains("# explicit port\nfuture_key = true"));
        assert!(!saved_text.contains("triage_sync"));
        assert!(!saved_text.contains("retired"));
        let saved = read_local_config(&path).unwrap();
        assert_eq!(saved.server.triage_sync, default.server.triage_sync);
    }

    #[test]
    fn add_rule_rejects_invalid_kind() {
        let dir = tempfile::tempdir().unwrap();
        let result = add_rule(dir.path(), "javascript", "foo", "invalid_kind", "all");
        assert!(result.is_err());
    }

    #[test]
    fn add_rule_rejects_invalid_cap() {
        let dir = tempfile::tempdir().unwrap();
        let result = add_rule(dir.path(), "javascript", "foo", "sanitizer", "invalid_cap");
        assert!(result.is_err());
    }
}
