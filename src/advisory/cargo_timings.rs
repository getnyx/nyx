//! Measured compilation work from a saved `cargo build --timings` report.

use super::{diagnostic, json_location::JsonLocations};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

const INVALID: &str = "perf.cargo.timings.invalid_artifact";
const DUPLICATE: &str = "perf.cargo.timings.duplicate_dependency_compile_time";
const VARIANTS: &str = "perf.cargo.timings.feature_variant_compile_time";
const BUILD_SCRIPT: &str = "perf.cargo.timings.build_script_time";
const REPORT_FORMAT: &str = "Expected a complete HTML report saved by cargo build --timings.";
const MAX_REPORT_BYTES: usize = 32 * 1024 * 1024;
const MIN_BUILD_SCRIPT_SECONDS: f64 = 1.0;
// Cargo rounds unit starts and durations to hundredths and its summary to tenths.
const ROUNDING_SECONDS: f64 = 0.061;

struct Summary<'a> {
    roots: BTreeSet<(&'a str, &'a str)>,
    profile: &'a str,
    fresh: usize,
    dirty: usize,
    wall_seconds: f64,
}

impl<'a> Summary<'a> {
    fn parse(html: &'a str) -> Result<Self, &'static str> {
        if !html.contains("<title>Cargo Build Timings — ") {
            return Err(REPORT_FORMAT);
        }
        let (table, _) = html
            .split_once(r#"<table class="my-table summary-table">"#)
            .and_then(|(_, tail)| tail.split_once("</table>"))
            .ok_or(REPORT_FORMAT)?;
        if table.contains("Error:</td>") {
            return Err("The Cargo timing report is from a failed build.");
        }
        let cell = |heading| -> Result<&str, &'static str> {
            let (_, tail) = table.split_once(heading).ok_or(REPORT_FORMAT)?;
            let (value, remaining) = tail.split_once("</td>").ok_or(REPORT_FORMAT)?;
            let value = value.trim();
            if remaining.contains(heading) || value.is_empty() {
                return Err(REPORT_FORMAT);
            }
            Ok(value)
        };
        let roots = cell("<td>Targets:</td><td>")?
            .split("<br>")
            .map(|target| {
                let (identity, _) = target.split_once(" (")?;
                let (name, version) = identity.split_once(' ')?;
                (valid_label(name, "_-") && valid_version(version)).then_some((name, version))
            })
            .collect::<Option<BTreeSet<_>>>()
            .ok_or(REPORT_FORMAT)?;
        let profile = cell("<td>Profile:</td><td>")?;
        let fresh = cell("<td>Fresh units:</td><td>")?
            .parse::<usize>()
            .map_err(|_| REPORT_FORMAT)?;
        let dirty = cell("<td>Dirty units:</td><td>")?
            .parse::<usize>()
            .map_err(|_| REPORT_FORMAT)?;
        let wall_seconds = cell("<td>Total time:</td><td>")?
            .split_ascii_whitespace()
            .next()
            .and_then(|part| part.strip_suffix('s'))
            .and_then(|part| part.parse().ok())
            .filter(|&value| valid_time(value) && value <= f64::from(u32::MAX))
            .ok_or(REPORT_FORMAT)?;
        if !valid_label(profile, "_-") || fresh.checked_add(dirty).is_none() {
            return Err(REPORT_FORMAT);
        }
        Ok(Self {
            roots,
            profile,
            fresh,
            dirty,
            wall_seconds,
        })
    }

    fn add_evidence(&self, finding: &mut Diag) {
        finding.labels.extend([
            ("Cargo profile".into(), self.profile.into()),
            (
                "Report elapsed time".into(),
                format!("{:.1} s", self.wall_seconds),
            ),
            (
                "Cargo unit counts".into(),
                format!("{} fresh, {} dirty", self.fresh, self.dirty),
            ),
        ]);
    }
}

#[derive(Deserialize)]
struct Unit {
    i: u32,
    name: String,
    version: String,
    mode: String,
    target: String,
    features: Option<Vec<String>>,
    start: f64,
    duration: f64,
}

impl Unit {
    fn is_library_build(&self) -> bool {
        matches!(self.mode.as_str(), "todo" | "build") && self.target.is_empty()
    }

    fn script_phase(&self) -> Option<usize> {
        match (self.mode.as_str(), self.target.trim()) {
            ("todo" | "build", "build-script") => Some(0),
            ("run-custom-build", "build-script (run)") => Some(1),
            _ => None,
        }
    }
}

struct ObservedUnit<'a> {
    raw: &'a RawValue,
    unit: Unit,
}

fn valid_label(text: &str, punctuation: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || punctuation.contains(c)
                || (!c.is_ascii() && !c.is_control() && !c.is_whitespace())
        })
}

fn valid_version(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let numbers = core.split('.');
    numbers.clone().count() == 3
        && numbers
            .into_iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
}

fn valid_time(seconds: f64) -> bool {
    seconds.is_finite() && seconds >= 0.0
}

fn read_units<'a>(
    script: &'a str,
    summary: &Summary<'_>,
) -> Result<Vec<ObservedUnit<'a>>, &'static str> {
    let (plot_seconds, remaining) = script
        .trim_start()
        .strip_prefix("DURATION = ")
        .and_then(|rest| rest.split_once(';'))
        .ok_or(REPORT_FORMAT)?;
    plot_seconds.parse::<u32>().map_err(|_| REPORT_FORMAT)?;
    let payload = remaining
        .trim_start()
        .strip_prefix("const UNIT_DATA = ")
        .ok_or(REPORT_FORMAT)?;
    let mut json = serde_json::Deserializer::from_str(payload).into_iter::<Vec<&RawValue>>();
    let rows = json
        .next()
        .and_then(Result::ok)
        .ok_or("Cargo's embedded timing data is not a JSON array.")?;
    let after = payload[json.byte_offset()..]
        .strip_prefix(';')
        .ok_or(REPORT_FORMAT)?;
    if !after.trim_start().starts_with("const CONCURRENCY_DATA = ") {
        return Err(REPORT_FORMAT);
    }
    // Older Cargo reports list dirty units only. Current reports also list fresh units
    // as zero-duration placeholders. Sub-centisecond work can round to zero in either.
    if rows.len() != summary.dirty && rows.len() != summary.dirty + summary.fresh {
        return Err("Cargo's timing records do not match the unit counts in the report.");
    }
    let mut seen = HashSet::with_capacity(rows.len());
    let mut observed = Vec::new();
    for raw in rows {
        let mut unit: Unit = serde_json::from_str(raw.get())
            .map_err(|_| "A Cargo timing record has a missing or invalid field.")?;
        if !seen.insert(unit.i)
            || !valid_label(&unit.name, "_-")
            || !valid_version(&unit.version)
            || unit.mode.is_empty()
            || !valid_time(unit.start)
            || !valid_time(unit.duration)
            || unit.start + unit.duration > summary.wall_seconds + ROUNDING_SECONDS
        {
            return Err("A Cargo timing record has an invalid identity or interval.");
        }
        if unit.duration > 0.0 {
            if let Some(features) = &mut unit.features {
                if features.iter().any(|feature| !valid_label(feature, "_-.+")) {
                    return Err("A Cargo timing record has an invalid feature name.");
                }
                features.sort_unstable();
                features.dedup();
            }
            observed.push(ObservedUnit { raw, unit });
        }
    }
    if observed.len() > summary.dirty {
        return Err("More timed units are present than Cargo marked dirty.");
    }
    Ok(observed)
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    match review(path, bytes) {
        Ok(findings) => findings,
        Err(message) => vec![diagnostic(path, 1, 1, INVALID, Confidence::High, message)],
    }
}

fn review(path: &Path, bytes: &[u8]) -> Result<Vec<Diag>, &'static str> {
    if bytes.len() > MAX_REPORT_BYTES {
        return Err("The Cargo timing report exceeds 32 MiB.");
    }
    let html = std::str::from_utf8(bytes)
        .ok()
        .and_then(|html| html.trim().strip_prefix("<html>"))
        .and_then(|html| html.strip_suffix("</html>"))
        .ok_or(REPORT_FORMAT)?;
    let (before, script) = html.split_once("<script>").ok_or(REPORT_FORMAT)?;
    let (script, _) = script.split_once("</script>").ok_or(REPORT_FORMAT)?;
    let summary = Summary::parse(before)?;
    let units = read_units(script, &summary)?;
    if units.is_empty() {
        return Ok(Vec::new());
    }

    let locations = JsonLocations::new(bytes);
    let mut libraries = BTreeMap::<&str, BTreeMap<&str, Vec<&ObservedUnit<'_>>>>::new();
    let mut scripts = BTreeMap::<(&str, &str), Vec<(&ObservedUnit<'_>, usize)>>::new();
    for row in &units {
        let name = row.unit.name.as_str();
        let version = row.unit.version.as_str();
        if let Some(phase) = row.unit.script_phase() {
            scripts
                .entry((name, version))
                .or_default()
                .push((row, phase));
        } else if row.unit.is_library_build() && !summary.roots.contains(&(name, version)) {
            libraries
                .entry(name)
                .or_default()
                .entry(version)
                .or_default()
                .push(row);
        }
    }

    let mut findings = Vec::new();
    for (name, versions) in libraries {
        if versions.len() > 1 {
            let rows: Vec<_> = versions.values().flatten().copied().collect();
            let seconds = total_duration(&rows);
            let mut finding = measured_finding(
                path,
                &locations,
                &summary,
                &rows,
                DUPLICATE,
                format!(
                    "Cargo timed {} dependency compilation units across {} versions of {name}, totaling {seconds:.2} s of unit time.",
                    rows.len(),
                    versions.len(),
                ),
            );
            for (version, rows) in &versions {
                let unit_label = if rows.len() == 1 { "unit" } else { "units" };
                finding.labels.push((
                    format!("{name}@{version}"),
                    format!(
                        "{:.2} s across {} {unit_label}",
                        total_duration(rows),
                        rows.len()
                    ),
                ));
            }
            findings.push(finding);
        }
        for (version, rows) in versions {
            let variants = rows
                .iter()
                .copied()
                .filter_map(|row| row.unit.features.as_deref());
            let distinct = variants.collect::<BTreeSet<_>>();
            if distinct.len() < 2 {
                continue;
            }
            let measured: Vec<_> = rows
                .into_iter()
                .filter(|row| row.unit.features.is_some())
                .collect();
            let seconds = total_duration(&measured);
            let mut finding = measured_finding(
                path,
                &locations,
                &summary,
                &measured,
                VARIANTS,
                format!(
                    "Cargo timed {} dependency compilation units labeled {name}@{version} with {} distinct feature sets, totaling {seconds:.2} s of unit time.",
                    measured.len(),
                    distinct.len(),
                ),
            );
            for row in measured {
                let features = row.unit.features.as_deref().unwrap_or_default();
                let features = if features.is_empty() {
                    "none".into()
                } else {
                    features.join(", ")
                };
                finding.labels.push((
                    format!("Unit {} features", row.unit.i),
                    format!("{features} ({:.2} s)", row.unit.duration),
                ));
            }
            findings.push(finding);
        }
    }

    for ((name, version), units) in scripts {
        let mut phase_times = [0.0, 0.0];
        for (row, phase) in &units {
            phase_times[*phase] += row.unit.duration;
        }
        let seconds: f64 = phase_times.iter().sum();
        if seconds < MIN_BUILD_SCRIPT_SECONDS {
            continue;
        }
        let rows: Vec<_> = units.into_iter().map(|(row, _)| row).collect();
        let mut finding = measured_finding(
            path,
            &locations,
            &summary,
            &rows,
            BUILD_SCRIPT,
            format!("Cargo timed {seconds:.2} s of build script unit time for {name}@{version}."),
        );
        for (label, seconds) in ["Build script compilation", "Build script execution"]
            .into_iter()
            .zip(phase_times)
            .filter(|(_, seconds)| *seconds > 0.0)
        {
            finding
                .labels
                .push((label.into(), format!("{seconds:.2} s")));
        }
        findings.push(finding);
    }
    findings.sort_unstable_by(|a, b| (a.line, a.col, &a.id).cmp(&(b.line, b.col, &b.id)));
    Ok(findings)
}

fn total_duration(rows: &[&ObservedUnit<'_>]) -> f64 {
    rows.iter().map(|row| row.unit.duration).sum()
}

fn measured_finding(
    path: &Path,
    locations: &JsonLocations<'_>,
    summary: &Summary<'_>,
    rows: &[&ObservedUnit<'_>],
    rule: &str,
    message: String,
) -> Diag {
    let (line, col) = rows
        .iter()
        .map(|row| locations.position(row.raw.get()))
        .min()
        .unwrap_or((1, 1));
    let mut finding = diagnostic(path, line, col, rule, Confidence::High, message);
    summary.add_evidence(&mut finding);
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn library(i: u32, name: &str, version: &str, seconds: f64, features: &[&str]) -> Value {
        json!({
            "i": i,
            "name": name,
            "version": version,
            "mode": "todo",
            "target": "",
            "features": features,
            "start": 0.0,
            "duration": seconds,
        })
    }

    fn report(rows: &[Value], fresh: usize, dirty: usize, seconds: f64) -> String {
        let rows = serde_json::to_string_pretty(rows).unwrap();
        format!(
            r#"<html>
<head><title>Cargo Build Timings — app 0.1.0</title></head>
<body>
<table class="my-table summary-table">
<tr><td>Targets:</td><td>app 0.1.0 (lib, bin "app")</td></tr>
<tr><td>Profile:</td><td>dev</td></tr>
<tr><td>Fresh units:</td><td>{fresh}</td></tr>
<tr><td>Dirty units:</td><td>{dirty}</td></tr>
<tr><td>Total time:</td><td>{seconds:.1}s</td></tr>
</table>
<script>
DURATION = {};
const UNIT_DATA = {rows};
const CONCURRENCY_DATA = [];
</script>
</body>
</html>"#,
            seconds.ceil(),
        )
    }

    fn findings(html: &str) -> Vec<Diag> {
        scan(Path::new("test.cargo-timings.html"), html.as_bytes())
    }

    #[test]
    fn measures_compilation_for_duplicate_versions_and_feature_variants() {
        let rows = [
            library(2, "dep", "1.0.0", 2.0, &["default"]),
            library(1, "dep", "1.0.0", 1.5, &["default", "serde"]),
            library(0, "dep", "2.0.0", 4.0, &[]),
            library(3, "app", "0.1.0", 0.5, &[]),
        ];
        let html = report(&rows, 0, 4, 4.0);
        let findings = findings(&html);
        assert_eq!(findings.len(), 2);
        let duplicate = &findings[0];
        assert_eq!(duplicate.id, DUPLICATE);
        assert!(duplicate.line > 10);
        assert!(
            duplicate
                .message
                .as_ref()
                .unwrap()
                .contains("7.50 s of unit time")
        );
        assert!(
            duplicate
                .labels
                .contains(&("Report elapsed time".into(), "4.0 s".into()))
        );
        let variants = &findings[1];
        assert_eq!(variants.id, VARIANTS);
        assert!(
            variants
                .message
                .as_ref()
                .unwrap()
                .contains("3.50 s of unit time")
        );
        assert!(
            variants
                .labels
                .contains(&("Unit 1 features".into(), "default, serde (1.50 s)".into()))
        );
    }

    #[test]
    fn reports_build_script_compilation_and_execution_separately() {
        let mut compile = library(0, "app", "0.1.0", 0.4, &[]);
        compile["target"] = json!(" build-script");
        let mut run = library(1, "app", "0.1.0", 1.0, &[]);
        run["target"] = json!(" build-script (run)");
        run["mode"] = json!("run-custom-build");
        run["start"] = json!(0.4);
        let findings = findings(&report(&[compile, run], 0, 2, 1.4));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, BUILD_SCRIPT);
        assert!(
            findings[0]
                .labels
                .contains(&("Build script compilation".into(), "0.40 s".into()))
        );
        assert!(
            findings[0]
                .labels
                .contains(&("Build script execution".into(), "1.00 s".into()))
        );
    }

    #[test]
    fn ignores_fresh_units_root_units_and_non_build_targets() {
        let mut check = library(4, "dep", "3.0.0", 2.0, &[]);
        check["target"] = json!(" (check)");
        let mut bin = library(5, "dep", "4.0.0", 2.0, &[]);
        bin["target"] = json!(" example \"foo\"");
        let rows = [
            library(0, "dep", "1.0.0", 0.0, &["fresh"]),
            library(1, "dep", "2.0.0", 1.0, &["b", "a"]),
            library(2, "dep", "2.0.0", 1.0, &["a", "b"]),
            library(3, "app", "0.1.0", 1.0, &[]),
            check,
            bin,
            library(6, "app", "0.2.0", 1.0, &[]),
        ];
        let html = report(&rows, 1, 6, 2.0);
        assert!(findings(&html).is_empty());
        assert!(findings(&report(&rows[..1], 1, 0, 0.0)).is_empty());
        assert!(findings(&report(&[], 1, 0, 0.0)).is_empty());
    }

    #[test]
    fn legacy_reports_can_observe_versions_without_feature_sets() {
        let mut one = library(0, "dep", "1.0.0", 1.0, &[]);
        one.as_object_mut().unwrap().remove("features");
        let two = library(1, "dep", "2.0.0", 2.0, &[]);
        let findings = findings(&report(&[one, two], 3, 2, 2.0));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, DUPLICATE);
    }

    #[test]
    fn rejects_failed_inconsistent_or_executable_payloads() {
        let row = library(0, "dep", "1.0.0", 1.5, &[]);
        let valid = report(std::slice::from_ref(&row), 0, 1, 2.0);
        let invalid = [
            valid.replace(
                "</table>",
                r#"<tr><td class="error-text">Error:</td><td>failed</td></tr></table>"#,
            ),
            valid.replace("const UNIT_DATA = [", "const UNIT_DATA = doSomething(["),
            valid.replace(
                "];\nconst CONCURRENCY_DATA",
                "].filter(Boolean);\nconst CONCURRENCY_DATA",
            ),
            valid.replace("\"duration\": 1.5", "\"duration\": 1e999"),
            valid.replace("\"duration\": 1.5", "\"duration\": -1"),
            valid.replace("\"duration\": 1.5", "\"duration\": 2.1"),
            valid.replace("\"duration\": 1.5", "\"duration\": \"1500ms\""),
            report(std::slice::from_ref(&row), 1, 0, 2.0),
            report(&[row.clone(), row], 0, 2, 2.0),
        ];
        for html in invalid {
            let findings = findings(&html);
            assert_eq!(findings.len(), 1, "{html}");
            assert_eq!(findings[0].id, INVALID, "{html}");
        }
    }
}
