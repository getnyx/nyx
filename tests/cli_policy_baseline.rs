use nyx_scanner::commands::scan::Diag;
use nyx_scanner::server::models::compute_portable_fingerprint;
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command};

const ROOT: &str = "docker.runtime.root_user";
const UNWRAP: &str = "rs.quality.unwrap";

struct Project {
    home: tempfile::TempDir,
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().canonicalize().unwrap().join("project");
        fs::create_dir(&root).unwrap();
        Self { home, root }
    }

    fn write(&self, path: &str, source: &str) {
        let file = self.root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, source).unwrap();
    }

    fn scan(&self, args: &[&str], exit: i32) -> Value {
        let home = self.home.path();
        let output = Command::new(env!("CARGO_BIN_EXE_nyx"))
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--index",
                "off",
                "--no-verify",
                "--no-performance",
                "--trust-project-config",
                "--format",
                "json",
            ])
            .arg(&self.root)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

#[test]
fn report_limits_and_showing_suppressed_findings_do_not_change_baselines_or_fail_on() {
    let app = Project::new();
    for name in ["Dockerfile.a", "Dockerfile.b", "Dockerfile.c"] {
        app.write(name, "FROM scratch\nUSER 0\n");
    }
    // The limit keeps a and b. c is past it, as in 0.9.0.
    app.write(
        "nyx.toml",
        &format!(
            "[output]\nmax_results = 2\nmax_low = 0\n[policy.severity]\n\"{ROOT}\" = 'High'\n\
            [[policy.overrides]]\npaths = ['Dockerfile.a']\nseverity = {{ \"{ROOT}\" = 'Low' }}\n"
        ),
    );
    app.write(
        ".nyx/triage.json",
        &json!({"suppression_rules": [{"by": "file", "value": "Dockerfile.b"}]}).to_string(),
    );

    // Only c is an active HIGH finding, and the limit hides it.
    app.scan(
        &[
            "--infrastructure",
            "--show-suppressed",
            "--no-rank",
            "--fail-on",
            "HIGH",
        ],
        1,
    );
    let baseline = app.home.path().join("baseline.json");
    let path = baseline.to_str().unwrap();
    let first = app.scan(
        &[
            "--infrastructure",
            "--all",
            "--no-rank",
            "--fail-on",
            "HIGH",
            "--baseline-write",
            path,
        ],
        1,
    );
    let shown = first["findings"].as_array().unwrap();
    assert_eq!(shown.len(), 1, "{first}");
    assert!(shown[0]["path"].as_str().unwrap().ends_with("Dockerfile.a"));
    let baseline_json: Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    let baseline_entries = baseline_json.as_array().unwrap();
    assert_eq!(baseline_entries.len(), 1, "{baseline_json}");
    assert!(
        baseline_entries[0]["path"]
            .as_str()
            .unwrap()
            .ends_with("Dockerfile.a")
    );

    let reviewed = app.scan(
        &[
            "--infrastructure",
            "--all",
            "--show-suppressed",
            "--no-rank",
            "--fail-on",
            "HIGH",
            "--baseline",
            path,
        ],
        1,
    );
    let shown = reviewed["findings"].as_array().unwrap();
    assert_eq!(shown.len(), 2, "{reviewed}");
    assert_eq!(shown[1]["triage_state"], "suppressed");
    let entries = reviewed["verdict_diff"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{reviewed}");
    assert_eq!(entries[0]["transition"], "Unchanged");

    let filtered = app.scan(
        &[
            "--infrastructure",
            "--severity",
            "MEDIUM",
            "--fail-on",
            "HIGH",
        ],
        0,
    );
    assert_eq!(filtered["findings"], json!([]));
}

/// v0.9.0 wrote baselines after report limits, so one of its baselines holds
/// only the findings that were shown. Hidden findings are not new.
#[test]
fn a_baseline_written_under_report_limits_reports_nothing_new() {
    let app = Project::new();
    for name in ["a.rs", "b.rs", "c.rs"] {
        app.write(
            name,
            "pub fn value(padding: Option<usize>) -> usize { padding.unwrap() }\n",
        );
    }
    app.write("nyx.toml", "[output]\nmax_low = 1\n");
    let shown = app.scan(&["--include-quality", "--no-rank"], 0);
    assert_eq!(shown["findings"].as_array().unwrap().len(), 1, "{shown}");
    let baseline = app.home.path().join("baseline.json");
    fs::write(&baseline, shown["findings"].to_string()).unwrap();

    let report = app.scan(
        &[
            "--include-quality",
            "--no-rank",
            "--baseline",
            baseline.to_str().unwrap(),
        ],
        0,
    );
    let entries = report["verdict_diff"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{report}");
    assert_eq!(entries[0]["transition"], "Unchanged");
}

#[test]
fn named_stages_inheriting_the_same_user_have_distinct_baseline_identities() {
    let app = Project::new();
    let docker = "FROM scratch AS base\nUSER 0\nFROM base AS first\nFROM base AS second\n\
                  FROM scratch AS default\nUSER 10001\n";
    let compose = "services:
  one:
    build: {context: ., target: first}
  two:
    build: {context: ., target: second}
";
    app.write("Dockerfile", docker);
    app.write("compose.yml", compose);
    let baseline = app.home.path().join("baseline.json");
    let path = baseline.to_str().unwrap();
    let first = app.scan(&["--infrastructure", "--baseline-write", path], 0);
    let sites = first["findings"].as_array().unwrap();
    assert_eq!(sites.len(), 2, "{first}");
    assert!(sites.iter().all(|d| d["id"] == ROOT && d["line"] == 2));
    assert_ne!(sites[0]["stable_hash"], sites[1]["stable_hash"]);
    let kept = sites
        .iter()
        .find(|d| d["finding_id"] == "stage/named/first")
        .unwrap();
    let removed = sites
        .iter()
        .find(|d| d["finding_id"] == "stage/named/second")
        .unwrap();

    app.write("Dockerfile", &format!("# Relocated source\n{docker}"));
    app.write(
        "compose.yml",
        &compose.replace("target: second", "target: default"),
    );
    let report = app.scan(&["--infrastructure", "--baseline", path], 0);
    let entries = report["verdict_diff"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{report}");
    assert_eq!(entries[0]["transition"], "Resolved");
    assert_eq!(entries[0]["stable_hash"], removed["stable_hash"]);
    assert_eq!(entries[1]["transition"], "Unchanged");
    assert_eq!(entries[1]["stable_hash"], kept["stable_hash"]);
    assert_eq!(entries[1]["line"], 3);
}

#[test]
fn legacy_triage_uses_the_first_matching_suppression_rule_without_advisories() {
    let app = Project::new();
    app.write(
        "lib.rs",
        "pub fn value(padding: Option<usize>) -> usize { padding.unwrap() }\n",
    );
    let initial = app.scan(&["--include-quality"], 0);
    let diag: Diag = serde_json::from_value(initial["findings"][0].clone()).unwrap();
    assert_eq!(diag.id, UNWRAP);
    let fingerprint = compute_portable_fingerprint(&diag, &app.root);
    app.write(
        ".nyx/triage.json",
        &json!({"suppression_rules": [
            {"by": "file", "value": "lib.rs", "state": "investigating", "note": "earlier rule"},
            {"by": "fingerprint", "value": fingerprint, "state": "suppressed"}
        ]})
        .to_string(),
    );

    let report = app.scan(&["--include-quality", "--fail-on", "LOW"], 1);
    assert_eq!(report["findings"][0]["triage_state"], "investigating");
    assert_eq!(report["findings"][0]["triage_note"], "earlier rule");
}
