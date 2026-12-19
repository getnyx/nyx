use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::patterns::{FindingCategory, Severity};
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::{AnalysisMode, PerformanceMode};
use std::{fs, path::Path, process::Command};

const MUTABLE: &str = "github.actions.mutable_reference";
const SHELL: &str = "github.actions.untrusted_script";
const CHECKOUT: &str = "github.actions.untrusted_checkout";
const PERMISSIONS: &str = "github.actions.write_all";
const ROOT: &str = "docker.runtime.root_user";
const SECRET: &str = "docker.build.secret_variable";

const WORKFLOW: &str = r#"
name: Review
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
      - run: |
          echo "${{ github['event'].pull_request.title }}"
      - run: echo "${{ github.event.pull_request.head.sha }}"
      - run: echo "${{ contains(github.event.pull_request.title, 'release') }}"
  reusable:
    uses: sample-org/actions/.github/workflows/build.yml@main
"#;

const LOCK: &str = r#"
version: 'v0.0.3'
workflows:
  '.github/workflows/review.yaml':
    - 'actions/checkout@v4'
    - 'sample-org/actions/.github/workflows/build.yml@main'
dependencies:
  'actions/checkout@v4':
    ref: 'v4'
    commit: 'sha1-0123456789abcdef0123456789abcdef01234567'
    owner_id: 44036562
    repo_id: 197955518
  'sample-org/actions/.github/workflows/build.yml@main':
    ref: 'main'
    commit: 'sha1-0123456789abcdef0123456789abcdef01234567'
    owner_id: 44036562
    repo_id: 197955518
"#;

fn write(root: &Path, relative: &str, source: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, source).unwrap();
}

fn results(diags: &[Diag]) -> Vec<(String, usize, Severity, FindingCategory)> {
    let mut results: Vec<_> = diags
        .iter()
        .filter(|diag| diag.id.starts_with("github.actions.") || diag.id.starts_with("docker."))
        .map(|diag| (diag.id.clone(), diag.line, diag.severity, diag.category))
        .collect();
    results.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    results
}

#[test]
fn workflow_discovery_and_dependency_lock_edits_reach_a_warm_index() {
    let dir = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".github/workflows/review.yaml", WORKFLOW);
    write(root, ".github/workflows/example.txt", WORKFLOW);
    write(root, ".github/workflows/nested/ignored.yml", WORKFLOW);
    write(root, "example.yml", WORKFLOW);
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Off;

    assert!(results(&scan_no_index(root, &cfg).unwrap()).is_empty());
    cfg.advisory.infrastructure = true;
    cfg.scanner.min_severity = Severity::Medium;
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let check = || {
        let clean = results(&scan_no_index(root, &cfg).unwrap());
        for _ in 0..2 {
            let indexed =
                scan_with_index_parallel("workflow-lock", pool.clone(), &cfg, false, root).unwrap();
            assert_eq!(results(&indexed), clean);
        }
        clean
    };
    let before = check();
    assert_eq!(
        before.iter().map(|row| row.0.as_str()).collect::<Vec<_>>(),
        [MUTABLE, MUTABLE, CHECKOUT, SHELL, PERMISSIONS]
    );
    assert_eq!(before.iter().find(|row| row.0 == CHECKOUT).unwrap().1, 12);
    assert!(before.iter().all(|row| row.3 == FindingCategory::Security));
    write(root, ".github/workflows/actions.lock", LOCK);
    let covered = check();
    assert_eq!(
        covered.iter().map(|row| row.0.as_str()).collect::<Vec<_>>(),
        [MUTABLE, CHECKOUT, SHELL, PERMISSIONS]
    );
    write(
        root,
        ".github/workflows/actions.lock",
        &LOCK.replace("    repo_id: 197955518\n", ""),
    );
    assert_eq!(check(), before);
    write(
        root,
        ".github/workflows/actions.lock",
        &LOCK.replace("ref: 'v4'", "ref: 'v3'"),
    );
    assert_eq!(check(), before);
}

#[test]
fn workflow_discovery_respects_ignores_and_keeps_existing_hidden_whitelists() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        ".ignore",
        "!.tooling/\n!.tooling/Dockerfile\n.github/\n",
    );
    write(root, ".tooling/Dockerfile", "FROM alpine:3.22\nUSER 0\n");
    write(root, ".github/workflows/review.yaml", WORKFLOW);
    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    let findings = results(&scan_no_index(root, &cfg).unwrap());
    assert_eq!(
        findings
            .iter()
            .map(|row| row.0.as_str())
            .collect::<Vec<_>>(),
        [ROOT]
    );
}

#[test]
fn docker_runtime_targets_and_build_secret_advice_survive_ci_filters() {
    let dir = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let root = dir.path();
    let dockerfile = "\
ARG AWS_SECRET_ACCESS_KEY
FROM alpine:3.22 AS service
USER 0
ENV PORT=80 DB_PASSWORD=never-emit-this-value
CMD [\"echo\", \"service\"]
FROM alpine:3.22 AS default
USER 10001
CMD [\"echo\", \"default\"]
";
    write(root, "Dockerfile", dockerfile);
    write(root, "BuildContainer", dockerfile);
    let compose = "services:\n  app:\n    build:\n      context: .\n      target: service\n  worker:\n    build:\n      context: .\n      dockerfile: BuildContainer\n      target: service\n";
    write(root, "compose.yml", compose);
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Off;
    cfg.advisory.infrastructure = true;
    cfg.scanner.min_severity = Severity::Medium;
    cfg.scanner.mode = AnalysisMode::Ast;
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let check = || {
        let clean = scan_no_index(root, &cfg).unwrap();
        for _ in 0..2 {
            let indexed =
                scan_with_index_parallel("docker-target", pool.clone(), &cfg, false, root).unwrap();
            assert_eq!(results(&indexed), results(&clean));
        }
        clean
    };
    let findings = check();
    assert_eq!(findings.iter().filter(|row| row.id == ROOT).count(), 2);
    assert_eq!(findings.iter().filter(|row| row.id == SECRET).count(), 4);
    assert!(
        !serde_json::to_string(&findings)
            .unwrap()
            .contains("never-emit-this-value")
    );
    write(
        root,
        "compose.yml",
        &compose.replace("target: service", "target: default"),
    );
    assert_eq!(check().iter().filter(|row| row.id == ROOT).count(), 0);
}

#[test]
fn cli_ci_sarif_reports_docker_and_workflows_with_relative_locations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "Dockerfile", "FROM alpine:3.22\nUSER 0\n");
    write(root, ".github/workflows/review.yaml", WORKFLOW);
    let output = Command::new(env!("CARGO_BIN_EXE_nyx"))
        .arg("scan")
        .arg(root)
        .args([
            "--index",
            "off",
            "--infrastructure",
            "--profile",
            "ci",
            "--no-verify",
            "--no-performance",
            "--fail-on",
            "MEDIUM",
            "-f",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let results = report["runs"][0]["results"].as_array().unwrap();
    for (id, uri, level) in [
        (ROOT, "Dockerfile", "warning"),
        (MUTABLE, ".github/workflows/review.yaml", "warning"),
        (PERMISSIONS, ".github/workflows/review.yaml", "warning"),
        (CHECKOUT, ".github/workflows/review.yaml", "error"),
        (SHELL, ".github/workflows/review.yaml", "error"),
    ] {
        assert!(
            results.iter().any(|row| row["ruleId"] == id
                && row["level"] == level
                && row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri),
            "{id}: {results:?}"
        );
    }
}
