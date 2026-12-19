use nyx_scanner::commands::scan::Diag;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::PerformanceMode;
use std::{fs, path::Path};

const ROOT: &str = "docker.runtime.root_user";
const SECRET: &str = "docker.build.secret_variable";

fn scan(files: &[(&str, &str)]) -> Vec<Diag> {
    let fixture = tempfile::tempdir().unwrap();
    for (name, source) in files {
        let path = fixture.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let mut config = Config::default();
    config.advisory.infrastructure = true;
    config.advisory.performance = PerformanceMode::Off;
    scan_no_index(fixture.path(), &config).unwrap()
}

fn roots(findings: &[Diag], name: &str) -> Vec<usize> {
    findings
        .iter()
        .filter(|finding| finding.id == ROOT && Path::new(&finding.path).ends_with(name))
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn canonical_compose_files_apply_reset_to_the_custom_dockerfile_target() {
    let findings = scan(&[
        (
            "compose.yaml",
            "services: {app: {build: {dockerfile: BuildContainer, target: unprivileged}}}",
        ),
        (
            "compose.override.yml",
            "services: {app: {build: {target: !reset null}}}",
        ),
        ("compose.yml", "services: {other: {image: alpine}}"),
        (
            "compose.override.yaml",
            "services: {app: {build: {target: unprivileged}}}",
        ),
        (
            "BuildContainer",
            "FROM alpine AS unprivileged\nUSER 10001\nFROM alpine\nUSER 0\n",
        ),
    ]);
    assert_eq!(roots(&findings, "BuildContainer"), [4]);
}

#[test]
fn compose_include_layers_replace_the_build_mapping_before_selecting_the_dockerfile() {
    let findings = scan(&[
        (
            "deploy/compose.yaml",
            "include: [{path: [base.yaml, replace.yaml, last.yaml], project_directory: ../release}]",
        ),
        (
            "deploy/base.yaml",
            "services: {app: {build: {context: ./other, dockerfile: Builder, target: unprivileged}}}",
        ),
        (
            "deploy/replace.yaml",
            "services: {app: {build: !override {dockerfile: Builder}}}",
        ),
        (
            "deploy/last.yaml",
            "services: {app: {platform: linux/amd64}}",
        ),
        (
            "release/Builder",
            "FROM alpine AS unprivileged\nUSER 10001\nFROM alpine\nUSER 0\n",
        ),
        ("release/other/Builder", "FROM alpine\nUSER 0\n"),
    ]);
    assert_eq!(roots(&findings, "release/Builder"), [4]);
    assert!(roots(&findings, "release/other/Builder").is_empty());
}

#[test]
fn compose_interpolation_defaults_find_local_targets_without_proving_wasi_only() {
    let findings = scan(&[
        (
            "compose.yaml",
            "services:\n  app:\n    platform: ${PLATFORM:-wasi/wasm}\n    build:\n      context: ${CONTEXT:-./local}\n      dockerfile: ${FILE-Builder}\n      target: ${BUILD_TARGET:-${FALLBACK_TARGET:-as-root}}\n",
        ),
        (
            "local/Builder",
            "FROM alpine AS as-root\nUSER 0\nFROM alpine\nUSER 10001\n",
        ),
    ]);
    assert_eq!(roots(&findings, "local/Builder"), [2]);
}

#[test]
fn a_literal_environment_user_follows_inheritance_and_respects_resets() {
    let findings = scan(&[
        (
            "app.Dockerfile",
            "FROM alpine AS parent\nENV RUNTIME_UID=0\nFROM parent\nUSER ${RUNTIME_UID}:0\n",
        ),
        (
            "reset.Dockerfile",
            "# syntax=docker/dockerfile:1-labs\nFROM alpine AS parent\nENV RUNTIME_UID=10001\nFROM --reset=env parent\nENV RUNTIME_UID=0\nUSER \"$RUNTIME_UID\"\n",
        ),
        (
            "unknown.Dockerfile",
            "# syntax=docker/dockerfile:1-labs\nFROM alpine AS parent\nENV RUNTIME_UID=0\nFROM --reset=env parent\nARG RUNTIME_UID=10001\nUSER $RUNTIME_UID\n",
        ),
    ]);
    assert_eq!(roots(&findings, "app.Dockerfile"), [4]);
    assert_eq!(roots(&findings, "reset.Dockerfile"), [6]);
    assert!(roots(&findings, "unknown.Dockerfile").is_empty());
}

#[test]
fn secret_declarations_in_one_stage_have_distinct_finding_ids() {
    let findings = scan(&[(
        "Dockerfile",
        "FROM alpine\nARG API_TOKEN=first-sensitive-value\nARG API_TOKEN=second-sensitive-value\n",
    )]);
    let secrets: Vec<_> = findings
        .iter()
        .filter(|finding| finding.id == SECRET)
        .collect();
    assert_eq!(secrets.len(), 2);
    assert_eq!(
        secrets
            .iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [2, 3]
    );
    assert_ne!(secrets[0].finding_id, secrets[1].finding_id);
    assert!(
        !serde_json::to_string(&secrets)
            .unwrap()
            .contains("-sensitive-value")
    );
}

#[test]
fn standalone_compose_files_can_select_a_root_running_named_target() {
    let findings = scan(&[
        (
            "deploy.yml",
            "services: {app: {build: {context: ., dockerfile: BuildContainer, target: deployed}}}",
        ),
        (
            "BuildContainer",
            "FROM alpine AS deployed\nUSER 0\nFROM alpine\nUSER 10001\n",
        ),
    ]);
    assert_eq!(roots(&findings, "BuildContainer"), [2]);
}
