//! A Flask view that builds its command through a project helper:
//! `cmd = build_cmd(name); subprocess.run(cmd, shell=True)`.
//!
//! * The taint finding names the route parameter as its source, not the
//!   helper the parameter is passed to.
//! * When the helper quotes its argument (`shlex.quote`), the structural
//!   `cfg-unguarded-sink` rule sees the sanitizer inside the helper, as the
//!   taint engine does, and stays quiet.  A helper that calls the sanitizer
//!   but returns the raw argument is still reported.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::AnalysisMode;

fn app(helper_body: &str) -> String {
    [
        "import html",
        "import shlex",
        "import subprocess",
        "",
        "from flask import Flask",
        "",
        "app = Flask(__name__)",
        "",
        "",
        "def build_cmd(name):",
        helper_body,
        "",
        "",
        "@app.route(\"/thumb/<name>\")",
        "def thumb(name):",
        "    if not name.endswith(\".jpg\"):",
        "        name = name + \".jpg\"",
        "    cmd = build_cmd(name)",
        "    subprocess.run(cmd, shell=True)",
        "    return \"ok\"",
        "",
    ]
    .join("\n")
}

fn scan(src: &str) -> Vec<Diag> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.py"), src).unwrap();
    scan_fixture_dir(dir.path(), AnalysisMode::Full)
}

fn ids(diags: &[Diag]) -> Vec<&str> {
    diags.iter().map(|d| d.id.as_str()).collect()
}

#[test]
fn route_parameter_flow_names_the_parameter_as_source() {
    let diags = scan(&app(
        "    safe = html.escape(name)\n    return \"convert \" + safe + \" thumb.png\"",
    ));
    let flow = diags
        .iter()
        .find(|d| d.id.starts_with("taint-unsanitised-flow"))
        .unwrap_or_else(|| panic!("taint flow expected: {:?}", ids(&diags)));
    assert!(
        flow.message
            .as_deref()
            .unwrap_or("")
            .contains("flows from name"),
        "message: {:?}",
        flow.message
    );
    let ev = flow.evidence.as_ref().expect("evidence");
    assert_eq!(ev.source.as_ref().unwrap().snippet.as_deref(), Some("name"));
    let first = ev.flow_steps.first().expect("flow steps");
    assert_eq!(first.variable.as_deref(), Some("name"));
    assert!(
        ev.flow_steps
            .iter()
            .all(|s| s.variable.as_deref() != Some("build_cmd") || s.callee.is_some()),
        "no step may present the helper's name as a variable: {:?}",
        ev.flow_steps
    );
}

#[test]
fn sanitizer_inside_helper_guards_the_sink() {
    let diags = scan(&app(
        "    safe = shlex.quote(name)\n    return \"convert \" + safe + \" thumb.png\"",
    ));
    assert!(
        !diags
            .iter()
            .any(|d| d.id.starts_with("taint-unsanitised-flow")),
        "{:?}",
        ids(&diags)
    );
    assert!(
        !diags.iter().any(|d| d.id == "cfg-unguarded-sink"),
        "helper quotes its argument: {:?}",
        ids(&diags)
    );
}

/// The same helper and sink with no request source in sight, so only the
/// structural rule speaks.
fn plain(helper_body: &str) -> String {
    [
        "import shlex",
        "import subprocess",
        "",
        "",
        "def build_cmd(name):",
        helper_body,
        "",
        "",
        "def run(name):",
        "    cmd = build_cmd(name)",
        "    subprocess.run(cmd, shell=True)",
        "",
    ]
    .join("\n")
}

#[test]
fn helper_sanitizer_guards_the_sink_without_a_source() {
    let diags = scan(&plain(
        "    safe = shlex.quote(name)\n    return \"convert \" + safe + \" thumb.png\"",
    ));
    assert!(
        !diags.iter().any(|d| d.id == "cfg-unguarded-sink"),
        "{:?}",
        ids(&diags)
    );
}

#[test]
fn helper_that_returns_its_raw_argument_is_not_a_guard() {
    let diags = scan(&plain(
        "    shlex.quote(name)\n    return \"convert \" + name + \" thumb.png\"",
    ));
    assert!(
        diags.iter().any(|d| d.id == "cfg-unguarded-sink"),
        "unquoted helper result must still be reported: {:?}",
        ids(&diags)
    );
}
