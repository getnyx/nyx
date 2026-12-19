#![cfg(unix)]

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::fs;
use std::path::Path;

fn nyx(home: &Path) -> Command {
    let mut command = cargo_bin_cmd!("nyx");
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env_remove("RUST_LOG");
    command
}

#[test]
fn config_show_highlights_sections_in_a_color_capture_and_keeps_plain_toml_in_a_pipe() {
    let home = tempfile::tempdir().unwrap();
    let assert = nyx(home.path())
        .args(["config", "path"])
        .assert()
        .success()
        .stderr("");
    let path = std::str::from_utf8(&assert.get_output().stdout).unwrap();
    let config_dir = Path::new(path.strip_suffix('\n').unwrap());
    assert!(config_dir.is_dir());
    fs::write(config_dir.join("nyx.local"), "[output]\nquiet = true\n").unwrap();

    for args in [&["config", "show"][..], &["config", "show", "--all"][..]] {
        let plain = nyx(home.path())
            .args(args)
            .env_remove("NO_COLOR")
            .env("CLICOLOR_FORCE", "0")
            .assert()
            .success()
            .stderr("");
        let stdout = std::str::from_utf8(&plain.get_output().stdout).unwrap();
        let config: toml::Value = toml::from_str(stdout).unwrap();
        assert_eq!(config["output"]["quiet"].as_bool(), Some(true));

        let colored = nyx(home.path())
            .args(args)
            .env_remove("NO_COLOR")
            .env("CLICOLOR_FORCE", "1")
            .assert()
            .success()
            .stderr("");
        let colored = std::str::from_utf8(&colored.get_output().stdout).unwrap();
        assert!(
            colored.contains("\x1b[36m\x1b[1m[output]\x1b[0m"),
            "{colored:?}"
        );
        assert_eq!(console::strip_ansi_codes(colored), stdout);
    }
}

#[test]
fn engine_explanation_distinguishes_on_and_off_with_color_and_text() {
    let home = tempfile::tempdir().unwrap();
    let args = ["scan", "--engine-profile", "fast", "--explain-engine"];
    let colored = nyx(home.path())
        .args(args)
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .assert()
        .success()
        .stderr("");
    let colored = std::str::from_utf8(&colored.get_output().stdout).unwrap();
    assert!(
        colored
            .lines()
            .any(|l| l.contains("AST patterns:") && l.contains("\x1b[32mon \x1b[0m"))
    );
    assert!(
        colored
            .lines()
            .any(|l| l.contains("Backwards taint:") && l.contains("\x1b[31moff\x1b[0m"))
    );

    nyx(home.path())
        .args(args)
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "0")
        .assert()
        .success()
        .stdout(console::strip_ansi_codes(colored).into_owned())
        .stderr("");
}

#[test]
fn engine_explanation_resolves_performance_flags_and_eligible_checks() {
    let home = tempfile::tempdir().unwrap();
    let explain = |args: &[&str], expected: &str| {
        let result = nyx(home.path())
            .args(["scan", "--explain-engine"])
            .args(args)
            .env("CLICOLOR_FORCE", "0")
            .assert()
            .success()
            .stderr("");
        let output = String::from_utf8(result.get_output().stdout.clone()).unwrap();
        assert!(
            output.contains(&format!("{:<24} {expected}", "Performance review:")),
            "{output}"
        );
        output
    };

    let auto = explain(&["--all", "--mode", "ast"], "auto");
    assert!(auto.contains("perf.python.blocking_sleep"));
    assert!(!auto.contains("perf.rust.redundant_buffer_clone"));
    assert!(!auto.contains("perf.python.sync_http_in_async"));
    assert!(!auto.contains("Cargo"));
    assert!(!explain(&["--profile", "ci"], "auto").contains("perf."));

    let output = nyx(home.path()).args(["config", "path"]).output().unwrap();
    assert!(output.status.success());
    let local =
        Path::new(std::str::from_utf8(&output.stdout).unwrap().trim_end()).join("nyx.local");
    fs::write(
        &local,
        "[analysis]\ndisabled_rules = [\"perf.python.blocking_sleep\"]\n",
    )
    .unwrap();
    let filtered = explain(&[], "auto");
    assert!(!filtered.contains("perf.python.blocking_sleep"));
    assert!(!filtered.contains("perf.rust.redundant_buffer_clone"));

    fs::write(&local, "[advisory]\nperformance = false\n").unwrap();
    assert!(!explain(&["--all", "--profile", "full"], "off").contains("perf."));
    assert!(explain(&["--performance"], "full").contains("Cargo"));
    assert!(explain(&["--all-domains"], "full").contains("Cargo"));

    fs::write(&local, "[advisory]\nperformance = true\n").unwrap();
    assert!(!explain(&["--no-performance"], "off").contains("Cargo"));
    let other_domains = explain(&["--no-performance", "--all-domains"], "off");
    for label in ["Database review:", "Infrastructure review:", "API review:"] {
        assert!(other_domains.contains(&format!("{label:<24} on")));
    }
    explain(&[], "full");
}

#[test]
fn conflicting_performance_flags_are_rejected_in_either_order() {
    let home = tempfile::tempdir().unwrap();
    for flags in [
        ["--performance", "--no-performance"],
        ["--no-performance", "--performance"],
    ] {
        nyx(home.path())
            .args(["scan", "--explain-engine"])
            .args(flags)
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicate::str::contains("--performance"))
            .stderr(predicate::str::contains("--no-performance"));
    }
}

#[test]
fn adaptive_summaries_are_enabled_and_cli_flags_override_config() {
    let home = tempfile::tempdir().unwrap();
    let check = |args: &[&str], expected: &str| {
        nyx(home.path())
            .args(["scan", "--explain-engine"])
            .args(args)
            .env("NO_COLOR", "1")
            .env("CLICOLOR_FORCE", "0")
            .assert()
            .success()
            .stdout(predicate::str::contains(format!(
                "{:<24} {expected}",
                "Adaptive summaries:"
            )));
    };
    for profile in ["fast", "balanced", "deep"] {
        check(&["--engine-profile", profile], "on");
    }
    check(&["--adaptive-summaries", "--no-adaptive-summaries"], "off");

    let output = nyx(home.path()).args(["config", "path"]).output().unwrap();
    assert!(output.status.success());
    let path = std::str::from_utf8(&output.stdout).unwrap();
    fs::write(
        Path::new(path.trim_end()).join("nyx.local"),
        "[analysis.engine]\nadaptive_summaries = false\n",
    )
    .unwrap();
    check(&["--engine-profile", "balanced"], "off");
    check(&["--adaptive-summaries"], "on");
}

#[test]
fn index_status_distinguishes_an_unindexed_project_from_an_invalid_path() {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join("unindexed-project");
    fs::create_dir(&project).unwrap();
    nyx(home.path())
        .args(["index", "status"])
        .arg(&project)
        .assert()
        .success()
        .stdout(predicate::str::contains("Not indexed"))
        .stderr("");

    let missing = home.path().join("nonexistent-project");
    nyx(home.path())
        .args(["index", "status"])
        .arg(missing)
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("nonexistent-project"));
}

#[test]
fn config_error_names_the_invalid_setting_without_rust_debug_output() {
    let home = tempfile::tempdir().unwrap();
    let output = nyx(home.path()).args(["config", "path"]).output().unwrap();
    assert!(output.status.success());
    let path = std::str::from_utf8(&output.stdout).unwrap();
    let config_dir = Path::new(path.trim_end());
    fs::write(config_dir.join("nyx.local"), "[server]\nport = 0\n").unwrap();

    nyx(home.path())
        .args(["config", "show"])
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "0")
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::starts_with(
            "error: config validation failed:\n  - [server.port] ",
        ));
}

#[cfg(feature = "dynamic")]
#[test]
fn feedback_reports_success_only_after_saving_the_record() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("logs/feedback.jsonl");
    let args = ["verify-feedback", "1234567890abcdef", "--right", "--upload"];

    nyx(home.path())
        .args(args)
        .env("NYX_TELEMETRY_PATH", &log)
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains(
            "Feedback saved for 1234567890abcdef",
        ))
        .stderr(predicate::str::contains("Upload is unavailable"));
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(log).unwrap()).unwrap();
    assert_eq!(record["feedback"], "right");

    nyx(home.path())
        .args(args)
        .env("NYX_TELEMETRY_PATH", home.path())
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("could not save feedback"))
        .stderr(predicate::str::contains("Feedback saved").not());
}

#[test]
fn model_gaps_rank_callers_on_fresh_and_cached_scans() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("a.py"),
        "def red(items, x):
    items.append(x)
    items[0] = x
    blend(items[0])
    blend(x)
",
    )
    .unwrap();
    fs::write(root.join("b.py"), "def blue(x):\n    blend(x)\n").unwrap();

    let scans = [
        ("full", "off"),
        ("full", "auto"),
        ("full", "auto"),
        ("cfg", "off"),
        ("taint", "rebuild"),
    ];
    for (i, (mode, index)) in scans.into_iter().enumerate() {
        let report = home.path().join(format!("models-{i}.json"));
        let assert = nyx(home.path())
            .arg("scan")
            .arg(&root)
            .args(["--mode", mode, "--index", index])
            .args(["--format", "json", "--model-gaps"])
            .arg(&report)
            .assert()
            .success();
        let output: serde_json::Value =
            serde_json::from_slice(&assert.get_output().stdout).unwrap();
        assert!(output.get("findings").is_some());
        let rows: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        assert_eq!(
            rows,
            serde_json::json!([
                {"language":"python", "callee":"blend", "callers":2, "files":2}
            ])
        );
    }
    let occupied = home.path().join("occupied.json");
    fs::write(&occupied, "keep").unwrap();
    nyx(home.path())
        .arg("scan")
        .arg(&root)
        .arg("--model-gaps")
        .arg(&occupied)
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot write"));
    assert_eq!(fs::read_to_string(occupied).unwrap(), "keep");
}

#[test]
fn model_gaps_rejects_the_baseline_output_path_before_writing() {
    let home = tempfile::tempdir().unwrap();
    let output = home.path().join("out.json");
    nyx(home.path())
        .current_dir(home.path())
        .args(["scan", ".", "--model-gaps", "out.json", "--baseline-write"])
        .arg(&output)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--model-gaps and --baseline-write",
        ));
    assert!(!output.exists());
}

#[test]
fn model_gaps_keeps_the_report_when_baseline_symlink_aliases_it() {
    let home = tempfile::tempdir().unwrap();
    let report = home.path().join("models.json");
    let baseline = home.path().join("baseline.json");
    std::os::unix::fs::symlink("models.json", &baseline).unwrap();
    check_model_gaps_output_alias(home.path(), &report, &baseline);
}

#[test]
fn model_gaps_keeps_the_report_when_baseline_parent_creation_aliases_it() {
    let home = tempfile::tempdir().unwrap();
    let report = home.path().join("models.json");
    let baseline = home.path().join("new-dir").join("..").join("models.json");
    check_model_gaps_output_alias(home.path(), &report, &baseline);
}

fn check_model_gaps_output_alias(home: &Path, report: &Path, baseline: &Path) {
    let input = home.join("a.py");
    fs::write(&input, "def one(x):\n    blend(x)\n").unwrap();
    nyx(home)
        .arg("scan")
        .arg(input)
        .args(["--index", "off", "--model-gaps"])
        .arg(report)
        .arg("--baseline-write")
        .arg(baseline)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--model-gaps and --baseline-write",
        ));
    let rows: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(
        rows,
        serde_json::json!([
            {"language":"python", "callee":"blend", "callers":1, "files":1}
        ])
    );
}

#[test]
fn model_gaps_can_write_alongside_a_separate_baseline() {
    let home = tempfile::tempdir().unwrap();
    let input = home.path().join("a.py");
    let report = home.path().join("models.json");
    let baseline = home.path().join("baseline.json");
    fs::write(&input, "def one(x): blend(x)\n").unwrap();
    fs::write(&baseline, "longer than the new contents").unwrap();
    nyx(home.path())
        .arg("scan")
        .arg(&input)
        .args(["--index", "off", "--model-gaps"])
        .arg(&report)
        .arg("--baseline-write")
        .arg(&baseline)
        .assert()
        .success();
    let rows: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(rows[0]["callee"], "blend");
    let entries: serde_json::Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    assert_eq!(entries, serde_json::json!([]));
}

#[test]
fn scan_mode_inherits_config_and_profile_until_explicitly_overridden() {
    let home = tempfile::tempdir().unwrap();
    let path = nyx(home.path())
        .args(["config", "path"])
        .output()
        .unwrap()
        .stdout;
    let dir = Path::new(std::str::from_utf8(&path).unwrap().trim());
    fs::write(
        dir.join("nyx.local"),
        "[scanner]\nmode='ast'\n[profiles.check]\nmode='full'\n",
    )
    .unwrap();
    for (args, expected) in [
        (&[][..], "off"),
        (&["--profile", "check"][..], "on"),
        (&["--profile", "check", "--mode", "ast"][..], "off"),
    ] {
        let out = nyx(home.path())
            .args(["scan", "--explain-engine"])
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout
                .lines()
                .any(|line| line.contains("CFG construction") && line.contains(expected)),
            "{stdout}"
        );
    }
}
