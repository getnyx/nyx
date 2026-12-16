#![cfg(unix)]

use assert_cmd::{Command, cargo::cargo_bin_cmd};
use predicates::str::contains;
use std::{fs, path::Path};

fn nyx(home: &Path) -> Command {
    let mut cmd = cargo_bin_cmd!("nyx");
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG");
    cmd
}

fn explain(home: &Path, root: &Path, args: &[&str]) -> (String, toml::Table) {
    let output = nyx(home)
        .arg("scan")
        .arg(root)
        .arg("--explain-config")
        .args(args)
        .assert()
        .success()
        .stderr("");
    let text = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let config = toml::from_str(&text).unwrap();
    (text, config)
}

#[test]
fn precedence_and_sparse_inheritance() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let root = h.join("project");
    fs::create_dir(&root).unwrap();
    let path = nyx(h).args(["config", "path"]).assert().success();
    let dir = Path::new(
        std::str::from_utf8(&path.get_output().stdout)
            .unwrap()
            .trim(),
    );
    let local =
        "[output]\nmax_low=49\nmax_low_per_file=9\n[scanner]\nexcluded_extensions=['local']\n";
    fs::write(dir.join("nyx.local"), local).unwrap();
    fs::write(
        root.join("common.toml"),
        r#"
        [scanner]
        mode = "ast"
        excluded_extensions = ["other"]
        [profiles.team]
        mode = "cfg"
        [output]
        max_low = 40
        max_low_per_rule = 14
        [policy.severity]
        example = "High"
    "#,
    )
    .unwrap();
    fs::write(
        root.join("left.toml"),
        "extends=['common.toml']\n[output]\nmax_low=41",
    )
    .unwrap();
    fs::write(
        root.join("right.toml"),
        "extends=['common.toml']\n[output]\nrollup_examples=7",
    )
    .unwrap();
    fs::write(
        root.join("nyx.toml"),
        r#"
        extends = ["left.toml","right.toml"]
        [scanner]
        excluded_extensions = ["local","custom"]
        [profiles.team]
        default_format = "json"
        [output]
        max_low_per_rule = 8
        [analysis.engine]
        parse_timeout_ms = 450
        max_worklist_iterations = 123
        [policy.severity]
        example = "Medium"
    "#,
    )
    .unwrap();
    nyx(h)
        .args(["config", "check"])
        .arg(&root)
        .assert()
        .success()
        .stdout(contains("Configuration valid"));
    let (text, cfg) = explain(h, &root, &["--trust-project-config"]);
    assert_eq!(text.matches("common.toml").count(), 1);
    assert!(text.find("left.toml").unwrap() < text.find("right.toml").unwrap());
    assert_eq!(cfg["scanner"]["mode"].as_str(), Some("ast"));
    let excluded = cfg["scanner"]["excluded_extensions"].as_array().unwrap();
    for ext in ["local", "custom", "other"] {
        assert_eq!(
            excluded.iter().filter(|v| v.as_str() == Some(ext)).count(),
            1
        );
    }
    let output = &cfg["output"];
    for (field, value) in [
        ("max_low", 41),
        ("max_low_per_file", 9),
        ("max_low_per_rule", 8),
        ("rollup_examples", 7),
    ] {
        assert_eq!(output[field].as_integer(), Some(value));
    }
    assert_eq!(
        cfg["analysis"]["engine"]["max_worklist_iterations"].as_integer(),
        Some(123)
    );
    assert_eq!(
        cfg["policy"]["severity"]["example"].as_str(),
        Some("Medium")
    );
    let (_, cfg) = explain(h, &root, &["--trust-project-config", "--profile", "team"]);
    assert_eq!(cfg["scanner"]["mode"].as_str(), Some("cfg"));
    assert_eq!(cfg["output"]["default_format"].as_str(), Some("json"));
    let (_, cfg) = explain(
        h,
        &root,
        &[
            "--trust-project-config",
            "--profile",
            "team",
            "--mode",
            "full",
            "--max-low",
            "20",
            "--max-low-per-rule",
            "10",
            "--rollup-examples",
            "5",
            "--max-low-per-file",
            "1",
            "--format",
            "console",
        ],
    );
    assert_eq!(cfg["scanner"]["mode"].as_str(), Some("full"));
    assert_eq!(cfg["output"]["default_format"].as_str(), Some("console"));
    for (field, value) in [
        ("max_low", 20),
        ("max_low_per_file", 1),
        ("max_low_per_rule", 10),
        ("rollup_examples", 5),
    ] {
        assert_eq!(cfg["output"][field].as_integer(), Some(value));
    }
    let (text, cfg) = explain(h, &root, &[]);
    assert!(!text.contains("nyx.toml"));
    assert_eq!(cfg["output"]["max_low"].as_integer(), Some(49));
    assert!(cfg.get("policy").is_none());
    assert_eq!(fs::read_to_string(dir.join("nyx.local")).unwrap(), local);
}

#[test]
fn rejects_unknown_unsafe_and_malformed_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    let file = root.join("nyx.toml");
    let fp = "b".repeat(64);
    fs::write(tmp.path().join("outside.toml"), "").unwrap();
    fs::write(root.join("cycle.toml"), "extends=['nyx.toml']").unwrap();
    std::os::unix::fs::symlink(tmp.path().join("outside.toml"), root.join("link.toml")).unwrap();
    for (bad, msg) in [
        ("extends=['../outside.toml']", "inside"),
        ("extends=['link.toml']", "inside"),
        ("extends=['cycle.toml']", "cycle"),
        ("[scanner]\nverify=true", "scanner.verify"),
        ("[output]\nmax_lwo=9", "output.max_lwo"),
        ("[server]\nport=7000", "unknown field"),
        ("[output]\nmodel_gaps='target'", "output.model_gaps"),
        ("[analysis.engine]\nparse_timeout_ms=0", "positive"),
        (
            "[analysis.engine]\nmax_worklist_iterations=0",
            "max_worklist_iterations",
        ),
        (
            "[analysis.engine]\nmax_worklist_iterations=100001",
            "max_worklist_iterations",
        ),
        ("[output]\nrollup_examples=0", "rollup_examples"),
        (
            "[[policy.overrides]]\npaths=['../x']\nseverity={test='Medium'}",
            "relative path",
        ),
        (
            "[[policy.overrides]]\npaths=['[']\nseverity={test='Medium'}",
            "invalid path glob",
        ),
        (
            "[[policy.exceptions]]\nfingerprint='invalid'\nreason='ok'\nexpires='2027-01-01'",
            "fingerprint",
        ),
        (
            &format!("[[policy.exceptions]]\nfingerprint='{fp}'\nreason=' '\nexpires='2027-01-01'"),
            "nonempty reason",
        ),
        (
            &format!(
                "[[policy.exceptions]]\nfingerprint='{fp}'\nreason='ok'\nexpires='2027-02-29'"
            ),
            "invalid expires",
        ),
    ] {
        fs::write(&file, bad).unwrap();
        nyx(tmp.path())
            .args(["config", "check"])
            .arg(&file)
            .assert()
            .failure()
            .stderr(contains(msg));
    }
    nyx(tmp.path())
        .arg("scan")
        .arg(&root)
        .args(["--trust-project-config", "--explain-config"])
        .assert()
        .failure()
        .stderr(contains("invalid expires"));
    explain(tmp.path(), &root, &[]);
    assert!(!root.join("target").exists());
}

#[test]
fn policy_exceptions_preserve_active_findings_under_a_result_limit() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    for name in ["first.rs", "second.rs"] {
        fs::write(
            root.join(name),
            "fn color(v: Option<u32>) -> u32 { v.unwrap() }\n",
        )
        .unwrap();
    }
    let scan = |index| {
        let mut cmd = nyx(home.path());
        cmd.arg("scan").arg(&root).args([
            "--index",
            index,
            "--no-verify",
            "--include-quality",
            "--format",
            "json",
        ]);
        cmd
    };
    let baseline = scan("off").arg("--fingerprints").assert().success();
    let baseline: serde_json::Value =
        serde_json::from_slice(&baseline.get_output().stdout).unwrap();
    let fingerprint = baseline["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["path"].as_str().unwrap().ends_with("first.rs"))
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap();
    fs::write(
        root.join("nyx.toml"),
        format!(
            "[output]\nmax_results=1\n[[policy.exceptions]]\n\
            fingerprint='{fingerprint}'\nreason='reviewed'\nexpires='9999-01-01'\n"
        ),
    )
    .unwrap();
    for (index, all) in [("off", false), ("auto", false), ("auto", true)] {
        let mut cmd = scan(index);
        cmd.args(["--trust-project-config", "--fail-on", "low"]);
        if all {
            cmd.arg("--all");
        }
        let scan_result = cmd.assert().code(1);
        let report: serde_json::Value =
            serde_json::from_slice(&scan_result.get_output().stdout).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0]["path"].as_str().unwrap().ends_with("second.rs"));
    }
}

#[test]
fn explicit_config_and_single_file_discovery() {
    let tmp = tempfile::tempdir().unwrap();
    let h = tmp.path();
    let root = h.join("project");
    fs::create_dir(&root).unwrap();
    let one = root.join("color.py");
    fs::write(&one, "color = 'teal'\n").unwrap();
    fs::write(root.join("nyx.toml"), "[output]\nmax_low=53").unwrap();
    let custom = h.join("custom.toml");
    fs::write(&custom, "[output]\nmax_low=37").unwrap();
    let (_, cfg) = explain(h, &one, &["--trust-project-config"]);
    assert_eq!(cfg["output"]["max_low"].as_integer(), Some(53));
    let (_, cfg) = explain(h, &one, &["--config", custom.to_str().unwrap()]);
    assert_eq!(cfg["output"]["max_low"].as_integer(), Some(37));
    nyx(h)
        .arg("scan")
        .arg(&root)
        .args(["--config", "missing.toml", "--explain-config"])
        .assert()
        .failure();
    nyx(h)
        .arg("scan")
        .arg(&root)
        .args(["--fingerprints", "--format", "console"])
        .assert()
        .failure()
        .stderr(contains("JSON"));
    let config_path = nyx(h).args(["config", "path"]).assert().success();
    let dir = Path::new(
        std::str::from_utf8(&config_path.get_output().stdout)
            .unwrap()
            .trim(),
    );
    fs::write(dir.join("nyx.local"), "[output]\nmax_low=37").unwrap();
    fs::write(root.join("nyx.toml"), "[output]\ndefault_format='json'").unwrap();
    for index in ["off", "auto", "auto"] {
        let out = nyx(h)
            .arg("scan")
            .arg(&root)
            .args([
                "--trust-project-config",
                "--index",
                index,
                "--no-verify",
                "--fingerprints",
            ])
            .assert()
            .success();
        assert!(out.get_output().stderr.is_empty(), "{:?}", out.get_output());
        let report: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(report["findings"], serde_json::json!([]));
    }
}

#[test]
fn advisory_defaults_are_overlaid_only_for_trusted_projects_and_cli_wins() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let root = h.join("app");
    fs::create_dir(&root).unwrap();
    let path = nyx(h).args(["config", "path"]).assert().success();
    let dir = Path::new(
        std::str::from_utf8(&path.get_output().stdout)
            .unwrap()
            .trim(),
    );
    let local = "[advisory]\ndatabase=true\nperformance=false\n";
    fs::write(dir.join("nyx.local"), local).unwrap();
    fs::write(
        root.join("team.toml"),
        "[advisory]\nperformance='full'\ninfrastructure=true\n",
    )
    .unwrap();
    fs::write(
        root.join("nyx.toml"),
        "extends=['team.toml']\n[advisory]\nperformance='auto'\napis=true\n",
    )
    .unwrap();
    let (_, plain) = explain(h, &root, &[]);
    assert_eq!(plain["advisory"]["database"].as_bool(), Some(true));
    assert_eq!(plain["advisory"]["performance"].as_bool(), Some(false));
    assert_eq!(plain["advisory"]["apis"].as_bool(), Some(false));
    let (_, trusted) = explain(h, &root, &["--trust-project-config"]);
    for key in ["database", "infrastructure", "apis"] {
        assert_eq!(trusted["advisory"][key].as_bool(), Some(true), "{key}");
    }
    assert_eq!(trusted["advisory"]["performance"].as_str(), Some("auto"));
    let (_, disabled) = explain(
        h,
        &root,
        &[
            "--trust-project-config",
            "--all-domains",
            "--no-performance",
        ],
    );
    assert_eq!(disabled["advisory"]["performance"].as_bool(), Some(false));
    let (_, full) = explain(h, &root, &["--trust-project-config", "--performance"]);
    assert_eq!(full["advisory"]["performance"].as_bool(), Some(true));
    for setting in ["api=true", "performance='sometimes'", "database='yes'"] {
        fs::write(root.join("nyx.toml"), format!("[advisory]\n{setting}\n")).unwrap();
        nyx(h)
            .arg("config")
            .arg("check")
            .arg(&root)
            .assert()
            .failure();
    }
    assert_eq!(fs::read_to_string(dir.join("nyx.local")).unwrap(), local);
}
