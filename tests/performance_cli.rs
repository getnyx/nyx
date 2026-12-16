//! Public reporting contract for performance review. Keep the user's config and
//! index out of the experiment by running each case with an isolated home.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::{Value, json};
use std::fs;
use tempfile::TempDir;

const SLEEP: &str = "perf.python.blocking_sleep";
const CLONE: &str = "perf.rust.redundant_buffer_clone";
const CARGO: &str = "perf.cargo.build_review.wall_time_regression";
const UNWRAP: &str = "rs.quality.unwrap";

struct Project(TempDir);

impl Project {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("app");
        fs::create_dir(&root).unwrap();
        for entry in fs::read_dir("tests/fixtures/performance_review").unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), root.join(entry.file_name())).unwrap();
        }
        Self(home)
    }

    fn nyx(&self) -> assert_cmd::Command {
        let home = self.0.path();
        let mut command = cargo_bin_cmd!("nyx");
        command
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env_remove("RUST_LOG");
        command
    }

    fn local_config(&self) -> std::path::PathBuf {
        let path = self.nyx().args(["config", "path"]).assert().success();
        let dir = std::str::from_utf8(&path.get_output().stdout)
            .unwrap()
            .trim_end();
        let local = std::path::Path::new(dir).join("nyx.local");
        assert!(local.starts_with(self.0.path()), "config must be isolated");
        local
    }

    fn scan(&self, format: &str, index: &str, args: &[&str], exit: i32) -> Value {
        let result = self
            .nyx()
            .args([
                "scan",
                "--no-verify",
                "--quiet",
                "--format",
                format,
                "--index",
                index,
            ])
            .args(args)
            .arg(self.0.path().join("app"))
            .assert()
            .code(exit);
        serde_json::from_slice(&result.get_output().stdout).expect("report even on CI failure")
    }
}

#[test]
fn showing_an_ignored_sleep_does_not_hide_the_active_site_from_ci() {
    let app = Project(tempfile::tempdir().unwrap());
    let root = app.0.path().join("app");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("worker.py"),
        "import time\nasync def run():\n    time.sleep(1)  # nyx:ignore perf.python.blocking_sleep\n    time.sleep(2)\n",
    )
    .unwrap();
    for show in [false, true] {
        let mut args = vec!["--performance", "--fail-on", "LOW"];
        if show {
            args.push("--show-suppressed");
        }
        let report = app.scan("json", "auto", &args, 1);
        let sites = report["findings"].as_array().unwrap();
        assert_eq!(sites.len(), 1 + usize::from(show), "{report}");
        assert!(sites.iter().any(|d| d["id"] == SLEEP && d["line"] == 4));
    }
}

#[test]
fn explicit_config_values_survive_mode_switches_and_cli_overrides_are_temporary() {
    let app = Project::new();
    let local = app.local_config();
    let automatic = app.scan("json", "auto", &[], 0);
    assert_eq!(suggestions(&automatic), [(SLEEP, 9)]);
    fs::write(&local, "[advisory]\nperformance = 'auto'\n").unwrap();
    assert_eq!(app.scan("json", "auto", &[], 0), automatic);
    fs::write(&local, "[advisory]\nperformance = true\n").unwrap();
    let full = app.scan("json", "auto", &[], 0);
    assert_eq!(sites(&full), [(CARGO, 1), (SLEEP, 9), (CLONE, 2)]);

    fs::write(&local, "[advisory]\nperformance = false\n").unwrap();
    let off = app.scan("json", "auto", &[], 0);
    assert!(sites(&off).is_empty());
    assert!(off.get("performance_advisories").is_none());
    for args in [
        &["--no-performance"][..],
        &["--all-domains", "--no-performance"],
    ] {
        fs::write(&local, "[advisory]\nperformance = 'full'\n").unwrap();
        assert_eq!(app.scan("json", "auto", args, 0), off);
        assert_eq!(app.scan("json", "auto", &[], 0), full);
    }
    fs::write(&local, "[advisory]\nperformance = 'off'\n").unwrap();
    for flag in ["--performance", "--all-domains"] {
        assert_eq!(app.scan("json", "auto", &[flag], 0), full);
        assert_eq!(app.scan("json", "auto", &[], 0), off);
    }
}

fn suggestions(report: &Value) -> Vec<(&str, u64)> {
    check_sites(&report["performance_advisories"], "Performance")
}

fn sites(report: &Value) -> Vec<(&str, u64)> {
    check_sites(&report["findings"], "Quality")
}

fn check_sites<'a>(items: &'a Value, category: &str) -> Vec<(&'a str, u64)> {
    let mut sites: Vec<_> = items
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert_eq!(d["severity"], "Low");
            assert_eq!(d["category"], category);
            assert_eq!(d["confidence"], "High");
            assert_ne!(d["stable_hash"].as_u64().unwrap(), 0);
            (d["id"].as_str().unwrap(), d["line"].as_u64().unwrap())
        })
        .collect();
    sites.sort_unstable();
    sites
}

#[test]
fn automatic_suggestions_stay_out_of_ci_and_survive_index_reuse() {
    let app = Project::new();
    let normal = app.scan("json", "off", &["--fail-on", "LOW"], 0);
    assert!(sites(&normal).is_empty());
    assert_eq!(suggestions(&normal), [(SLEEP, 9)]);
    assert_eq!(normal["dynamic_verification"]["total"], 0);
    for mode in ["ast", "cfg", "taint", "full"] {
        for index in ["off", "rebuild", "auto"] {
            assert_eq!(app.scan("json", index, &["--mode", mode], 0), normal);
        }
    }
    let full = app.scan("json", "off", &["--performance", "--fail-on", "LOW"], 1);
    // The default per-file LOW limit hides the second sleep in worker.py.
    assert_eq!(sites(&full), [(CARGO, 1), (SLEEP, 9), (CLONE, 2)]);
    for index in ["rebuild", "auto", "auto"] {
        assert_eq!(app.scan("json", index, &["--performance"], 0), full);
    }
    assert_eq!(app.scan("json", "auto", &["--fail-on", "LOW"], 0), normal);
    let filtered = app.scan("json", "auto", &["--performance", "--profile", "ci"], 0);
    assert!(sites(&filtered).is_empty());
}

#[test]
fn mixed_file_shares_one_low_slot_and_all_only_changes_visibility() {
    let app = Project::new();
    let normal = app.scan("json", "off", &["--all"], 0);
    assert_eq!(sites(&normal), [(UNWRAP, 3)]);
    assert_eq!(suggestions(&normal), [(SLEEP, 9)]);
    let mut regular = normal.clone();
    regular
        .as_object_mut()
        .unwrap()
        .remove("performance_advisories");
    assert_eq!(
        app.scan(
            "json",
            "auto",
            &["--no-performance", "--all", "--fail-on", "LOW"],
            1
        ),
        regular
    );
    assert_eq!(
        app.scan(
            "json",
            "auto",
            &["--include-quality", "--fail-on", "LOW"],
            1
        ),
        normal
    );
    let no_low = app.scan("json", "auto", &["--max-low", "0"], 0);
    assert_eq!(
        no_low["performance_advisories"],
        normal["performance_advisories"]
    );
    assert!(sites(&no_low).is_empty());
    let limited = app.scan("json", "off", &["--performance", "--include-quality"], 0);
    assert_eq!(sites(&limited), [(CARGO, 1), (SLEEP, 9), (UNWRAP, 3)]);
    let expanded = app.scan("json", "off", &["--performance", "--all"], 0);
    assert_eq!(
        sites(&expanded),
        [(CARGO, 1), (SLEEP, 9), (SLEEP, 13), (CLONE, 2), (UNWRAP, 3)]
    );
    assert!(expanded.get("performance_advisories").is_none());
    for automatic in normal["performance_advisories"].as_array().unwrap() {
        let mut matches = expanded["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["stable_hash"] == automatic["stable_hash"]);
        let mut full = matches.next().expect("same site in full review").clone();
        assert!(matches.next().is_none());
        // Only full review ranks ordinary findings by exposure.
        full.as_object_mut().unwrap().remove("rank_score");
        full.as_object_mut().unwrap().remove("rank_reason");
        full["category"] = json!("Performance");
        assert_eq!(full, *automatic);
    }
    assert_eq!(
        app.scan("json", "auto", &["--all-domains", "--all"], 0),
        expanded
    );
}

#[test]
fn sarif_preserves_source_locations_and_cargo_evidence() {
    let app = Project::new();
    let normal = app.scan("sarif", "off", &[], 0);
    assert_eq!(normal["runs"][0]["results"].as_array().unwrap().len(), 0);
    let mut off = normal.clone();
    let items = off["runs"][0]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("performanceAdvisories")
        .unwrap();
    assert_eq!(off, app.scan("sarif", "auto", &["--no-performance"], 0));
    let items = items.as_array().unwrap();
    assert_eq!(items.len(), 1);
    {
        let (file, line) = ("worker.py", 9);
        let item = &items[0];
        assert_eq!(item["ruleId"], SLEEP);
        assert!(item.get("ruleIndex").is_none());
        assert_eq!(item["properties"]["category"], "Performance");
        let location = &item["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], file);
        assert_eq!(location["region"]["startLine"], line);
    }
    let report = app.scan("json", "auto", &["--performance"], 0);
    let sarif = app.scan("sarif", "auto", &["--performance", "--fail-on", "LOW"], 1);
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    for d in report["findings"].as_array().unwrap() {
        let item = results.iter().find(|r| r["ruleId"] == d["id"]).unwrap();
        let location = &item["locations"][0]["physicalLocation"];
        let name = std::path::Path::new(d["path"].as_str().unwrap())
            .file_name()
            .unwrap();
        assert_eq!(location["artifactLocation"]["uri"], name.to_str().unwrap());
        assert_eq!(location["region"]["startLine"], d["line"]);
        assert_eq!(location["region"]["startColumn"], d["col"]);
        assert_eq!(item["level"], "note");
        assert_eq!(item["message"]["text"], d["message"]);
        if d["id"] == CARGO {
            assert_eq!(d["labels"][0][1], "4.00 s baseline, 5.00 s proposed");
            assert_eq!(item["properties"]["advisoryDetails"], d["labels"]);
        }
    }
}

#[test]
fn automatic_advisories_are_excluded_from_baselines_and_gates() {
    let app = Project::new();
    let path = app.0.path().join("baseline.json");
    let path = path.to_str().unwrap();
    let normal = app.scan("json", "off", &["--baseline-write", path], 0);
    assert_eq!(suggestions(&normal).len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap(),
        json!([])
    );
    let args = [
        "--baseline",
        path,
        "--gate",
        "no-new-confirmed",
        "--fail-on",
        "LOW",
    ];
    let diff = app.scan("json", "auto", &args, 0);
    let mut disabled = args.to_vec();
    disabled.push("--no-performance");
    assert_eq!(
        diff["verdict_diff"],
        app.scan("json", "auto", &disabled, 0)["verdict_diff"]
    );
    assert!(diff["verdict_diff"].is_object());
}

#[test]
fn scanner_filters_and_global_cap_apply_without_displacing_existing_results() {
    let app = Project::new();
    for args in [
        ["--profile", "ci"],
        ["--profile", "quick"],
        ["--severity", "MEDIUM"],
        ["--min-score", "1"],
    ] {
        let filtered = app.scan("json", "auto", &args, 0);
        assert!(filtered.get("performance_advisories").is_none(), "{args:?}");
    }
    let local = app.local_config();
    fs::write(
        &local,
        format!("[analysis]\ndisabled_rules = ['{SLEEP}']\n"),
    )
    .unwrap();
    assert!(
        app.scan("json", "auto", &[], 0)
            .get("performance_advisories")
            .is_none()
    );
    fs::write(&local, "[output]\nmax_results = 1\n").unwrap();
    for args in [&["--all"][..], &["--all", "--no-rank"]] {
        let capped = app.scan("json", "auto", args, 0);
        assert_eq!(sites(&capped), [(UNWRAP, 3)]);
        assert!(capped.get("performance_advisories").is_none());
    }
}

#[test]
fn result_cap_counts_only_visible_findings_and_automatic_suggestions() {
    let app = Project::new();
    let root = app.0.path().join("app");
    fs::write(
        root.join("other.py"),
        "from time import sleep\nasync def job():\n    sleep(1)\n",
    )
    .unwrap();
    let config = root.join("nyx.toml");
    let limit = "[output]\nmax_results = 1\n";
    fs::write(&config, limit).unwrap();
    for index in ["off", "auto"] {
        let visible = app.scan(
            "json",
            index,
            &["--trust-project-config", "--fail-on", "LOW"],
            0,
        );
        assert!(sites(&visible).is_empty());
        assert_eq!(suggestions(&visible), [(SLEEP, 3)]);
    }

    fs::write(
        &config,
        format!(
            "{limit}\n[[policy.exceptions]]\nfingerprint='{}'\nreason='reviewed'\nexpires='9999-01-01'\n",
            "0".repeat(64)
        ),
    )
    .unwrap();
    for index in ["off", "auto"] {
        let capped = app.scan(
            "json",
            index,
            &["--trust-project-config", "--all", "--fail-on", "LOW"],
            1,
        );
        assert_eq!(sites(&capped), [(UNWRAP, 3)]);
        assert!(capped.get("performance_advisories").is_none());
    }
}

#[test]
fn inline_suppression_and_project_triage_apply_to_automatic_checks_after_edits() {
    let app = Project::new();
    let root = app.0.path().join("app").canonicalize().unwrap();
    let first = app.scan("json", "auto", &["--performance"], 0);
    let clone = first["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == CLONE)
        .unwrap();
    let diag = serde_json::from_value(clone.clone()).unwrap();
    let fingerprint = nyx_scanner::server::models::compute_portable_fingerprint(&diag, &root);
    let dir = root.join(".nyx");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("triage.json"),
        json!({
            "version":1,"decisions":[{"fingerprint":fingerprint,"state":"false_positive",
            "note":"intentional", "path":"payload.rs","rule_id":CLONE}],"suppression_rules":[]
        })
        .to_string(),
    )
    .unwrap();
    let worker = root.join("worker.py");
    let source = fs::read_to_string(&worker).unwrap();
    fs::write(
        &worker,
        source.replace(
            "time.sleep(1)",
            &format!("time.sleep(1)  # nyx:ignore {SLEEP}"),
        ),
    )
    .unwrap();
    assert!(
        app.scan("json", "auto", &[], 0)
            .get("performance_advisories")
            .is_none()
    );
    let shown = app.scan(
        "json",
        "auto",
        &["--show-suppressed", "--fail-on", "LOW"],
        0,
    );
    assert_eq!(suggestions(&shown), [(SLEEP, 9)]);
    assert_eq!(shown["performance_advisories"][0]["suppressed"], true);
    let full = app.scan("json", "auto", &["--performance", "--show-suppressed"], 0);
    let reviewed = full["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == CLONE)
        .unwrap();
    assert_eq!(reviewed["triage_state"], "false_positive");
    fs::write(worker, source).unwrap();
    assert_eq!(suggestions(&app.scan("json", "auto", &[], 0)), [(SLEEP, 9)]);
}

#[test]
fn console_and_catalog_distinguish_automatic_and_full_checks() {
    let app = Project::new();
    let console = app
        .nyx()
        .args(["scan", "--no-verify", "--quiet", "--all"])
        .arg(app.0.path().join("app"))
        .env("NO_COLOR", "1")
        .assert()
        .success();
    let text = std::str::from_utf8(&console.get_output().stdout).unwrap();
    let (regular, performance) = text.split_once("\nPerformance\n").unwrap();
    assert!(regular.contains(UNWRAP));
    assert!(!text.contains(CLONE) && performance.contains(SLEEP));
    assert!(performance.contains("1 issue  ·  1 low  ·  1 performance suggestion"));
    let catalog = app
        .nyx()
        .args(["rules", "list", "--kind", "advisory", "--json"])
        .assert()
        .success();
    let catalog: Value = serde_json::from_slice(&catalog.get_output().stdout).unwrap();
    let rule = |id: &str| {
        catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
    };
    assert_eq!(rule(SLEEP)["performance_tier"], "auto");
    assert_eq!(rule(SLEEP)["enabled"], true);
    assert_eq!(rule(CLONE)["performance_tier"], "full");
    assert_eq!(rule(CLONE)["enabled"], false);
    assert_eq!(rule(CARGO)["performance_tier"], "full");
    assert_eq!(rule(CARGO)["enabled"], false);
    for id in [
        "perf.django.query_in_loop",
        "perf.python.query_in_loop",
        "perf.rust.query_in_loop",
        "perf.javascript.query_in_loop",
        "perf.typescript.query_in_loop",
        "perf.go.query_in_loop",
        "perf.java.query_in_loop",
        "perf.php.query_in_loop",
        "perf.ruby.query_in_loop",
        "perf.c.query_in_loop",
        "perf.cpp.query_in_loop",
    ] {
        let query = rule(id);
        assert!(query.get("performance_tier").is_none());
        assert_eq!(query["required_setting"], "advisory.database");
    }
}

#[test]
fn repeated_work_catalog_and_engine_agree_on_eligible_checks() {
    let app = Project::new();
    let local = app.local_config();
    for (performance, mode, severity, required) in [
        ("auto", "full", "Low", Some("advisory.performance")),
        ("off", "full", "Low", Some("advisory.performance")),
        ("full", "ast", "Low", Some("scanner.mode")),
        ("full", "cfg", "Medium", Some("scanner.min_severity")),
        ("full", "cfg", "Low", None),
        ("full", "taint", "Low", None),
        ("full", "full", "Low", None),
    ] {
        let disabled = (mode == "taint").then_some("perf.python.invariant_computation");
        let mut config = format!(
            "[scanner]\nmode = '{mode}'\nmin_severity = '{severity}'\n[advisory]\nperformance = '{performance}'\n"
        );
        if let Some(id) = disabled {
            config.push_str(&format!("[analysis]\ndisabled_rules = ['{id}']\n"));
        }
        fs::write(&local, config).unwrap();
        let catalog = app
            .nyx()
            .args(["rules", "list", "--kind", "advisory", "--json"])
            .assert()
            .success();
        let rules: Vec<Value> = serde_json::from_slice(&catalog.get_output().stdout).unwrap();
        let explanation = app
            .nyx()
            .args(["scan", "--mode", mode, "--explain-engine"])
            .assert()
            .success();
        let engine = std::str::from_utf8(&explanation.get_output().stdout).unwrap();
        if severity == "Medium" {
            for id in [SLEEP, CLONE, CARGO] {
                let rule = rules.iter().find(|rule| rule["id"] == id).unwrap();
                assert_eq!(rule["enabled"], false, "{rule}");
                assert_eq!(rule["required_setting"], "scanner.min_severity", "{rule}");
            }
        }
        if mode == "ast" {
            assert!(engine.contains("requires --mode full, cfg or taint"));
            assert!(engine.contains("saved Cargo reports"));
            assert!(
                rules
                    .iter()
                    .any(|r| r["id"] == SLEEP && r["enabled"] == true)
            );
        }
        for language in [
            "python",
            "rust",
            "javascript",
            "typescript",
            "go",
            "java",
            "php",
            "ruby",
            "c",
            "cpp",
        ] {
            let blocking =
                matches!(language, "javascript" | "typescript").then_some("blocking_in_async");
            for name in [
                if matches!(language, "go" | "java" | "php" | "ruby" | "c" | "cpp") {
                    "sequential_read"
                } else {
                    "sequential_await"
                },
                "overlapping_recursion",
                "http_request_in_loop",
                "repeated_linear_search",
                "invariant_computation",
                "repeated_allocation",
                "growing_concatenation",
            ]
            .into_iter()
            .chain(blocking)
            .chain((language == "go").then_some("unbounded_goroutines"))
            .chain(matches!(language, "ruby" | "c" | "cpp").then_some("unbounded_threads"))
            .chain((language == "java").then_some("unbounded_tasks"))
            {
                let id = format!("perf.{language}.{name}");
                let rule = rules.iter().find(|r| r["id"] == id).unwrap();
                let enabled = required.is_none() && disabled != Some(id.as_str());
                assert_eq!(rule["language"], language);
                assert_eq!(rule["performance_tier"], "full");
                assert_eq!(rule["enabled"], enabled, "{rule}");
                assert_eq!(rule["required_setting"].as_str(), required, "{rule}");
                assert_eq!(engine.contains(&id), enabled, "{id} in {engine}");
            }
        }
    }
}

#[test]
fn prebuilt_index_keeps_cargo_imports_and_database_review_independent() {
    let app = Project::new();
    let root = app.0.path().join("app");
    fs::write(app.local_config(), "[scanner]\nmax_file_size_mb = 1\n").unwrap();
    fs::File::create(root.join("extra.cargo-timings.html"))
        .unwrap()
        .set_len(1_048_577)
        .unwrap();
    fs::write(
        root.join("orders.py"),
        r#"from django.db import models

class Order(models.Model):
    pass

def order_count(customers):
    total = 0
    for customer in customers:
        total += Order.objects.filter(customer_id=customer.id).count()
    return total
"#,
    )
    .unwrap();

    app.nyx()
        .args(["index", "build"])
        .arg(&root)
        .assert()
        .success();
    let automatic = app.scan("json", "auto", &[], 0);
    assert_eq!(automatic, app.scan("json", "off", &[], 0));
    assert!(sites(&automatic).is_empty());
    assert_eq!(suggestions(&automatic), [(SLEEP, 9)]);

    let others = app.scan("json", "auto", &["--all-domains", "--no-performance"], 0);
    assert!(others.get("performance_advisories").is_none());
    assert_eq!(sites(&others), [("perf.django.query_in_loop", 9)]);
    assert_eq!(
        others,
        app.scan("json", "off", &["--database", "--no-performance"], 0)
    );

    let full = app.scan("json", "auto", &["--performance"], 0);
    assert_eq!(
        sites(&full),
        [
            ("advisory.artifact_size_limit", 1),
            (CARGO, 1),
            (SLEEP, 9),
            (CLONE, 2)
        ]
    );
    assert_eq!(full, app.scan("json", "off", &["--performance"], 0));
    assert_eq!(automatic, app.scan("json", "auto", &[], 0));
}

#[test]
fn unchanged_and_edited_performance_results_verify_against_a_clean_scan() {
    let app = Project::new();
    let root = app.0.path().join("app");
    let source = root.join("payload.rs");
    let original = fs::read_to_string(&source).unwrap();
    for mode in [&[][..], &["--performance"], &["--no-performance"]] {
        fs::write(&source, &original).unwrap();
        let first = app.scan("json", "auto", mode, 0);
        for edited in [false, true] {
            if edited {
                fs::write(&source, original.replace(".clone().len()", ".len()")).unwrap();
            }
            let result = app
                .nyx()
                .env("NYX_INCREMENTAL_VERIFY", "1")
                .env("RUST_LOG", "nyx_scanner::commands::scan[{reused}]=info")
                .env("NO_COLOR", "1")
                .args(["scan", "--no-verify", "--format", "json", "--index", "auto"])
                .args(mode)
                .arg(&root)
                .assert()
                .success();
            let log = String::from_utf8_lossy(&result.get_output().stderr);
            assert!(log.contains("verify_mismatches: 0"), "{log}");
            assert!(
                log.contains("reused: ") && !log.contains("reused: 0,"),
                "{log}"
            );
            let verified: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
            assert_eq!(verified, app.scan("json", "off", mode, 0));
            if !edited {
                assert_eq!(verified, first);
            } else if mode.is_empty() {
                assert_eq!(suggestions(&verified), [(SLEEP, 9)]);
            }
        }
    }
}
