//! Exercise the public CLI, including the indexed pass-2 diagnostics cache.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const PY: &str = "perf.python.repeated_linear_search";
const RS: &str = "perf.rust.repeated_linear_search";
const PYTHON: &str = "def missing(orders: list[int], customers: list[int]):
    for order in orders:
        if order not in customers:
            pass
";
const RUST: &str = "fn missing(orders: &[u32], customers: &[u32]) {
    for order in orders {
        customers.contains(order);
    }
}
";

struct Project(TempDir);

impl Project {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("app");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("orders.py"), PYTHON).unwrap();
        fs::write(root.join("orders.rs"), RUST).unwrap();
        Self(home)
    }

    fn nyx(&self) -> assert_cmd::Command {
        let home = self.0.path();
        let mut command = cargo_bin_cmd!("nyx");
        command
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG");
        command
    }

    fn scan_command(&self, format: &str, index: &str) -> assert_cmd::Command {
        let mut command = self.nyx();
        command
            .args(["scan", "--no-verify", "--format", format, "--index", index])
            .arg(self.0.path().join("app"));
        command
    }

    fn scan(&self, format: &str, index: &str, args: &[&str], exit: i32) -> Value {
        let result = self
            .scan_command(format, index)
            .arg("--quiet")
            .args(args)
            .assert()
            .code(exit);
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    }

    fn verify_index(&self) -> Value {
        let result = self
            .scan_command("json", "auto")
            .arg("--performance")
            .env("NYX_INCREMENTAL_VERIFY", "1")
            .env("RUST_LOG", "nyx_scanner::commands::scan[{reused}]=info")
            .assert()
            .success();
        let log = String::from_utf8_lossy(&result.get_output().stderr);
        let reused = log
            .lines()
            .find(|line| line.contains("verify_mismatches: 0"))
            .and_then(|line| line.split_once("reused: "))
            .and_then(|(_, count)| count.split(',').next()?.parse::<usize>().ok());
        assert!(reused.is_some_and(|n| n > 0), "{log}");
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    }
}

#[test]
fn full_review_reports_the_operation_and_its_loop_in_json_and_sarif() {
    let app = Project::new();
    let args = ["--performance", "--fail-on", "LOW"];
    let report = app.scan("json", "off", &args, 1);
    let sarif = app.scan("sarif", "off", &args, 1);
    for index in ["rebuild", "auto"] {
        assert_eq!(app.scan("sarif", index, &args, 1), sarif);
    }
    let run = &sarif["runs"][0];
    assert!(report.get("performance_advisories").is_none());
    assert!(run["properties"].get("performanceAdvisories").is_none());
    let findings = report["findings"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{report}");
    assert_eq!(results.len(), 2, "{sarif}");
    for (id, file) in [(PY, "orders.py"), (RS, "orders.rs")] {
        let d = findings.iter().find(|d| d["id"] == id).unwrap();
        assert_eq!(d["severity"], "Low");
        assert_eq!(d["confidence"], "Medium");
        assert_eq!(d["category"], "Quality");
        assert_ne!(d["stable_hash"].as_u64().unwrap(), 0);
        assert!(d["finding_id"].as_str().unwrap().starts_with("perf-"));
        let work = &d["evidence"]["performance"];
        assert_eq!(work["function"], "missing");
        assert_eq!(work["iteration_bound"], "len(orders)");
        assert_eq!(work["work_bound"], "len(orders) × len(customers)");
        assert_eq!(work["work_unit"], "element visits");
        assert_eq!(work["loop_span"]["line"], 2);
        assert_eq!(work["operation_span"]["line"], 3);
        assert_eq!(d["line"], work["operation_span"]["line"]);
        assert_eq!(d["col"], work["operation_span"]["col"]);
        assert!(!work["suggestion"].as_str().unwrap().is_empty());

        let item = results.iter().find(|r| r["ruleId"] == id).unwrap();
        assert_eq!(item["level"], "note");
        assert_eq!(item["message"]["text"], d["message"]);
        assert_eq!(item["properties"]["finding_id"], d["finding_id"]);
        assert_eq!(item["properties"]["performance"], *work);
        let site = &item["locations"][0]["physicalLocation"];
        assert_eq!(site["artifactLocation"]["uri"], file);
        assert_eq!(site["region"]["startLine"], d["line"]);
        assert_eq!(site["region"]["startColumn"], d["col"]);
        let outer = &item["relatedLocations"][0]["physicalLocation"];
        assert_eq!(outer["artifactLocation"]["uri"], file);
        assert_eq!(outer["region"]["startLine"], work["loop_span"]["line"]);
        assert_eq!(outer["region"]["startColumn"], work["loop_span"]["col"]);
    }
}

#[test]
fn repeated_searches_respect_scan_modes_disabled_rules_and_inline_suppression() {
    let app = Project::new();
    for args in [
        &[][..],
        &["--no-performance"],
        &["--performance", "--mode", "ast"],
        &["--performance", "--severity", "MEDIUM"],
        &["--performance", "--min-confidence", "high"],
    ] {
        let report = app.scan("json", "auto", args, 0);
        assert!(
            report["findings"].as_array().unwrap().is_empty(),
            "{report}"
        );
        assert!(report.get("performance_advisories").is_none());
    }
    let full = app.scan("json", "off", &["--performance"], 0);
    for mode in ["cfg", "taint"] {
        assert_eq!(
            app.scan("json", "auto", &["--performance", "--mode", mode], 0),
            full
        );
    }
    let path = app.nyx().args(["config", "path"]).assert().success();
    let dir = std::str::from_utf8(&path.get_output().stdout)
        .unwrap()
        .trim_end();
    let local = Path::new(dir).join("nyx.local");
    assert!(local.starts_with(app.0.path()));
    fs::write(local, format!("[analysis]\ndisabled_rules = ['{RS}']\n")).unwrap();
    let enabled = app.scan("json", "auto", &["--performance"], 0);
    assert_eq!(enabled["findings"].as_array().unwrap().len(), 1);
    assert_eq!(enabled["findings"][0]["id"], PY);
    fs::write(
        app.0.path().join("app/orders.py"),
        PYTHON.replace(
            "in customers:",
            &format!("in customers:  # nyx:ignore {PY}"),
        ),
    )
    .unwrap();
    let hidden = app.scan("json", "auto", &["--performance", "--fail-on", "LOW"], 0);
    assert!(hidden["findings"].as_array().unwrap().is_empty());
    let shown = app.scan("json", "auto", &["--performance", "--show-suppressed"], 0);
    assert_eq!(shown["findings"].as_array().unwrap().len(), 1);
    assert_eq!(shown["findings"][0]["id"], PY);
    assert_eq!(shown["findings"][0]["suppressed"], true);
}

#[test]
fn indexed_results_match_clean_scans_before_and_after_a_hash_lookup_fix() {
    let app = Project::new();
    let scan = |index| app.scan("json", index, &["--performance"], 0);
    let clean = scan("off");
    assert_eq!(clean["findings"].as_array().unwrap().len(), 2);
    assert_eq!(scan("rebuild"), clean);
    assert_eq!(scan("auto"), clean);
    assert_eq!(app.verify_index(), clean);
    fs::write(
        app.0.path().join("app/orders.py"),
        PYTHON.replace("customers: list[int]", "customers: set[int]"),
    )
    .unwrap();
    let edited = scan("off");
    assert_eq!(edited["findings"].as_array().unwrap().len(), 1);
    assert_eq!(edited["findings"][0]["id"], RS);
    assert_eq!(app.verify_index(), edited);
    assert_eq!(scan("auto"), edited);
}

#[test]
fn all_six_rules_coexist_in_a_mixed_project_and_survive_cache_replay() {
    let app = Project::new();
    let project = app.0.path().join("app");
    fs::write(
        project.join("orders.py"),
        "def missing(orders: list[int], customers: list[int]):
    return [order for order in orders if order not in customers]

def totals(rows: list[int], weights: list[int]):
    return [sum(weights) * row for row in rows]

def prepare(rows: list[int], width: int):
    for row in rows:
        scratch = bytearray(width)
        scratch[0] = row
",
    )
    .unwrap();
    // A Rust discard pattern evaluates its right-hand side. It must not
    // invalidate an otherwise stable input as a write to an unknown object.
    fs::write(
        project.join("orders.rs"),
        "fn missing(orders: &[u32], customers: &[u32]) {
    for order in orders {
        let _ = customers.contains(order);
    }
}
fn totals(rows: &[i32], weights: &[i32]) {
    for row in rows {
        let _ = weights.iter().sum::<i32>();
    }
}
fn prepare(rows: &[u8], width: usize) {
    for row in rows {
        let mut buf = Vec::<u8>::with_capacity(width);
        buf.push(*row);
    }
}
",
    )
    .unwrap();
    let scan = |format, index| app.scan(format, index, &["--performance", "--all"], 0);
    let direct = scan("json", "off");
    let findings = direct["findings"].as_array().unwrap();
    let mut ids: Vec<_> = findings
        .iter()
        .filter_map(|d| d["id"].as_str())
        .filter(|id| id.starts_with("perf."))
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "perf.python.invariant_computation",
            "perf.python.repeated_allocation",
            PY,
            "perf.rust.invariant_computation",
            "perf.rust.repeated_allocation",
            RS,
        ]
    );
    assert_eq!(direct, scan("json", "rebuild"));
    assert_eq!(direct, scan("json", "auto"));
    let sarif = scan("sarif", "off");
    assert_eq!(sarif, scan("sarif", "auto"));
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    for id in ids {
        let d = findings.iter().find(|d| d["id"] == id).unwrap();
        let item = results.iter().find(|d| d["ruleId"] == id).unwrap();
        assert!(
            d["evidence"]["performance"]["work_unit"].is_string(),
            "{id}"
        );
        assert_eq!(
            item["properties"]["performance"],
            d["evidence"]["performance"]
        );
    }
}
