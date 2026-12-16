//! Exercise local CPU imports through the public scanner, including index replay.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

const PROFILE: &str = "run.speedscope.json";
const MANIFEST: &str = "run.nyx-cpu.json";
const BURN: &str = "def burn(n):\n    return n * n\n";
const PRIVATE: &str = "private-capture-metadata";

fn capture(frames: Value, samples: Value, weights: &[u64]) -> Value {
    json!({
        "$schema": "https://www.speedscope.app/file-format-schema.json",
        "shared": {"frames": frames},
        "profiles": [{
            "name": PRIVATE, "type": "sampled", "unit": "milliseconds",
            "startValue": 0, "endValue": weights.iter().sum::<u64>(),
            "samples": samples, "weights": weights
        }]
    })
}

fn simple_capture() -> Value {
    capture(
        json!([{"name": "burn", "file": "app.py", "line": 2}]),
        json!([[0]]),
        &[1],
    )
}

struct Project {
    home: TempDir,
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("app");
        fs::create_dir(&root).unwrap();
        Self { home, root }
    }

    fn write(&self, path: &str, contents: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn bind(&self, files: &[&str]) {
        let digest = |path: &str| {
            blake3::hash(&fs::read(self.root.join(path)).unwrap())
                .to_hex()
                .to_string()
        };
        let mut sources = json!({});
        for &file in files {
            sources[file] = json!(digest(file));
        }
        let manifest = json!({
            "version": 1, "workload": "burn", "metric": "cpu_time",
            "profile": PROFILE, "profile_blake3": digest(PROFILE), "sources": sources
        });
        self.write(MANIFEST, &manifest.to_string());
    }

    fn command(&self, format: &str, index: &str) -> assert_cmd::Command {
        let home = self.home.path();
        let mut command = cargo_bin_cmd!("nyx");
        command
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args(["scan", "--no-verify", "--format", format, "--index", index])
            .arg(&self.root);
        command
    }

    fn scan(&self, format: &str, index: &str, args: &[&str]) -> Value {
        let result = self
            .command(format, index)
            .arg("--quiet")
            .args(args)
            .assert()
            .success();
        let output = result.get_output();
        for bytes in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains(PRIVATE));
        }
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let compact = report.to_string();
        assert!(!compact.contains("\"samples\":["));
        assert!(!compact.contains("\"weights\":["));
        report
    }

    fn full(&self, index: &str) -> Value {
        self.scan("json", index, &["--performance"])
    }

    fn verify(&self) -> Value {
        let result = self
            .command("json", "auto")
            .arg("--performance")
            .env("NYX_INCREMENTAL_VERIFY", "1")
            .env("RUST_LOG", "nyx_scanner::commands::scan[{reused}]=info")
            .assert()
            .success();
        let log = String::from_utf8_lossy(&result.get_output().stderr);
        assert!(
            log.lines().any(|line| {
                line.contains("verify_mismatches: 0")
                    && line.contains("reused: ")
                    && !line.contains("reused: 0,")
            }),
            "{log}"
        );
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    }

    fn replay(&self) -> Value {
        // Read the existing index first. A rebuild or verification pass could
        // otherwise replace stale results before we test ordinary replay.
        let indexed = self.full("auto");
        assert_eq!(indexed, self.full("off"));
        assert_eq!(indexed, self.full("rebuild"));
        assert_eq!(indexed, self.full("auto"));
        indexed
    }
}

fn profile(report: &Value) -> &Value {
    let profiles = report["cpu_profiles"].as_array().expect("CPU report");
    assert_eq!(profiles.len(), 1, "{report}");
    assert_eq!(profiles[0]["manifest"], MANIFEST);
    &profiles[0]
}

fn unavailable(report: &Value, status: &str) {
    let cpu = profile(report);
    assert_eq!(cpu["status"], status, "{cpu}");
    assert!(!cpu["issue"].as_str().unwrap().is_empty());
    assert_eq!(cpu["hotspots"], json!([]));
    assert_eq!(cpu["total_ns"], 0);
}

#[test]
fn weighted_stacks_rank_self_time_and_link_only_visible_findings() {
    let app = Project::new();
    app.write(
        "app.py",
        "def run(orders, customers):
    burn(len(orders))
    missing(orders, customers)

def burn(n):
    if n > 0:
        return burn(n - 1)
    return 1

def missing(orders: list[int], customers: list[int]):
    for order in orders:
        if order not in customers:
            pass
",
    );
    let without = app.full("off");
    assert!(without.get("cpu_profiles").is_none());
    let data = capture(
        json!([
            {"name": "run", "file": "app.py", "line": 2},
            {"name": "burn", "file": "app.py", "line": 7},
            {"name": "missing", "file": "app.py", "line": 12},
            {"name": PRIVATE, "file": "/runtime/native.so", "line": 1}
        ]),
        json!([[0, 1, 1], [0, 3, 1], [0, 2], [0, 2], [0], [0, 3], []]),
        &[3, 1, 1, 1, 2, 1, 1],
    );
    app.write(PROFILE, &data.to_string());
    app.bind(&["app.py"]);
    let report = app.full("off");
    assert_eq!(report["findings"], without["findings"]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(findings[0]["id"], "perf.python.repeated_linear_search");
    let cpu = profile(&report);
    assert_eq!(cpu["status"], "ready", "{cpu}");
    assert_eq!(cpu["workload"], "burn");
    assert_eq!(cpu["samples"], 7);
    assert_eq!(cpu["total_ns"], 10_000_000);
    assert_eq!(cpu["unmatched_frames"], 1);
    assert_eq!(cpu["ambiguous_frames"], 0);
    // Neither the unknown native leaf nor the empty stack is self time for run.
    assert_eq!(cpu["unattributed_ns"], 2_000_000);
    let rows = cpu["hotspots"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (index, (name, line, exclusive, inclusive)) in
        [("burn", 5, 4, 4), ("run", 1, 2, 9), ("missing", 10, 2, 2)]
            .into_iter()
            .enumerate()
    {
        let row = &rows[index];
        assert_eq!(row["rank"], index + 1);
        assert_eq!(row["function"], name);
        assert_eq!(row["path"], "app.py");
        assert_eq!(row["line"], line);
        assert_eq!(row["exclusive_ns"], exclusive * 1_000_000);
        assert_eq!(row["inclusive_ns"], inclusive * 1_000_000);
        assert_eq!(
            row["exclusive_percent"].as_f64(),
            Some(f64::from(exclusive * 10))
        );
        assert_eq!(
            row["inclusive_percent"].as_f64(),
            Some(f64::from(inclusive * 10))
        );
    }
    assert_eq!(rows[0]["finding_ids"], json!([]));
    assert_eq!(rows[1]["rule_ids"], json!([]));
    assert_eq!(rows[2]["finding_ids"], json!([findings[0]["finding_id"]]));
    assert_eq!(rows[2]["rule_ids"], json!([findings[0]["id"]]));
    assert_eq!(
        rows[2]["sites"],
        json!([{
            "index":0,"path":"app.py","finding_id":findings[0]["finding_id"],
            "rule_id":findings[0]["id"],"line":findings[0]["line"],"col":findings[0]["col"]
        }])
    );
    let recursive = &rows[0]["call_paths"][0];
    assert_eq!(recursive["inclusive_ns"], 3_000_000);
    assert_eq!(recursive["locations"][0]["function"], "run");
    assert_eq!(recursive["locations"][1]["function"], "burn");
    assert_eq!(recursive["locations"][2]["function"], "burn");
    // An unresolved intermediate frame breaks the path, avoiding a false edge.
    let partial = &rows[0]["call_paths"][1];
    assert_eq!(partial["truncated"], true);
    assert_eq!(partial["locations"].as_array().unwrap().len(), 1);
    assert_eq!(partial["locations"][0]["function"], "burn");
    let paths = rows[2]["call_paths"].as_array().unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0]["inclusive_ns"], 2_000_000);
    assert_eq!(paths[0]["truncated"], false);
    let locations = paths[0]["locations"].as_array().unwrap();
    assert_eq!(locations.len(), 2);
    for (location, row) in locations.iter().zip(&rows[1..]) {
        for key in ["function", "path", "line"] {
            assert_eq!(location[key], row[key]);
        }
    }
    let sarif = app.scan("sarif", "rebuild", &["--performance"]);
    let run = &sarif["runs"][0];
    assert_eq!(run["properties"]["cpuProfiles"], report["cpu_profiles"]);
    assert_eq!(run["results"].as_array().unwrap().len(), 1);
    assert_eq!(app.full("auto"), report);
    let filtered = app.scan(
        "json",
        "auto",
        &["--performance", "--min-confidence", "high"],
    );
    assert_eq!(filtered["findings"], json!([]));
    let mut measured = cpu.clone();
    measured["hotspots"][2]["finding_ids"] = json!([]);
    measured["hotspots"][2]["rule_ids"] = json!([]);
    measured["hotspots"][2]
        .as_object_mut()
        .unwrap()
        .remove("sites");
    assert_eq!(profile(&filtered), &measured);
}

#[test]
fn measurement_only_requires_a_manifest_and_full_review_and_does_not_fail_ci() {
    let app = Project::new();
    app.write("app.py", BURN);
    app.write(PROFILE, &simple_capture().to_string());
    assert!(app.full("auto").get("cpu_profiles").is_none());
    app.bind(&["app.py"]);
    let expected = app.scan("json", "auto", &["--performance", "--fail-on", "LOW"]);
    assert_eq!(expected["findings"], json!([]));
    assert_eq!(profile(&expected)["hotspots"][0]["function"], "burn");
    for mode in ["full", "cfg", "taint"] {
        let report = app.scan("json", "auto", &["--performance", "--mode", mode]);
        assert_eq!(profile(&report), profile(&expected));
    }
    let all = app.scan("json", "auto", &["--all-domains"]);
    assert_eq!(profile(&all), profile(&expected));
    unavailable(
        &app.scan("json", "auto", &["--performance", "--mode", "ast"]),
        "unsupported",
    );
    for args in [
        &[][..],
        &["--all"],
        &["--no-performance"],
        &["--all-domains", "--no-performance"],
    ] {
        let report = app.scan("json", "auto", args);
        assert!(report.get("cpu_profiles").is_none(), "{args:?}");
        let sarif = app.scan("sarif", "auto", args);
        assert!(sarif["runs"][0]["properties"].get("cpuProfiles").is_none());
    }
}

#[test]
fn duplicate_names_require_matching_paths_spans_and_symbols() {
    let app = Project::new();
    app.write("one/task.py", BURN);
    app.write("two/task.py", BURN);
    app.write(
        "tasks.js",
        "class A { burn(n) { return n; } } class B { burn(n) { return n; } }\n",
    );
    let data = capture(
        json!([
            {"name": "burn", "file": "one/task.py", "line": 2},
            {"name": "burn", "file": "two/task.py", "line": 2},
            {"name": "burn", "file": "tasks.js", "line": 1},
            {"name": "burn", "file": "elsewhere/task.py", "line": 2},
            {"name": PRIVATE, "file": "one/task.py", "line": 2},
            {"name": "burn", "file": "two/task.py", "line": 99},
            {"name": "burn", "file": "tasks.js", "line": 1, "col": 24}
        ]),
        json!([[0], [1], [2], [3], [4], [5], [6]]),
        &[1, 3, 2, 2, 1, 1, 2],
    );
    app.write(PROFILE, &data.to_string());
    app.bind(&["one/task.py", "two/task.py", "tasks.js"]);
    let report = app.replay();
    let cpu = profile(&report);
    assert_eq!(cpu["status"], "ready", "{cpu}");
    assert_eq!(cpu["ambiguous_frames"], 1, "{cpu}");
    assert_eq!(cpu["unmatched_frames"], 3);
    assert_eq!(cpu["unattributed_ns"], 6_000_000);
    let rows = cpu["hotspots"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["path"], "two/task.py");
    assert_eq!(rows[0]["exclusive_ns"], 3_000_000);
    assert_eq!(rows[1]["path"], "tasks.js");
    assert_eq!(rows[1]["col"], 11);
    assert_eq!(rows[1]["exclusive_ns"], 2_000_000);
    assert_eq!(rows[2]["path"], "one/task.py");
    assert_eq!(rows[2]["exclusive_ns"], 1_000_000);
}

#[test]
fn source_and_capture_edits_invalidate_warm_results_until_rebound() {
    let app = Project::new();
    app.write("app.py", BURN);
    app.write("other.py", "def add(n):\n    return n + 1\n");
    let files = ["app.py", "other.py"];
    let mut data = capture(
        json!([
            {"name": "burn", "file": "app.py", "line": 2},
            {"name": "add", "file": "other.py", "line": 2}
        ]),
        json!([[0], [1]]),
        &[4, 1],
    );
    app.write(PROFILE, &data.to_string());
    app.bind(&files);
    let first = app.replay();
    assert_eq!(profile(&first)["hotspots"][0]["function"], "burn");
    app.write("app.py", "def burn(n):\n    return n + n\n");
    unavailable(&app.replay(), "stale");
    app.bind(&files);
    assert_eq!(profile(&app.full("auto"))["status"], "ready");
    data["profiles"][0]["weights"] = json!([1, 4]);
    app.write(PROFILE, &data.to_string());
    unavailable(&app.replay(), "stale");
    app.bind(&files);
    let changed = app.replay();
    assert_eq!(profile(&changed)["hotspots"][0]["function"], "add");
    assert_eq!(app.verify(), changed);
    app.write("new.py", "def extra():\n    return 0\n");
    unavailable(&app.replay(), "stale");
    fs::remove_file(app.root.join("new.py")).unwrap();
    assert_eq!(app.full("auto"), changed);
    fs::remove_file(app.root.join(PROFILE)).unwrap();
    unavailable(&app.full("auto"), "stale");
    fs::remove_file(app.root.join(MANIFEST)).unwrap();
    assert!(app.full("auto").get("cpu_profiles").is_none());
}

#[test]
fn malformed_manifests_and_non_time_profiles_never_rank() {
    let app = Project::new();
    app.write("app.py", BURN);
    let mut data = simple_capture();
    data["profiles"][0]["unit"] = json!("bytes");
    app.write(PROFILE, &data.to_string());
    app.bind(&["app.py"]);
    unavailable(&app.full("auto"), "invalid");
    app.write(MANIFEST, PRIVATE);
    unavailable(&app.full("auto"), "invalid");

    app.write(PROFILE, &simple_capture().to_string());
    app.bind(&["app.py"]);
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(app.root.join(MANIFEST)).unwrap()).unwrap();
    manifest["metric"] = json!("wall_time");
    app.write(MANIFEST, &manifest.to_string());
    unavailable(&app.full("auto"), "unsupported");
}

#[test]
fn synthetic_names_and_invalid_locations_cannot_steal_samples() {
    let app = Project::new();
    app.write(
        "sub/x.js",
        "class X { foo() { return 1; } 'foo'() { return 2; } }\n",
    );
    app.write(
        "app.py",
        "def outer(n):\n    def inner(x):\n        return x*x\n    return inner(n)\n",
    );
    let data = capture(
        json!([
            {"name":"X.foo","file":"sub/x.js","line":1},
            {"name":"foo","file":"sub/x.js","line":1},
            {"name":"<anon#1>","file":"sub/x.js","line":1},
            {"name":"foo","file":"sub/x.js","line":1, "col":12},
            {"name":"outer","file":"app.py","line":3},
            {"name":"outer","file":"app.py","line":2, "col":200},
            {"name":"inner","file":"app.py","line":3}
        ]),
        json!([[0], [1], [2], [3], [4], [5], [6]]),
        &[3, 3, 3, 1, 3, 3, 2],
    );
    app.write(PROFILE, &data.to_string());
    app.bind(&["sub/x.js", "app.py"]);
    let report = app.replay();
    let cpu = profile(&report);
    assert_eq!(cpu["ambiguous_frames"], 2, "{cpu}");
    assert_eq!(cpu["unmatched_frames"], 3);
    assert_eq!(cpu["unattributed_ns"], 15_000_000);
    assert_eq!(cpu["hotspots"].as_array().unwrap().len(), 2);
    assert_eq!(cpu["hotspots"][0]["exclusive_ns"], 2_000_000);
    assert_eq!(cpu["hotspots"][1]["exclusive_ns"], 1_000_000);
}

impl Project {
    fn generate(&self, path: &str, workload: &str, args: &[&str]) -> assert_cmd::Command {
        let mut command = cargo_bin_cmd!("nyx");
        command
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("XDG_DATA_HOME", self.home.path().join("data"))
            .args(["cpu-profile", path, "--root"])
            .arg(&self.root)
            .args(["--workload", workload])
            .args(args);
        command
    }

    fn measured(&self, name: &str, unit: &str, weight: u64) {
        let mut input = simple_capture();
        let run = &mut input["profiles"][0];
        run["unit"] = json!(unit);
        run["weights"] = json!([weight]);
        run["endValue"] = json!(weight);
        self.write(name, &input.to_string());
    }

    fn save(&self, name: &str, mut command: assert_cmd::Command) {
        let result = command.assert().success();
        let manifest = std::str::from_utf8(&result.get_output().stdout).unwrap();
        assert!(!manifest.contains(PRIVATE));
        self.write(name, manifest);
    }
}

#[test]
fn compares_independent_cpu_runs_and_drops_only_a_changed_baseline() {
    let app = Project::new();
    app.write("app.py", "def burn(n):\n    return n ** 2\n");
    let older = "old.speedscope.json";
    let repeat = "old2.speedscope.json";
    let workload = "fixed-input";
    app.measured(older, "milliseconds", 12);
    app.measured(repeat, "milliseconds", 8);
    app.save(
        "before.json",
        app.generate(older, workload, &["--repeat", repeat, "--environment", "A"]),
    );
    app.write("app.py", BURN);
    app.measured(PROFILE, "microseconds", 4000);
    app.measured("next.speedscope.json", "nanoseconds", 6_000_000);
    let compare = ["--environment", "A", "--before", "before.json"];
    app.generate(PROFILE, "other-input", &compare)
        .assert()
        .failure();
    app.generate(
        PROFILE,
        workload,
        &["--environment", "B", "--before", "before.json"],
    )
    .assert()
    .failure();
    app.generate(PROFILE, workload, &["--before", "before.json"])
        .assert()
        .failure();
    app.generate(older, workload, &compare).assert().failure();
    app.save(MANIFEST, app.generate(PROFILE, workload, &compare));
    let single = app.full("auto");
    let result = &profile(&single)["comparison"];
    assert_eq!(result["change_percent"], -60.0);
    assert!(
        result["uncertainty"]
            .as_str()
            .unwrap()
            .contains("only one run")
    );
    app.save(
        MANIFEST,
        app.generate(
            PROFILE,
            workload,
            &[
                "--repeat",
                "next.speedscope.json",
                "--environment",
                "A",
                "--before",
                "before.json",
            ],
        ),
    );
    let report = app.replay();
    let cpu = profile(&report);
    assert_eq!(cpu["total_ns"], 10_000_000);
    assert_eq!(cpu["hotspots"][0]["exclusive_ns"], 10_000_000);
    let result = &cpu["comparison"];
    assert_eq!(result["change_percent"], -50.0);
    assert_eq!(result["before_ns"], 10_000_000);
    assert_eq!(result["after_ns"], 5_000_000);
    assert_eq!(result["before_runs"], 2);
    assert_eq!(result["after_runs"], 2);
    assert_eq!(
        result["uncertainty"],
        "Observed ranges span 8 ms to 12 ms before and 4 ms to 6 ms after."
    );
    let output = app
        .command("console", "auto")
        .arg("--performance")
        .assert()
        .success();
    let text = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        text.contains("10 ms (2 runs) → 5 ms (2 runs)  -50%"),
        "{text}"
    );
    assert!(!text.contains(PRIVATE));

    app.measured(older, "milliseconds", 11);
    let changed = app.full("auto");
    let remaining = profile(&changed);
    assert_eq!(remaining["status"], "ready");
    assert_eq!(remaining["hotspots"], cpu["hotspots"]);
    assert!(remaining.get("comparison").is_none());
    assert!(
        remaining["issue"]
            .as_str()
            .unwrap()
            .contains("Comparison unavailable")
    );
}

#[test]
fn manifest_generator_rejects_invalid_captures_and_combined_overflow() {
    let app = Project::new();
    app.write("app.py", BURN);
    for unit in ["bytes", "none"] {
        app.measured(PROFILE, unit, 10);
        app.generate(PROFILE, "test", &[]).assert().failure();
    }
    app.measured(PROFILE, "milliseconds", 0);
    app.generate(PROFILE, "test", &[]).assert().failure();
    app.measured(PROFILE, "nanoseconds", 1u64 << 52);
    app.generate(PROFILE, "test", &[]).assert().success();
    app.generate(PROFILE, "test", &["--repeat", PROFILE])
        .assert()
        .failure();
    app.generate("../run.speedscope.json", "test", &[])
        .assert()
        .failure();
    app.measured("next.speedscope.json", "nanoseconds", (1u64 << 52) + 1);
    app.generate(PROFILE, "test", &["--repeat", "next.speedscope.json"])
        .assert()
        .failure();
}

#[test]
fn unmodeled_class_fields_and_computed_names_do_not_claim_runtime_symbols() {
    let app = Project::new();
    let source = "class A { burn(n) { return n } } class B { burn = () => 5; }\nconst key='cat'; class X { [key]() { return 1; } }\nfunction known() { return 1; }\nclass C { cook() {} } const other = { 'cook'() {} };\nconst numeric = { 42() {} };\n";
    app.write("app.js", source);
    app.write("app.ts", source);
    let data = capture(
        json!([
            {"name":"burn","file":"app.js","line":1},
            {"name":"key","file":"app.js","line":2},
            {"name":"burn","file":"app.ts","line":1},
            {"name":"key","file":"app.ts","line":2},
            {"name":"known","file":"app.ts","line":3},
            {"name":"cook","file":"app.js","line":4},
            {"name":"other","file":"app.ts","line":4},
            {"name":"numeric","file":"app.js","line":5}
        ]),
        json!([[0], [1], [2], [3], [4], [5], [6], [7]]),
        &[1, 2, 3, 4, 5, 1, 1, 1],
    );
    app.write(PROFILE, &data.to_string());
    app.bind(&["app.js", "app.ts"]);
    let report = app.replay();
    let cpu = profile(&report);
    assert_eq!(cpu["unattributed_ns"], 13_000_000, "{cpu}");
    assert_eq!(cpu["hotspots"].as_array().unwrap().len(), 1);
    assert_eq!(cpu["hotspots"][0]["function"], "known");
}

#[test]
fn hidden_candidates_do_not_consume_the_cpu_link_limit() {
    let app = Project::new();
    let mut source = "import time\nasync def wait():\n".to_owned();
    for delay in 1..130 {
        source.push_str(&format!(
            "    time.sleep({delay})  # nyx:ignore perf.python.blocking_sleep\n"
        ));
    }
    source.push_str("    time.sleep(130)\n");
    app.write("wait.py", &source);
    let data = capture(
        json!([{"name":"wait","file":"wait.py","line":3}]),
        json!([[0]]),
        &[1],
    );
    app.write(PROFILE, &data.to_string());
    app.bind(&["wait.py"]);
    let report = app.full("off");
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    let sites = &profile(&report)["hotspots"][0]["sites"];
    assert_eq!(sites[0]["line"], 132, "{sites}");
    assert_eq!(sites[0]["index"], 0);
}

#[test]
fn identical_sites_resolve_to_their_own_file_and_remain_stable_as_rank_changes() {
    let app = Project::new();
    let code = "def missing(orders: list[int], customers: list[int]):\n    for order in orders:\n        if order not in customers:\n            pass\n";
    for name in ["a.py", "b.py"] {
        app.write(name, code);
    }
    let before = app.full("off");
    assert_eq!(before["findings"].as_array().unwrap().len(), 2);
    for (weights, first) in [([2, 1], "a.py"), ([1, 2], "b.py")] {
        let data = capture(
            json!([
                {"name":"missing","file":"a.py","line":3},
                {"name":"missing","file":"b.py","line":3}
            ]),
            json!([[0], [1]]),
            &weights,
        );
        app.write(PROFILE, &data.to_string());
        app.bind(&["a.py", "b.py"]);
        let report = app.full("auto");
        assert_eq!(report["findings"], before["findings"]);
        let hotspots = profile(&report)["hotspots"].as_array().unwrap();
        assert_eq!(hotspots[0]["path"], first);
        assert_eq!(hotspots.len(), 2);
        let sarif = app.scan("sarif", "auto", &["--performance"]);
        assert_eq!(
            sarif["runs"][0]["properties"]["cpuProfiles"],
            report["cpu_profiles"]
        );
        for h in hotspots {
            assert_eq!(h["sites"].as_array().unwrap().len(), 1);
            let site = &h["sites"][0];
            let index = site["index"].as_u64().unwrap() as usize;
            assert_eq!(h["path"], site["path"]);
            assert_eq!(site["finding_id"], report["findings"][index]["finding_id"]);
            assert_eq!(
                sarif["runs"][0]["results"][index]["locations"][0]["physicalLocation"]["artifactLocation"]
                    ["uri"],
                site["path"]
            );
        }
    }
}
