//! Go package resolution and replay through the public scanner.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const SEARCH: &str = "perf.go.repeated_linear_search";
const HELPER: &str = r#"package lookup
import seq "slices"
func Contains(keys []int, x int) bool { return seq.Contains(keys, x) }
"#;

struct App(TempDir);

impl App {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn write(&self, file: &str, source: &str) {
        let path = self.0.path().join("app").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }

    fn scan(&self, index: &str) -> Vec<Value> {
        let home = self.0.path();
        let output = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--performance",
                "--quiet",
                "--no-verify",
                "--format",
                "json",
                "--index",
                index,
            ])
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"] == SEARCH)
            .cloned()
            .collect()
    }
}

#[test]
fn only_unique_top_level_functions_in_the_callers_package_survive_replay() {
    let app = App::new();
    app.write(
        "lookup/run.go",
        "package lookup
func run(rows []int, keys []int) {
    for _, x := range rows { Contains(keys, x) }
}
",
    );
    app.write("lookup/search.go", HELPER);
    app.write("unrelated/search.go", HELPER);
    app.write(
        "lookup/search_test.go",
        &HELPER.replace("package lookup", "package lookup_test"),
    );
    let fresh = app.scan("off");
    let [finding] = fresh.as_slice() else {
        panic!("{fresh:?}")
    };
    assert_eq!(finding["line"], 3);
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "len(rows) × len(keys)");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "lookup/run.go");
    assert_eq!(trace[1]["path"], "lookup/search.go");
    assert_eq!(trace[1]["function"], "Contains");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(app.scan("rebuild"), fresh);
    assert_eq!(app.scan("auto"), fresh);

    // The duplicate has no performance facts of its own.
    app.write(
        "lookup/second.go",
        "package lookup
func Contains(keys []int, x int) bool { return false }
",
    );
    assert!(app.scan("auto").is_empty());
    app.write("lookup/second.go", "package lookup\n");
    assert_eq!(app.scan("auto"), fresh);
    app.write(
        "lookup/search.go",
        &HELPER.replace("package lookup", "package other"),
    );
    assert!(app.scan("auto").is_empty());
    app.write(
        "lookup/search.go",
        &HELPER.replace("func Contains", "type Set struct{}\nfunc (Set) Contains"),
    );
    assert!(app.scan("auto").is_empty());
    app.write("lookup/search.go", HELPER);
    assert_eq!(app.scan("auto"), fresh);
    app.write("lookup/search_test.go", HELPER);
    app.write("lookup/search.go", "package lookup\n");
    assert!(app.scan("auto").is_empty());
}

#[test]
fn relative_import_alias_and_local_function_value_forward_reordered_parameters() {
    let app = App::new();
    app.write("lookup/search.go", HELPER);
    app.write("jobs/lookup/search.go", HELPER);
    app.write(
        "jobs/run.go",
        r#"package jobs
import keys "../lookup"
func accepts(x int, values []int) bool {
    check := keys.Contains
    return check(values, x)
}
func run(rows []int, keys []int) {
    for _, x := range rows { accepts(x, keys) }
}
"#,
    );
    let findings = app.scan("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "len(rows) × len(keys)");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 3);
    assert_eq!(trace[0]["function"], "run");
    assert_eq!(trace[1]["function"], "accepts");
    assert_eq!(trace[2]["path"], "lookup/search.go");
}

#[test]
fn only_the_exact_root_module_binds_imported_functions_on_warm_scans() {
    let app = App::new();
    let manifest = "module example.org/service\n\ngo 1.22\n";
    app.write("go.mod", manifest);
    app.write("lookup/search.go", HELPER);
    app.write(
        "jobs/run.go",
        r#"package jobs
import api "example.org/service/lookup"
func run(rows []int, keys []int) {
    for _, x := range rows { api.Contains(keys, x) }
}
func shadow(rows []int, keys []int, api interface{ Contains([]int, int) bool }) {
    for _, x := range rows { api.Contains(keys, x) }
}
"#,
    );
    let clean = app.scan("off");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(finding["evidence"]["performance"]["function"], "run");
    assert_eq!(app.scan("rebuild"), clean);
    app.write("go.mod", "module example.org/other\n");
    assert!(app.scan("auto").is_empty());
    app.write("go.mod", manifest);
    assert_eq!(app.scan("auto"), clean);
    app.write("lookup/go.mod", "module example.org/service/lookup\n");
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());
}

#[test]
fn lexical_shadowing_reassignment_and_dynamic_dispatch_block_links() {
    let app = App::new();
    app.write("lookup/search.go", HELPER);
    app.write(
        "lookup/run.go",
        "package lookup
func direct(rows []int, keys []int) {
    Contains := Contains
    var check = Contains
    for _, x := range rows { check(keys, x) }
}
func shadow(rows []int, keys []int, Contains func([]int, int) bool) {
    for _, x := range rows { Contains(keys, x) }
}
func writes(rows []int, keys []int, other func([]int, int) bool) {
    check := Contains
    check = other
    for _, x := range rows { check(keys, x) }
}
func redeclared(rows []int, keys []int, other func([]int, int) bool) {
    check := Contains
    check, ok := other, true
    if ok {
        for _, x := range rows { check(keys, x) }
    }
}
func captured(rows []int, keys []int, other func([]int, int) bool) {
    check := Contains
    change := func() { check = other }
    change()
    for _, x := range rows { check(keys, x) }
}
func escaped(rows []int, keys []int, other func([]int, int) bool) {
    check := Contains
    p := &check
    *p = other
    for _, x := range rows { check(keys, x) }
}
func dispatch(rows []int, keys []int, s interface{ Contains([]int, int) bool }) {
    for _, x := range rows { s.Contains(keys, x) }
}
",
    );
    app.write(
        "jobs/unrelated.go",
        r#"package jobs
import lookup "example.org/external/lookup"
func foreign(rows []int, keys []int) {
    for _, x := range rows { lookup.Contains(keys, x) }
}
"#,
    );
    let findings = app.scan("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    assert_eq!(finding["evidence"]["performance"]["function"], "direct");
}

#[test]
fn filter_can_append_to_its_own_output_while_searching_a_separate_slice() {
    let app = App::new();
    app.write("search.go", HELPER);
    let body = r#"package lookup
func missing(rows, keys []int) []int {
    var out []int
    for _, row := range rows {
        if !Contains(keys, row) {
            out = append(out, row)
        }
    }
    return out
}
"#;
    for init in [
        "var out []int",
        "out := make([]int, 0, len(rows))",
        "out := []int{}",
    ] {
        app.write("report.go", &body.replace("var out []int", init));
        let findings = app.scan("auto");
        let [hit] = findings.as_slice() else {
            panic!("{init}: {findings:?}")
        };
        let work = &hit["evidence"]["performance"];
        assert_eq!(work["work_bound"], "len(rows) × len(keys)");
        assert_eq!(work["trace"][1]["function"], "Contains");
    }
    for control in [
        body.replace("var out []int", "out := keys"),
        body.replace("out = append(out, row)", "keys = append(keys, row)"),
        body.replace(
            "rows, keys []int",
            "rows, keys []int, append func([]int, int) []int",
        ),
        body.replace(
            "out = append(out, row)",
            "alter(keys); out = append(out, row)",
        ),
        body.replace("var out []int", "var out []int; out = keys"),
        body.replace("var out []int", "var out []int; out = rows[:0]"),
        body.replace("var out []int", "")
            .replace("package lookup", "package lookup\nvar out []int"),
        body.replace(
            "if !Contains(keys, row) {",
            "out = rows[:0]; if !Contains(keys, row) {",
        ),
    ] {
        app.write("report.go", &control);
        assert!(app.scan("auto").is_empty(), "{control}");
    }
}
