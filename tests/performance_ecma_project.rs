//! Binding and replay through the public scanner, including helper-only edits.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const JS: &str = "perf.javascript.repeated_linear_search";
const TS: &str = "perf.typescript.repeated_linear_search";
const HELPER: &str = "function contains(keys: readonly number[], x: number) {
    return keys.includes(x);
}
";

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

    fn scans(&self, index: &str) -> Vec<Value> {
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
            .filter(|d| matches!(d["id"].as_str(), Some(JS | TS)))
            .cloned()
            .collect()
    }
}

#[test]
fn renamed_exports_follow_the_exact_module_across_indexed_edits() {
    let app = App::new();
    app.write(
        "jobs/run.ts",
        "import { has as check } from '../lookup.js';
export function run(rows: readonly number[], keys: readonly number[]) {
    for (const x of rows) { check(keys, x); }
}",
    );
    let exported = format!("{HELPER}export {{ contains as has }};");
    app.write("lookup.ts", &exported);
    app.write("jobs/lookup.ts", &exported);
    let clean = app.scans("off");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(finding["id"], TS);
    assert_eq!(finding["line"], 3);
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "rows.length × keys.length");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "jobs/run.ts");
    assert_eq!(trace[1]["path"], "lookup.ts");
    assert_eq!(trace[1]["function"], "contains");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(app.scans("rebuild"), clean);
    assert_eq!(app.scans("auto"), clean);

    // Same function body, but no longer exported under the imported name.
    app.write("lookup.ts", &format!("export {HELPER}"));
    assert!(app.scans("auto").is_empty());
    app.write("lookup.ts", &exported);
    assert_eq!(app.scans("auto"), clean);
    app.write("lookup.ts", &format!("{exported}\ncontains = other;"));
    assert!(app.scans("auto").is_empty());
}

#[test]
fn namespace_and_default_imports_rebind_the_cost_through_a_wrapper() {
    let app = App::new();
    app.write(
        "jobs.ts",
        "import check from './filter';
function run(rows: number[], keys: number[]) {
    for (const x of rows) { check(x, keys); }
}",
    );
    app.write(
        "filter/index.ts",
        "import * as lookup from '../helpers';
const matchKey = lookup.contains;
export default function accepts(x: number, values: number[]) {
    return matchKey(values, x);
}",
    );
    app.write("helpers.ts", &format!("export {HELPER}"));
    let findings = app.scans("auto");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "rows.length × keys.length");
    let trace: Vec<_> = work["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|frame| frame["function"].as_str().unwrap())
        .collect();
    assert_eq!(trace, ["run", "accepts", "contains"]);
    // A second source matters even if it has no functions to review.
    app.write("helpers/index.ts", "export const version = 1;");
    assert!(app.scans("auto").is_empty());
    assert!(app.scans("off").is_empty());
}

#[test]
fn javascript_imports_and_local_calls_respect_lexical_scope() {
    let app = App::new();
    app.write(
        "helpers.mjs",
        "export default function contains(keys, x) {
    if (!Array.isArray(keys)) return false;
    return keys.includes(x);
}",
    );
    app.write(
        "jobs.mjs",
        "import find from './helpers.mjs';
function local(keys, x) { return find(keys, x); }
/** @param {number[]} rows */
function run(rows, keys) {
    for (const x of rows) { local(keys, x); }
}
function shadow(rows, keys, find) {
    for (const x of rows) { find(keys, x); }
}
function nested(rows, keys, options) {
    const { find } = options;
    for (const x of rows) { find(keys, x); }
}
function blocked(rows, keys) {
    for (const x of rows) { local(keys, x); }
    function local() { return false; }
}",
    );
    let findings = app.scans("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    assert_eq!(finding["id"], JS);
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["function"], "run");
    assert_eq!(work["trace"][1]["function"], "local");
    assert_eq!(work["trace"][2]["function"], "contains");
}

#[test]
fn no_dispatch_from_an_unimported_name_type_only_import_or_dynamic_call() {
    let app = App::new();
    app.write("helpers.ts", &format!("export {HELPER}"));
    for (file, import, call) in [
        ("unbound", "", "contains(keys, x)"),
        (
            "type",
            "import type { contains } from './helpers';",
            "contains(keys, x)",
        ),
        (
            "typeAlias",
            "import { type contains as test } from './helpers';",
            "test(keys, x)",
        ),
        (
            "package",
            "import { contains } from 'helpers';",
            "contains(keys, x)",
        ),
        (
            "property",
            "import * as api from './helpers';",
            "api['contains'](keys, x)",
        ),
        (
            "spread",
            "import { contains } from './helpers';",
            "contains(keys, ...x)",
        ),
        (
            "optional",
            "import { contains } from './helpers';",
            "contains?.(keys, x)",
        ),
    ] {
        app.write(
            &format!("{file}.ts"),
            &format!(
                "{import}
function run(rows: number[], keys: number[]) {{
    for (const x of rows) {{ {call}; }}
}}"
            ),
        );
    }
    assert!(app.scans("off").is_empty());
}
