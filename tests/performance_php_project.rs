//! Resolve PHP helpers through the scanner, including persisted summaries.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const HELPER: &str = r"<?php
namespace Example\Lookup;
function contains(array $keys, $x): bool { return \in_array($x, $keys, true); }
";
const CLASS: &str = r"<?php
namespace Example\Lookup;
class Search {
    public static function has(array $keys, $x): bool { return \in_array($x, $keys, true); }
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
                "--all",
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
            .filter(|d| d["id"] == "perf.php.repeated_linear_search")
            .cloned()
            .collect()
    }
}

#[test]
fn namespace_edits_and_cheap_duplicates_invalidate_a_warm_function_link() {
    let app = App::new();
    app.write(
        "jobs/Report.php",
        r"<?php
namespace Jobs;
use function Example\Lookup\contains as has;
function run(array $rows, array $keys) {
    foreach ($rows as $x) { HAS($keys, $x); }
}",
    );
    app.write("lookup/Search.php", HELPER);
    app.write(
        "other/Search.php",
        &HELPER.replace(r"Example\Lookup", "Other"),
    );
    let clean = app.scan("off");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(finding["line"], 5);
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "count($rows) × count($keys)");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "jobs/Report.php");
    assert_eq!(trace[0]["function"], "run");
    assert_eq!(trace[1]["path"], "lookup/Search.php");
    assert_eq!(trace[1]["function"], "contains");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(app.scan("rebuild"), clean);
    assert_eq!(app.scan("auto"), clean);

    for change in [
        HELPER.replace(r"Example\Lookup", "Moved"),
        HELPER.replace(r"\in_array($x, $keys, true)", "false"),
        HELPER.replace("array $keys", "array &$keys"),
        HELPER.replace(r"\in_array", "in_array"),
        HELPER.replace(r"\in_array", "in_array").replace(
            "function contains",
            "use function Other\\test as in_array;\nfunction contains",
        ),
    ] {
        app.write("lookup/Search.php", &change);
        assert!(app.scan("auto").is_empty(), "{change}");
    }
    app.write("lookup/Search.php", HELPER);
    assert_eq!(app.scan("auto"), clean);
    let cheap = r"<?php namespace EXAMPLE\lookup; function Contains($k) { return false; }";
    app.write("other/Search.php", cheap);
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());
    app.write(
        "other/Search.php",
        &cheap.replace(r"EXAMPLE\lookup", "Other"),
    );
    assert_eq!(app.scan("auto"), clean);
}

#[test]
fn static_aliases_forward_through_private_self_calls_and_check_visibility() {
    let app = App::new();
    app.write("Search.php", CLASS);
    app.write(
        "Report.php",
        r"<?php
namespace Jobs;
use Example\Lookup\Search as Lookup;
class Report {
    private static function accepts($x, array $values) {
        return lookup::HAS($values, $x);
    }
    public function run(array $rows, array $keys) {
        foreach ($rows as $x) { self::accepts($x, $keys); }
    }
}",
    );
    let clean = app.scan("rebuild");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "count($rows) × count($keys)");
    let trace: Vec<_> = work["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|frame| frame["function"].as_str().unwrap())
        .collect();
    assert_eq!(trace, ["Report::run", "Report::accepts", "Search::has"]);
    for change in [
        CLASS.replace("public static", "public"),
        CLASS.replace("public static", "private static"),
        CLASS.replace("public static", "protected static"),
        CLASS.replace("has(array $keys, $x)", "has(array $keys, ...$x)"),
    ] {
        app.write("Search.php", &change);
        assert!(app.scan("auto").is_empty(), "{change}");
    }
    app.write("Search.php", CLASS);
    assert_eq!(app.scan("auto"), clean);
    app.write(
        "Duplicate.php",
        r"<?php namespace Example\Lookup; class SEARCH { function other() { return false; } }",
    );
    assert!(app.scan("auto").is_empty());
}

#[test]
fn a_class_without_methods_can_invalidate_only_its_static_links() {
    let app = App::new();
    app.write("Search.php", CLASS);
    app.write("functions.php", HELPER);
    app.write(
        "Report.php",
        r"<?php
use Example\Lookup\Search as Lookup;
use function Example\Lookup\contains;
function byClass(array $rows, array $keys) {
    foreach ($rows as $x) { Lookup::has($keys, $x); }
}
function byFunction(array $rows, array $keys) {
    foreach ($rows as $x) { contains($keys, $x); }
}",
    );
    let clean = app.scan("rebuild");
    assert_eq!(clean.len(), 2, "{clean:?}");
    let unaffected: Vec<_> = clean
        .iter()
        .filter(|d| d["evidence"]["performance"]["function"] == "byFunction")
        .cloned()
        .collect();
    assert_eq!(unaffected.len(), 1);

    // The first file has no function summaries at all. The second has
    // another class's method but no method declared in Search.
    for duplicate in [
        r"<?php namespace EXAMPLE\lookup; CLASS /* empty */ SEARCH {}",
        r"<?php namespace Example\Lookup {
    class Cheap { static function has($keys, $x) { return false; } }
    class Search extends Cheap {}
}",
    ] {
        app.write("Duplicate.php", duplicate);
        assert_eq!(app.scan("auto"), unaffected, "{duplicate}");
        assert_eq!(app.scan("off"), unaffected, "{duplicate}");
        app.write(
            "Duplicate.php",
            r"<?php namespace Other; class Search {}
// namespace Example\Lookup; class Search {}
$text = 'namespace Example\Lookup; class Search {}';",
        );
        assert_eq!(app.scan("auto"), clean);
    }
}

#[test]
fn names_are_relative_to_each_namespace_and_its_own_import_table() {
    let app = App::new();
    app.write("functions.php", HELPER);
    app.write("Search.php", CLASS);
    app.write(
        "Report.php",
        r"<?php
namespace Jobs {
    use Example\Lookup\{Search as L, function contains as L};
    function byClass(array $rows, array $keys) {
        foreach ($rows as $x) { L::has($keys, $x); }
    }
    function byFunction(array $rows, array $keys) {
        foreach ($rows as $x) { L($keys, $x); }
    }
}
namespace Jobs {
    use Example\Lookup as Library;
    function separate(array $rows, array $keys) {
        foreach ($rows as $x) { L($keys, $x); }
    }
    function byPrefix(array $rows, array $keys) {
        foreach ($rows as $x) { Library\contains($keys, $x); }
    }
}
namespace Example\Lookup {
    function relative(array $rows, array $keys) {
        foreach ($rows as $x) { namespace\contains($keys, $x); }
    }
    function same(array $rows, array $keys) {
        foreach ($rows as $x) { contains($keys, $x); }
    }
}
namespace {
    function absolute(array $rows, array $keys) {
        foreach ($rows as $x) { \Example\Lookup\Search::has($keys, $x); }
    }
}",
    );
    let findings = app.scan("off");
    let mut callers: Vec<_> = findings
        .iter()
        .map(|finding| {
            let trace = &finding["evidence"]["performance"]["trace"];
            trace[0]["function"]
                .as_str()
                .unwrap()
                .rsplit("::")
                .next()
                .unwrap()
        })
        .collect();
    callers.sort_unstable();
    assert_eq!(
        callers,
        [
            "absolute",
            "byClass",
            "byFunction",
            "byPrefix",
            "relative",
            "same"
        ]
    );
}

#[test]
fn dynamic_calls_conflicts_and_nonpositional_arguments_do_not_link() {
    let app = App::new();
    app.write("functions.php", HELPER);
    app.write("Search.php", CLASS);
    app.write(
        "global.php",
        r"<?php function globHas(array $keys, $x) { return in_array($x, $keys, true); }",
    );
    app.write(
        "Base.php",
        r"<?php namespace Jobs;
class Base {
    public static function has(array $keys, $x) { return \in_array($x, $keys, true); }
}",
    );
    for (i, (imports, call)) in [
        ("", "contains($keys, $x)"),
        ("", "globHas($keys, $x)"),
        ("", "Search::has($keys, $x)"),
        ("", "$contains($keys, $x)"),
        ("", "$obj->has($keys, $x)"),
        ("", "$class::has($keys, $x)"),
        ("", "static::has($keys, $x)"),
        ("", "parent::has($keys, $x)"),
        ("", r"\Example\Lookup\Search::$has($keys, $x)"),
        ("", r"\Example\Lookup\Search::{has}($keys, $x)"),
        ("", r"\Example\Lookup\contains(keys: $keys, x: $x)"),
        ("", r"\Example\Lookup\contains($keys, ...$x)"),
        ("", r"\Example\Lookup\contains($keys)"),
        (r"use Example\Lookup\contains;", "contains($keys, $x)"),
        (
            r"use function Example\Lookup\contains as known; use function Other\contains as KNOWN;",
            "known($keys, $x)",
        ),
        (
            r"use Example\Lookup\Search; use Other\Search;",
            "Search::has($keys, $x)",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        app.write(
            &format!("Run{i}.php"),
            &format!(
                r"<?php namespace Jobs;
{imports}
class Run{i} extends Base {{
    public static function run(array $rows, array $keys, $class, $obj, $contains, $has) {{
        foreach ($rows as $x) {{ {call}; }}
    }}
}}"
            ),
        );
    }
    assert!(app.scan("off").is_empty());
}

#[test]
fn only_explicit_global_builtins_and_resolved_user_functions_contribute_costs() {
    let app = App::new();
    app.write(
        "calls.php",
        r"<?php namespace Jobs;
use function in_array as present;
function explicit(array $keys, $x) { return present($x, $keys, true); }
function fallback(array $keys, $x) { return in_array($x, $keys, true); }
function run(array $rows, array $keys) {
    foreach ($rows as $x) { explicit($keys, $x); }
}
function other(array $rows, array $keys) {
    foreach ($rows as $x) { fallback($keys, $x); }
}",
    );
    app.write(
        "shadow.php",
        r"<?php namespace Jobs; function IN_ARRAY($x, $keys, $strict) { return false; }",
    );
    let findings = app.scan("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let trace = &finding["evidence"]["performance"]["trace"];
    assert_eq!(trace[0]["function"], "run");
    assert_eq!(trace[1]["function"], "explicit");
}

#[test]
fn cached_helpers_and_skipped_nested_mutations_cannot_export_a_scan() {
    let app = App::new();
    app.write(
        "cached.php",
        r"<?php
class Lookup {public static $saved;}
function has(array $keys, $x) { return Lookup::$saved ??= in_array($x, $keys, true); }
function present(array $keys, $x) { return in_array($x, $keys, true); }
function cached(array $rows, array $keys) { foreach ($rows as $x) has($keys,$x); }
function mutated(array $rows, array $keys) {
    foreach ($rows as $x) {
        try { array_push($keys,$x); } catch (Exception $e) {}
        present($keys,$x);
    }
}",
    );
    assert!(app.scan("off").is_empty());
    assert!(app.scan("auto").is_empty());
}
