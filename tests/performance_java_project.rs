//! Exact Java helper calls through the public scanner and the project cache.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const SEARCH: &str = "perf.java.repeated_linear_search";
const HELPER: &str = "package example.lookup;
import java.util.List;
public class Search {
    public static boolean has(List<Integer> keys, Integer x) { return keys.contains(x); }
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
            .filter(|d| d["id"] == SEARCH)
            .cloned()
            .collect()
    }
}

#[test]
fn same_arity_overloads_keep_independent_review_decisions() {
    let app = App::new();
    app.write("lookup/Search.java", HELPER);
    let caller = "package example.jobs;
import java.util.List;
import example.lookup.Search;
class Job {
    void run(List<Integer> rows, List<Integer> keys, int length) {
        for (Integer x : rows) { Search.has(keys, x); }
    }
    void run(List<Integer> rows, List<Integer> keys, String data) {
        for (Integer x : rows) { Search.has(keys, x); }
    }
}";
    app.write("jobs/Job.java", caller);
    let clean = app.scan("off");
    assert_eq!(clean.len(), 2, "{clean:?}");
    assert_ne!(clean[0]["finding_id"], clean[1]["finding_id"]);
    assert_eq!(app.scan("rebuild"), clean);
    assert_eq!(app.scan("auto"), clean);
    let second = clean.iter().find(|d| d["line"] == 9).unwrap();
    app.write(
        "jobs/Job.java",
        &caller
            .replacen("Search.has(keys, x);", "continue;", 1)
            .replace("class Job {", "class Job {\n    void unrelated() {}"),
    );
    let edited = app.scan("auto");
    assert_eq!(edited.len(), 1);
    assert_eq!(edited[0]["finding_id"], second["finding_id"]);
    assert_eq!(app.scan("off"), edited);
}

#[test]
fn exact_import_and_overload_checks_survive_helper_only_edits() {
    let app = App::new();
    app.write(
        "jobs/Job.java",
        "package example.jobs;
import java.util.List;
import example.lookup.Search;
class Job {
    void run(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { Search.has(keys, x); }
    }
}",
    );
    app.write("lookup/Search.java", HELPER);
    app.write(
        "other/Search.java",
        &HELPER.replace("example.lookup", "other"),
    );
    let clean = app.scan("off");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(finding["line"], 6);
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "len(rows) × len(keys)");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "jobs/Job.java");
    assert_eq!(trace[0]["function"], "Job.run");
    assert_eq!(trace[1]["path"], "lookup/Search.java");
    assert_eq!(trace[1]["function"], "Search.has");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(app.scan("rebuild"), clean);
    assert_eq!(app.scan("auto"), clean);

    // A class with no exported work in another package must not hide
    // the explicitly imported definition.
    let cheap = HELPER.replace("keys.contains(x)", "false");
    app.write(
        "other/Search.java",
        &cheap.replace("example.lookup", "other"),
    );
    assert_eq!(app.scan("auto"), clean);
    assert_eq!(app.scan("off"), clean);

    for change in [
        HELPER.replace("example.lookup", "example.moved"),
        HELPER.replace("public static", "public"),
        HELPER.replace("public static", "private static"),
        HELPER.replace("public class", "class"),
        HELPER.replace("keys.contains(x)", "false"),
        // The overload has no performance facts of its own.
        HELPER.replace(
            "class Search {",
            "class Search {
    public static boolean has(List<Integer> keys, String x) { return false; }",
        ),
    ] {
        app.write("lookup/Search.java", &change);
        assert!(app.scan("auto").is_empty(), "{change}");
    }
    app.write("lookup/Search.java", HELPER);
    assert_eq!(app.scan("auto"), clean);
    app.write("duplicate/Search.java", &cheap);
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());
    app.write(
        "duplicate/Search.java",
        &cheap.replace("example.lookup", "another"),
    );
    assert_eq!(app.scan("auto"), clean);
}

#[test]
fn private_static_wrapper_reorders_arguments_before_a_static_import() {
    let app = App::new();
    app.write("lookup/Search.java", HELPER);
    app.write(
        "jobs/Job.java",
        "package example.jobs;
import java.util.List;
import static example.lookup.Search.has;
class Job {
    private static boolean accepts(Integer x, List<Integer> values) {
        return has(values, x);
    }
    void run(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { accepts(x, keys); }
    }
}",
    );
    let findings = app.scan("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "len(rows) × len(keys)");
    let trace: Vec<_> = work["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|frame| frame["function"].as_str().unwrap())
        .collect();
    assert_eq!(trace, ["Job.run", "Job.accepts", "Search.has"]);
}

#[test]
fn same_class_instance_helpers_require_the_current_object_and_fixed_dispatch() {
    let app = App::new();
    app.write(
        "Jobs.java",
        "import java.util.List;
class Job {
    private boolean has(List<Integer> keys, Integer x) { return keys.contains(x); }
    final boolean known(List<Integer> keys, Integer x) { return keys.contains(x); }
    boolean check(List<Integer> keys, Integer x) { return keys.contains(x); }
    void explicit(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { this.has(keys, x); }
    }
    void implicit(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { known(keys, x); }
    }
    void virtual(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { this.check(keys, x); }
    }
    void other(List<Integer> rows, List<Integer> keys, Job worker) {
        for (Integer x : rows) { worker.known(keys, x); }
    }
}
final class Closed {
    boolean check(List<Integer> keys, Integer x) { return keys.contains(x); }
    void run(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { check(keys, x); }
    }
}",
    );
    let findings = app.scan("off");
    let mut paths: Vec<_> = findings
        .iter()
        .map(|finding| {
            let trace = &finding["evidence"]["performance"]["trace"];
            (
                trace[0]["function"].as_str().unwrap(),
                trace[1]["function"].as_str().unwrap(),
            )
        })
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            ("Closed.run", "Closed.check"),
            ("Job.explicit", "Job.has"),
            ("Job.implicit", "Job.known"),
        ]
    );
}

#[test]
fn class_calls_use_the_declared_package_and_reject_value_receivers() {
    let app = App::new();
    app.write(
        "lookup/Search.java",
        &HELPER.replace("public static", "static"),
    );
    app.write(
        "lookup/Job.java",
        "package example.lookup;
import java.util.List;
class Job {
    void direct(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { Search.has(keys, x); }
    }
    void qualified(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { example.lookup.Search.has(keys, x); }
    }
    void shadow(List<Integer> rows, List<Integer> keys, Other Search) {
        for (Integer x : rows) { Search.has(keys, x); }
    }
    void local(List<Integer> rows, List<Integer> keys, Other other) {
        Other Search = other;
        for (Integer x : rows) { Search.has(keys, x); }
    }
    void dynamic(List<Integer> rows, List<Integer> keys, Other other) {
        for (Integer x : rows) { other.has(keys, x); }
    }
    void prefix(List<Integer> rows, List<Integer> keys, Other example) {
        for (Integer x : rows) { example.lookup.Search.has(keys, x); }
    }
}
class WithField {
    Other Search;
    void run(List<Integer> rows, List<Integer> keys) {
        for (Integer x : rows) { Search.has(keys, x); }
    }
}",
    );
    let findings = app.scan("off");
    let mut callers: Vec<_> = findings
        .iter()
        .map(|d| d["evidence"]["performance"]["function"].as_str().unwrap())
        .collect();
    callers.sort_unstable();
    assert_eq!(callers, ["Job.direct", "Job.qualified"]);
}

#[test]
fn unresolved_bare_names_conflicts_and_static_import_shadowing_do_not_link() {
    let app = App::new();
    app.write("lookup/Search.java", HELPER);
    app.write(
        "other/Search.java",
        &HELPER.replace("example.lookup", "other"),
    );
    for (class, imports, member, target) in [
        ("Bare", "", "", "has"),
        ("WrongPackage", "", "", "Search.has"),
        (
            "Wildcard",
            "import static example.lookup.Search.*;",
            "",
            "has",
        ),
        (
            "Conflicting",
            "import example.lookup.Search; import other.Search;",
            "",
            "Search.has",
        ),
        (
            "Ambiguous",
            "import static example.lookup.Search.has; import static other.Search.has;",
            "",
            "has",
        ),
        (
            "Own",
            "import static example.lookup.Search.has;",
            "static boolean has(List<Integer> keys, Integer x) { return false; }",
            "has",
        ),
        (
            "Inherited extends Base",
            "import static example.lookup.Search.has;",
            "",
            "has",
        ),
    ] {
        app.write(
            &format!("jobs/{}.java", class.split_whitespace().next().unwrap()),
            &format!(
                "package example.jobs;
import java.util.List;
{imports}
class {class} {{
    {member}
    void run(List<Integer> rows, List<Integer> keys) {{
        for (Integer x : rows) {{ {target}(keys, x); }}
    }}
}}"
            ),
        );
    }
    assert!(app.scan("off").is_empty());
}
