//! Django helper queries stay in database review, including on warm scans.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path};
use tempfile::TempDir;

const RULE: &str = "perf.django.query_in_loop";
const DATABASE: &[&str] = &["--database", "--no-performance"];
const CALLER: &str = "from repository import lookup

def report(rows: list[int]):
    for row in rows:
        account = lookup(row)
";
const HELPER: &str = "from shop.models import Account

def lookup(key: int):
    return Account.objects.get(pk=key)
";

struct Project(TempDir);

impl Project {
    fn new(caller: &str, helper: &str) -> Self {
        let app = Self(tempfile::tempdir().unwrap());
        fs::create_dir(app.0.path().join("app")).unwrap();
        app.write("reports.py", caller);
        app.write("repository.py", helper);
        app
    }

    fn write(&self, path: &str, source: &str) {
        fs::write(self.0.path().join("app").join(path), source).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str], count: usize) -> Value {
        let home = self.0.path();
        let result = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--no-verify",
                "--quiet",
                "--format",
                "json",
                "--all",
                "--index",
                index,
            ])
            .args(flags)
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), count, "{flags:?}: {report}");
        assert!(findings.iter().all(|d| d["id"] == RULE), "{report}");
        assert!(report.get("performance_advisories").is_none(), "{report}");
        report
    }
}

#[test]
fn database_review_traces_aliased_helpers_from_the_loop_to_the_query() {
    const REPORT: &str = "from service import fetch as load

def report(rows: list[int]):
    for row in rows:
        account = load(row)
";
    const SERVICE: &str = "import repository as repo

def fetch(account_id: int):
    return repo.lookup(account_id)
";
    let app = Project::new(REPORT, HELPER);
    app.write("service.py", SERVICE);
    let report = app.scan("off", DATABASE, 1);
    let d = &report["findings"][0];
    assert!(Path::new(d["path"].as_str().unwrap()).ends_with("reports.py"));
    let work = &d["evidence"]["performance"];
    assert_eq!(work["function"], "report");
    assert_eq!(work["loop_span"]["line"], 4);
    assert_eq!(work["iteration_bound"], "len(rows)");
    assert_eq!(work["work_bound"], "len(rows)");
    assert_eq!(work["work_unit"], "query executions");
    assert!(!work["suggestion"].as_str().unwrap().is_empty());
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 3);
    for (frame, file, function, source, expression) in [
        (&trace[0], "reports.py", "report", REPORT, "load(row)"),
        (
            &trace[1],
            "service.py",
            "fetch",
            SERVICE,
            "repo.lookup(account_id)",
        ),
        (
            &trace[2],
            "repository.py",
            "lookup",
            HELPER,
            "Account.objects.get(pk=key)",
        ),
    ] {
        assert!(Path::new(frame["path"].as_str().unwrap()).ends_with(file));
        assert_eq!(frame["function"], function);
        let span = &frame["span"];
        let start = span["start"].as_u64().unwrap() as usize;
        let end = span["end"].as_u64().unwrap() as usize;
        assert_eq!(&source[start..end], expression);
        assert_eq!(span["line"], source[..start].matches('\n').count() + 1);
        assert_eq!(
            span["col"],
            source[..start].rsplit('\n').next().unwrap().len() + 1
        );
    }
    assert_eq!(d["line"], trace[0]["span"]["line"]);
    assert_eq!(d["col"], trace[0]["span"]["col"]);
    assert_eq!(work["operation_span"], trace[2]["span"]);
    for flags in [&["--database"][..], &["--all-domains"]] {
        let enabled = app.scan("auto", flags, 1);
        assert_eq!(enabled["findings"][0]["evidence"]["performance"], *work);
    }
    app.scan("auto", &["--performance"], 0);
    app.scan("auto", &[], 0);
}

#[test]
fn direct_queries_keep_one_database_diagnostic() {
    let app = Project::new(
        "from shop.models import Account
def report(rows: list[int]):
    for row in rows:
        account = Account.objects.get(pk=row)
",
        "",
    );
    let ast = app.scan("off", &["--database", "--mode", "ast"], 1);
    let original = &ast["findings"][0];
    assert_eq!(original["line"], 4);
    for flags in [DATABASE, &["--all-domains"]] {
        let report = app.scan("auto", flags, 1);
        for field in ["path", "line", "col", "stable_hash"] {
            assert_eq!(report["findings"][0][field], original[field], "{field}");
        }
    }
    app.scan("off", &["--performance"], 0);
}

#[test]
fn lazy_batched_cached_and_item_independent_reads_are_quiet() {
    let app = Project::new(
        "from repository import lazy, batch, bulk, cached, lookup, fixed
def report(rows: list[int], cache: dict, owner: int):
    for row in rows:
        query = lazy(row)
        group = batch(row)
        accounts = bulk(row)
        account = cached(row)
        admin = fixed(row, owner)
        if row not in cache:
            cache[row] = lookup(row)
",
        "from functools import cache
from shop.models import Account
def lazy(key: int):
    return Account.objects.filter(pk=key)
def batch(key: int):
    return Account.objects.filter(pk__in=[key]).count()
def bulk(key: int):
    return Account.objects.in_bulk([key])
@cache
def cached(key: int):
    return Account.objects.get(pk=key)
def lookup(key: int):
    return Account.objects.get(pk=key)
def fixed(unused: int, owner: int):
    return Account.objects.get(pk=owner)
",
    );
    app.scan("off", DATABASE, 0);
    app.scan("auto", DATABASE, 0);
}

#[test]
fn helper_only_edits_invalidate_the_callers_query_evidence() {
    let eager = HELPER.replace(".get(pk=key)", ".filter(pk=key).exists()");
    let app = Project::new(CALLER, &eager);
    let clean = app.scan("off", DATABASE, 1);
    assert_eq!(app.scan("rebuild", DATABASE, 1), clean);
    assert_eq!(app.scan("auto", DATABASE, 1), clean);
    app.write("repository.py", &eager.replace(".exists()", ""));
    let fixed = app.scan("auto", DATABASE, 0);
    assert_eq!(app.scan("off", DATABASE, 0), fixed);
    app.write("repository.py", &eager);
    assert_eq!(app.scan("auto", DATABASE, 1), clean);
}
