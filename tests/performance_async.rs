//! Async execution witnesses, review boundaries and cache behavior.
#![cfg(unix)]
use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path};
use tempfile::TempDir;

const SLEEP: &str = "perf.python.blocking_sleep";
const HTTP: &str = "perf.python.sync_http_in_async";
const FULL: &[&str] = &["--performance"];
const DRIVER: &str = "from service import proxy as load

async def report():
    load()
";
const PROXY: &str = "import helpers

def proxy():
    helpers.wait()
";
const WAIT: &str = "from time import sleep as pause

def wait():
    pause(1)
";

struct Project(TempDir);

impl Project {
    fn new(app: &str) -> Self {
        let root = Self(tempfile::tempdir().unwrap());
        fs::create_dir(root.0.path().join("app")).unwrap();
        root.write("driver.py", app);
        root
    }
    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.path().join("app").join(name), source).unwrap()
    }
    fn command(&self) -> assert_cmd::Command {
        let home = self.0.path();
        let mut cmd = cargo_bin_cmd!("nyx");
        cmd.env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG");
        cmd
    }
    fn scan(&self, format: &str, index: &str, flags: &[&str], code: i32) -> Value {
        let result = self
            .command()
            .args([
                "scan",
                "--no-verify",
                "--format",
                format,
                "--index",
                index,
                "--quiet",
                "--all",
            ])
            .args(flags)
            .arg(self.0.path().join("app"))
            .assert()
            .code(code);
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    }
    fn check(&self, index: &str, flags: &[&str], ids: &[&str]) -> Value {
        let report = self.scan("json", index, flags, 0);
        let mut actual: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["id"].as_str().unwrap())
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, ids, "{flags:?} {report}");
        assert!(report.get("performance_advisories").is_none(), "{report}");
        report
    }
}

#[test]
fn constant_and_zero_argument_helpers_trace_the_actual_blocking_operation() {
    let app = Project::new(DRIVER);
    app.write("service.py", PROXY);
    app.write("helpers.py", WAIT);
    let unindexed = app.check("off", FULL, &[SLEEP]);
    let d = &unindexed["findings"][0];
    assert!(Path::new(d["path"].as_str().unwrap()).ends_with("driver.py"));
    assert_eq!(d["line"], 4);
    assert_eq!(d["confidence"], "High");
    let work = &d["evidence"]["performance"];
    assert_eq!(work["async_pattern"], "blocking");
    assert_eq!(work["function"], "report");
    assert_eq!(work["operation_span"]["line"], 4);
    assert!(work.get("loop_span").is_none() && work.get("work_bound").is_none());
    assert_eq!(work["trace"].as_array().unwrap().len(), 3);
    for (index, (path, name)) in [
        ("driver.py", "report"),
        ("service.py", "proxy"),
        ("helpers.py", "wait"),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(work["trace"][index]["path"], *path);
        assert_eq!(work["trace"][index]["function"], *name);
    }
    for mode in ["cfg", "taint", "full"] {
        assert_eq!(
            app.check("auto", &["--performance", "--mode", mode], &[SLEEP]),
            unindexed
        );
    }
    for flags in [
        &[][..],
        &["--no-performance"],
        &["--database"],
        &["--performance", "--mode", "ast"],
        &["--performance", "--severity", "MEDIUM"],
    ] {
        app.check("auto", flags, &[]);
    }
    let sarif = app.scan(
        "sarif",
        "rebuild",
        &["--performance", "--fail-on", "LOW"],
        1,
    );
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["properties"]["performance"], *work);
    let related = result["relatedLocations"].as_array().unwrap();
    assert_eq!(related.len(), 1);
    assert_eq!(
        related[0]["physicalLocation"]["artifactLocation"]["uri"],
        "helpers.py"
    );
    assert_eq!(
        result["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(app.check("auto", FULL, &[SLEEP]), unindexed);
    let config = app.command().args(["config", "path"]).assert().success();
    let local = Path::new(
        std::str::from_utf8(&config.get_output().stdout)
            .unwrap()
            .trim_end(),
    )
    .join("nyx.local");
    assert!(local.starts_with(app.0.path()));
    fs::write(
        &local,
        format!("[analysis]\ndisabled_rules = ['{SLEEP}']\n"),
    )
    .unwrap();
    app.check("auto", FULL, &[]);
    fs::write(&local, "").unwrap();
    assert_eq!(app.check("auto", FULL, &[SLEEP]), unindexed);
    app.write("helpers.py", &format!("# moved\n{WAIT}"));
    let moved = app.check("auto", FULL, &[SLEEP]);
    assert_eq!(moved["findings"][0]["stable_hash"], d["stable_hash"]);
    assert_eq!(
        moved["findings"][0]["evidence"]["performance"]["operation_span"]["line"],
        5
    );
    app.write("helpers.py", "def wait():\n    return 1\n");
    app.check("auto", FULL, &[]);
    app.write("helpers.py", WAIT);
    assert_eq!(app.check("auto", FULL, &[SLEEP]), unindexed);
    app.write(
        "driver.py",
        &DRIVER.replace("    load()", &format!("    load()  # nyx:ignore {SLEEP}")),
    );
    app.check("auto", FULL, &[]);
    let shown = app.check("auto", &["--performance", "--show-suppressed"], &[SLEEP]);
    assert_eq!(shown["findings"][0]["suppressed"], true);
}

#[test]
fn same_file_ast_advisories_keep_one_site_and_gain_helper_evidence() {
    let app = Project::new(
        r#"import time
import requests

def sync(url):
    time.sleep(1)
    return requests.get(url,timeout=3)

async def load(url):
    return sync(url)
"#,
    );
    let ast = app.check("off", &["--performance", "--mode", "ast"], &[SLEEP, HTTP]);
    let full = app.check("auto", FULL, &[SLEEP, HTTP]);
    for hit in full["findings"].as_array().unwrap() {
        let before = ast["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == hit["id"])
            .unwrap();
        for key in ["line", "col", "stable_hash", "finding_id"] {
            assert_eq!(hit[key], before[key], "{hit}");
        }
        let w = &hit["evidence"]["performance"];
        assert_eq!(w["async_pattern"], "blocking");
        assert_eq!(w["trace"].as_array().unwrap().len(), 2);
        assert_eq!(w["trace"][1]["function"], "sync");
    }
    assert_eq!(app.check("off", FULL, &[SLEEP, HTTP]), full);
}

#[test]
fn only_sync_helpers_executed_by_async_code_are_reported() {
    let app = Project::new(
        r#"import asyncio
from helpers import send, pause, pending, stream, cached

def sync(client):
    send(client)

async def report(client):
    await asyncio.to_thread(send,client)
    deferred = lambda: send(client)
    deferred_again = (send(c) for c in clients)
    pending()
    stream()
    cached()
    if False:
        send(client)

async def shadow(pause):
    pause()
"#,
    );
    app.write(
        "helpers.py",
        r#"import time
from functools import cache
import httpx

def send(client: httpx.Client):
    return client.get("https://example.test/private")

def pause():
    time.sleep(1)

async def pending():
    return 1

def stream():
    yield pause()

@cache
def cached():
    pause()
"#,
    );
    app.check("off", FULL, &[]);
    app.write(
        "driver.py",
        "from helpers import send\nasync def report(client):\n    return send(client)\n",
    );
    let result = app.check("auto", FULL, &[HTTP]);
    let d = &result["findings"][0];
    assert_eq!(d["evidence"]["performance"]["trace"][1]["function"], "send");
    assert!(!d.to_string().contains("example.test/private"));
}

#[test]
fn arguments_can_rule_out_blocking_work_through_forwarders() {
    let app = Project::new(
        r#"from helpers import pause, maybe, route
async def report():
    pause(0)
    pause(-1)
    maybe(False)
    route(0,True)
    route(1,False)
    if not True:
        pause(1)
    route(1,True)
"#,
    );
    app.write(
        "helpers.py",
        r#"from time import sleep

def pause(seconds):
    sleep(seconds)

def maybe(enabled):
    if enabled:
        pause(1)

def guarded(enabled, delay):
    if enabled:
        pause(delay)

def route(seconds, enabled):
    guarded(enabled,seconds)
"#,
    );
    let report = app.check("off", FULL, &[SLEEP]);
    assert_eq!(report["findings"][0]["line"], 10);
    let work = &report["findings"][0]["evidence"]["performance"];
    assert_eq!(work["trace"].as_array().unwrap().len(), 4);
    assert_eq!(work["conditional"], true);
    assert_eq!(app.check("rebuild", FULL, &[SLEEP]), report);
    assert_eq!(app.check("auto", FULL, &[SLEEP]), report);
    app.write("driver.py", "");
    app.write(
        "main.rs",
        r#"mod helpers;
async fn job() {
    helpers::guarded(false);
    if !true {helpers::pause();}
    helpers::guarded(true);
}
"#,
    );
    app.write(
        "helpers.rs",
        r#"pub fn guarded(slow:bool) {
    if slow {pause();}
}
pub fn pause(){std::thread::sleep(std::time::Duration::from_secs(3));}
"#,
    );
    let report = app.check("auto", FULL, &["perf.rust.blocking_in_async"]);
    assert_eq!(report["findings"][0]["line"], 5);
}

#[test]
fn same_file_ast_and_project_agree_on_disabled_and_enabled_calls() {
    let app = Project::new(
        r#"from time import sleep
def pause(seconds: float):
    sleep(seconds)

def maybe(enabled, delay):
    if enabled:
        pause(delay)

def route(seconds, enabled):
    maybe(enabled, seconds)

async def report():
    pause(0)
    pause(-1)
    maybe(False, 1)
    route(0, True)
    route(1, False)
    if not True:
        pause(1)
    route(1, True)
"#,
    );
    for flags in [FULL, &["--performance", "--mode", "ast"]] {
        let report = app.check("off", flags, &[SLEEP]);
        assert_eq!(report["findings"][0]["line"], 20);
    }
}

#[test]
fn python_early_exits_guard_only_work_that_follows_in_the_same_block() {
    let helpers = r#"from time import sleep

def pause(enabled):
    if not enabled:
        prepare()
        return
    sleep(1)

def forward(enabled):
    if not enabled:
        raise ValueError()
    pause(True)

def nested(enabled):
    for _ in range(1):
        if not enabled:
            break
    sleep(1)

def conditional(enabled, stop):
    if not enabled:
        if stop:
            return
    sleep(1)

def overwritten(enabled):
    enabled = True
    if not enabled:
        return
    sleep(1)
"#;
    let drivers = r#"async def disabled():
    pause(False)
    forward(False)

async def enabled():
    pause(True)

async def after_loop():
    nested(False)

async def may_continue():
    conditional(False, False)

async def changed_parameter():
    overwritten(False)
"#;
    let expected = [6, 9, 12, 15];
    let check = |report: Value, offset| {
        let mut lines: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["line"].as_u64().unwrap())
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, expected.map(|line| line + offset), "{report}");
    };
    let app = Project::new(&format!("{helpers}{drivers}"));
    for flags in [FULL, &["--performance", "--mode", "ast"]] {
        check(
            app.check("off", flags, &[SLEEP; 4]),
            helpers.lines().count() as u64,
        );
    }

    app.write("helpers.py", helpers);
    app.write(
        "driver.py",
        &format!("from helpers import pause, forward, nested, conditional, overwritten\n{drivers}"),
    );
    for index in ["off", "auto", "auto"] {
        check(app.check(index, FULL, &[SLEEP; 4]), 1);
    }
}

#[test]
fn sync_factory_runs_before_its_future_is_awaited() {
    let app =
        Project::new("from helpers import factory\nasync def run():\n    return await factory()\n");
    app.write(
        "helpers.py",
        "import time, asyncio\ndef factory():\n    time.sleep(1)\n    return asyncio.sleep(0)\n",
    );
    let report = app.check("off", FULL, &[SLEEP]);
    let work = &report["findings"][0]["evidence"]["performance"];
    assert_eq!(work["trace"][1]["function"], "factory");
}
