//! Rust async drivers and synchronous helper traces through the public CLI.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path};
use tempfile::TempDir;

const BLOCKING: &str = "perf.rust.blocking_in_async";
const FULL: &[&str] = &["--performance"];

struct Project(TempDir);

impl Project {
    fn new(source: &str) -> Self {
        let app = Self(tempfile::tempdir().unwrap());
        fs::create_dir_all(app.0.path().join("app/src")).unwrap();
        app.write("lib.rs", source);
        app
    }

    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.path().join("app/src").join(name), source).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str], lines: &[u64]) -> Vec<Value> {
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
                "--quiet",
                "--no-verify",
                "--all",
                "--format",
                "json",
                "--index",
                index,
            ])
            .args(flags)
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        assert!(
            report["performance_advisories"]
                .as_array()
                .is_none_or(|items| items.iter().all(|d| d["id"] != BLOCKING)),
            "{report}"
        );
        let mut findings: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"] == BLOCKING)
            .cloned()
            .collect();
        findings.sort_by_key(|d| d["line"].as_u64().unwrap());
        let actual: Vec<_> = findings
            .iter()
            .map(|d| d["line"].as_u64().unwrap())
            .collect();
        assert_eq!(actual, lines, "{index} {flags:?} {report}");
        findings
    }
}

#[test]
fn aliases_constants_and_zero_argument_calls_keep_the_full_trace_across_warm_edits() {
    let app = Project::new(
        r#"mod jobs;
use crate::jobs::backoff as wait;
async fn refresh() {
    wait();
    jobs::load("private_path_marker");
}
"#,
    );
    let jobs = r#"use std::thread::sleep as pause;
pub fn backoff() {
    delay();
}
fn delay() {
    pause(std::time::Duration::from_millis(10));
}
pub fn load(path: &str) {
    let _ = std::fs::read_to_string(path);
}
"#;
    app.write("jobs.rs", jobs);
    app.scan("auto", &[], &[]);
    app.scan("auto", &["--no-performance"], &[]);
    let expected = &[4, 5];
    let clean = app.scan("off", FULL, expected);
    assert_eq!(
        clean[0]["evidence"]["performance"]["operation"],
        "a thread sleep"
    );
    assert_eq!(
        clean[1]["evidence"]["performance"]["operation"],
        "a synchronous file operation"
    );
    assert_eq!(app.scan("rebuild", FULL, expected), clean);
    assert_eq!(app.scan("auto", FULL, expected), clean);

    for (finding, helpers) in [
        (&clean[0], &[("backoff", 3), ("delay", 6)][..]),
        (&clean[1], &[("load", 9)][..]),
    ] {
        assert!(!finding.to_string().contains("private_path_marker"));
        let work = &finding["evidence"]["performance"];
        assert_eq!(work["async_pattern"], "blocking");
        assert!(work.get("loop_span").is_none());
        assert!(work.get("iteration_bound").is_none());
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), helpers.len() + 1);
        assert_eq!(trace[0]["function"], "refresh");
        assert!(Path::new(trace[0]["path"].as_str().unwrap()).ends_with("src/lib.rs"));
        assert_eq!(trace[0]["span"]["line"], finding["line"]);
        assert_eq!(trace[0]["span"]["col"], finding["col"]);
        for (step, &(function, line)) in trace[1..].iter().zip(helpers) {
            assert!(Path::new(step["path"].as_str().unwrap()).ends_with("src/jobs.rs"));
            assert_eq!(step["function"], function);
            assert_eq!(step["span"]["line"], line);
        }
        assert_eq!(trace.last().unwrap()["span"], work["operation_span"]);
    }
    // Offloading the sleep moves the remaining file read's byte offsets.
    let offloaded = jobs.replace(
        "pause(std::time::Duration::from_millis(10));",
        "tokio::task::spawn_blocking(|| pause(std::time::Duration::from_millis(10)));",
    );
    app.write("jobs.rs", &offloaded);
    let edited = app.scan("auto", FULL, &[5]);
    assert_eq!(edited, app.scan("off", FULL, &[5]));
    assert_eq!(edited[0]["finding_id"], clean[1]["finding_id"]);
    app.write("jobs.rs", jobs);
    assert_eq!(app.scan("auto", FULL, expected), clean);
}

#[test]
fn direct_and_wrapped_blocking_requests_are_each_reported_once() {
    let app = Project::new(
        r#"use reqwest::blocking::Client as Http;
async fn refresh(url: &str) {
    reqwest::blocking::get(url);
    download(url);
    prepare(url);
}
fn download(url: &str) {
    let client = Http::new();
    client.get(url).send();
}
fn prepare(url: &str) {
    Http::new().get(url).build();
}
"#,
    );
    let results = app.scan("off", FULL, &[3, 4]);
    let work = &results[1]["evidence"]["performance"];
    assert_eq!(work["async_pattern"], "blocking");
    assert_eq!(work["trace"][1]["function"], "download");
    assert_eq!(work["operation_span"]["line"], 9);
}

#[test]
fn deferred_offloaded_shadowed_and_sync_only_calls_are_quiet() {
    let app = Project::new(
        r#"use std::thread::sleep;
fn pause() { sleep(std::time::Duration::from_secs(1)); }
fn sync_only() { pause(); }
fn deferred() {
    let _later = || std::fs::read("data");
    let _future = async { pause(); };
}
fn shadowed() {
    let sleep = || {};
    sleep();
}
async fn worker() {
    tokio::task::spawn_blocking(pause).await.unwrap();
    tokio::task::spawn_blocking(|| pause()).await.unwrap();
    tokio::task::block_in_place(|| pause());
    let _later = || pause();
    let _future = async { pause(); };
    deferred();
    shadowed();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    tokio::fs::read("data").await;
}
async fn custom(pause: fn()) { pause(); }
"#,
    );
    app.scan("off", FULL, &[]);
    app.scan("auto", FULL, &[]);
}

#[test]
fn disabled_configurations_hide_direct_calls_and_helper_edges() {
    let app = Project::new(
        r#"fn pause() { std::thread::park(); }
fn conditional() { #[cfg(any())] std::thread::park(); }
#[cfg(any())]
async fn disabled() { pause(); std::thread::park(); }
async fn run() {
    #[cfg(any())] pause();
    if cfg!(any()) { pause(); std::thread::park(); }
    if !cfg!(all()) { pause(); }
    if cfg!(all()) { pause(); } else { pause(); }
    if cfg!(feature = "jobs") { pause(); }
    conditional();
    std::thread::park();
}
"#,
    );
    app.scan("off", FULL, &[9, 10, 12]);
    app.scan("off", &["--mode", "ast", "--performance"], &[12]);
}
