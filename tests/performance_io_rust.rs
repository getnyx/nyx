//! Exercise executed Rust reads through the public CLI and the project index.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path};
use tempfile::TempDir;

const HTTP: &str = "perf.rust.http_request_in_loop";
const QUERY: &str = "perf.rust.query_in_loop";
const BOTH: &[&str] = &["--database", "--performance"];

struct Project(TempDir);

impl Project {
    fn new(source: &str) -> Self {
        let app = Self(tempfile::tempdir().unwrap());
        fs::create_dir_all(app.0.path().join("app/src")).unwrap();
        app.write("lib.rs", source);
        app
    }

    fn write(&self, file: &str, source: &str) {
        fs::write(self.0.path().join("app/src").join(file), source).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str], expected: &[(&str, u64)]) -> Vec<Value> {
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
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        let mut readings: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"] == HTTP || d["id"] == QUERY)
            .cloned()
            .collect();
        readings.sort_by_key(|d| d["line"].as_u64().unwrap());
        let sites: Vec<_> = readings
            .iter()
            .map(|d| (d["id"].as_str().unwrap(), d["line"].as_u64().unwrap()))
            .collect();
        assert_eq!(sites, expected, "{flags:?} {report}");
        readings
    }
}

#[test]
fn direct_reads_follow_their_review_domains() {
    let app = Project::new(
        r#"use reqwest::blocking::get;
use rusqlite::Connection;
fn download(urls: &[&str]) {
    for &url in urls {
        get(url);
    }
}
async fn load(ids: &[i64], conn: &Connection, pool: &sqlx::PgPool, client: &reqwest::Client) {
    for id in ids {
        conn.query_row("SELECT name FROM users WHERE id = ?1", [id], |row| row.get(0));
        sqlx::query("SELECT name FROM users WHERE id = $1").bind(id).fetch_one(pool).await;
        client.get("https://example.test/private_url_marker").query(&[("id", id)]).send().await;
    }
}
"#,
    );
    app.scan("auto", &[], &[]);
    app.scan("auto", &["--performance"], &[(HTTP, 5), (HTTP, 12)]);
    app.scan(
        "auto",
        &["--database", "--no-performance"],
        &[(QUERY, 10), (QUERY, 11)],
    );
    let expected = [(HTTP, 5), (QUERY, 10), (QUERY, 11), (HTTP, 12)];
    let reads = app.scan("off", BOTH, &expected);
    assert_eq!(reads, app.scan("auto", BOTH, &expected));
    for d in reads {
        let work = &d["evidence"]["performance"];
        let unit = if d["id"] == QUERY {
            "query executions"
        } else {
            "HTTP requests"
        };
        assert_eq!(work["work_unit"], unit);
        assert_eq!(d["line"], work["operation_span"]["line"]);
        assert_eq!(
            work["work_bound"],
            if d["line"] == 5 {
                "len(urls)"
            } else {
                "len(ids)"
            }
        );
        assert!(!d.to_string().contains("private_url_marker"));
        assert!(!d.to_string().contains("SELECT name"));
    }
}

#[test]
fn helpers_only_propagate_executed_reads_on_item_dependent_arguments() {
    let app = Project::new(
        r#"mod reads;
async fn report(ids: &[i64], pool: &sqlx::PgPool, fixed: &i64) {
    for id in ids {
        reads::record(pool, id).await;
        reads::page(id).await;
        reads::record(pool, id);
        reads::page(id);
        reads::record(pool, fixed).await;
    }
}
"#,
    );
    let helper = r#"pub async fn record(pool: &sqlx::PgPool, key: &i64) {
    sqlx::query("SELECT name FROM users WHERE id = $1").bind(key).fetch_optional(pool).await;
}
pub async fn page(key: &i64) {
    reqwest::get(format!("https://example.test/users/{key}")).await;
}
"#;
    app.write("reads.rs", helper);
    let expected = [(QUERY, 4), (HTTP, 5)];
    let clean = app.scan("off", BOTH, &expected);
    assert_eq!(clean, app.scan("rebuild", BOTH, &expected));
    assert_eq!(clean, app.scan("auto", BOTH, &expected));
    for (d, name, line) in [(&clean[0], "record", 2), (&clean[1], "page", 5)] {
        let work = &d["evidence"]["performance"];
        assert_eq!(work["loop_span"]["line"], 3);
        assert_eq!(work["work_bound"], "len(ids)");
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["function"], "report");
        assert_eq!(trace[0]["span"]["line"], d["line"]);
        assert!(Path::new(trace[1]["path"].as_str().unwrap()).ends_with("src/reads.rs"));
        assert_eq!(trace[1]["function"], name);
        assert_eq!(trace[1]["span"], work["operation_span"]);
        assert_eq!(trace[1]["span"]["line"], line);
    }
    // The caller is byte-for-byte identical after both helper bodies change.
    app.write("reads.rs", &helper.replace(".await", ""));
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("reads.rs", helper);
    assert_eq!(app.scan("auto", BOTH, &expected), clean);
}

#[test]
fn lazy_fixed_batched_and_shadowed_reads_are_quiet() {
    let app = Project::new(
        r#"async fn load(ids: &[i64], client: &reqwest::Client, pool: &sqlx::PgPool, mock: &Mock) {
    for id in ids {
        client.get(format!("https://example.test/{id}"));
        client.get(format!("https://example.test/{id}")).send();
        client.get("https://example.test/catalog").header("id", id).send().await;
        client.post(format!("https://example.test/{id}")).send().await;
        mock.get(id).send().await;
        sqlx::query("SELECT name FROM users WHERE id = $1").bind(id);
        sqlx::query("SELECT name FROM users WHERE id = $1").bind(id).fetch_one(pool);
        sqlx::query("SELECT name FROM users WHERE id = ANY($1)").bind(id).fetch_all(pool).await;
        sqlx::query("UPDATE users SET enabled = true WHERE id = $1").bind(id).execute(pool).await;
        { use crate::fake as reqwest; reqwest::blocking::get(id); }
        { use crate::fake as sqlx; sqlx::query("SELECT name FROM users WHERE id = $1").bind(id).fetch_one(pool).await; }
    }
    for group in ids.chunks(32) {
        client.get("https://example.test/users").query(&group).send().await;
    }
}
fn cached(urls: &[&str], cache: &mut HashMap<String, Response>) {
    for &url in urls {
        if !cache.contains_key(url) {
            let response = reqwest::blocking::get(url).unwrap();
            cache.insert(url.to_string(), response);
        }
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn guards_and_overridden_format_arguments_do_not_prove_per_item_reads() {
    let app = Project::new(
        r#"fn page(id: i64) {
    reqwest::blocking::get(format!("https://example.test/{id}"));
}
fn report(ids: &[i64], c:&reqwest::blocking::Client, cache:&std::collections::HashMap<i64,String>){
    for &id in ids {
        reqwest::blocking::get(format!("https://example.test/{id}", id=1234));
        if cache.contains_key(&id) {continue}
        // Fetch on cache miss.
        page(id);
    }
    let groups=ids.chunks(32);
    for group in groups {
        c.get("https://example.test").query(&group).send();
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
}
