//! Read-only stdio, libcurl and SQLite proofs through the public scanner.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const FILE: &str = "perf.c.sequential_read";
const HTTP: &str = "perf.c.http_request_in_loop";
const QUERY: &str = "perf.c.query_in_loop";
const BOTH: &[&str] = &["--performance", "--database"];
const DIRECT: &str = r#"#include <stdio.h>
#include <curl/curl.h>
#include <sqlite3.h>
void documents(const char **paths, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        const char *p = paths[i];
        FILE *f = fopen(p, "rb");
        if (f) { fgetc(f); fclose(f); }
    }
}
void pages(const char **urls, size_t n) {
    CURL *h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https");
    for (size_t i = 0; i < n; ++i) {
        curl_easy_setopt(h, CURLOPT_URL, urls[i]);
        curl_easy_perform(h);
    }
    curl_easy_cleanup(h);
}
void people(sqlite3 *db, const int *keys, size_t n) {
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(db, "SELECT secret_column FROM people WHERE id=?", -1, &s, NULL);
    for (size_t i = 0; i < n; ++i) {
        sqlite3_bind_int(s, 1, keys[i]);
        sqlite3_step(s);
        sqlite3_reset(s);
    }
    sqlite3_finalize(s);
}
"#;

struct App(TempDir);

impl App {
    fn new(source: &str) -> Self {
        let app = Self(tempfile::tempdir().unwrap());
        fs::create_dir(app.0.path().join("app")).unwrap();
        app.write("jobs.c", source);
        app
    }

    fn write(&self, file: &str, source: &str) {
        fs::write(self.0.path().join("app").join(file), source).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str], sites: &[(&str, u64)]) -> Vec<Value> {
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
                "--all",
                "--quiet",
                "--no-verify",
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
        let mut hits: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| matches!(d["id"].as_str(), Some(FILE | HTTP | QUERY)))
            .cloned()
            .collect();
        hits.sort_by_key(|d| d["line"].as_u64());
        let actual: Vec<_> = hits
            .iter()
            .map(|d| (d["id"].as_str().unwrap(), d["line"].as_u64().unwrap()))
            .collect();
        assert_eq!(actual, sites, "{flags:?} {report}");
        hits
    }
}

#[test]
fn direct_reads_preserve_domains_bounds_and_private_inputs() {
    let app = App::new(DIRECT);
    app.scan("off", &[], &[]);
    app.scan("off", &["--all-domains", "--mode", "ast"], &[]);
    app.scan("off", &["--performance"], &[(FILE, 7), (HTTP, 16)]);
    app.scan("off", &["--database", "--no-performance"], &[(QUERY, 25)]);
    let sites = [(FILE, 7), (HTTP, 16), (QUERY, 25)];
    let hits = app.scan("off", BOTH, &sites);
    assert_eq!(hits, app.scan("rebuild", BOTH, &sites));
    assert_eq!(hits, app.scan("auto", BOTH, &sites));
    for (hit, unit) in hits
        .iter()
        .zip(["file opens", "HTTP requests", "query executions"])
    {
        let work = &hit["evidence"]["performance"];
        assert_eq!(work["work_unit"], unit);
        assert_eq!(work["work_bound"], "n");
        assert_eq!(work["iteration_bound"], "n");
        assert_eq!(work["operation_span"]["line"], hit["line"]);
        assert_eq!(
            work["async_pattern"].as_str(),
            (hit["id"] == FILE).then_some("sequential_read")
        );
        assert!(!hit.to_string().contains("secret_column"));
    }
}

#[test]
fn helper_reads_rebind_only_used_positions_and_follow_warm_edits() {
    let app = App::new(
        r#"#include <stddef.h>
#include <sqlite3.h>
void document(const char *);
void fetch(const char *, const char *);
void person(sqlite3 *, int);
void docs(const char **paths, size_t n) {
    for (size_t i = 0; i < n; ++i) document(paths[i]);
}
void pages(const char **urls, size_t n) {
    for (size_t i = 0; i < n; ++i) fetch("https://example.test/private_marker", urls[i]);
}
void fixed(const char **urls, size_t n) {
    for (size_t i = 0; i < n; ++i) fetch(urls[i], "https://example.test/private_marker");
}
void users(sqlite3 *db, const int *keys, size_t n) {
    for (size_t i = 0; i < n; ++i) person(db, keys[i]);
}
void ordered(const char **paths, size_t n) {
    for (size_t i = 0; i < n; ++i) { document(paths[i]); document(paths[0]); }
}
void connections(sqlite3 **dbs, size_t n) {
    for (size_t i = 0; i < n; ++i) person(dbs[i], 1);
}
"#,
    );
    let helpers = r#"#include <stdio.h>
#include <curl/curl.h>
#include <sqlite3.h>
void document(const char *path) {
    FILE *f = fopen(path, "r");
    if (f) fclose(f);
}
void fetch(const char *tag, const char *url) {
    CURL *h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_perform(h);
    curl_easy_cleanup(h);
}
void person(sqlite3 *db, int key) {
    sqlite3_stmt *s;
    sqlite3_prepare_v2(db, "SELECT secret_column FROM people WHERE id=?", -1, &s, NULL);
    sqlite3_bind_int64(s, 1, key);
    sqlite3_step(s);
    sqlite3_finalize(s);
}
"#;
    app.write("helpers.c", helpers);
    let sites = [(FILE, 7), (HTTP, 10), (QUERY, 16)];
    let hits = app.scan("off", BOTH, &sites);
    assert_eq!(hits, app.scan("rebuild", BOTH, &sites));
    assert_eq!(hits, app.scan("auto", BOTH, &sites));
    for (hit, line) in hits.iter().zip([5, 13, 20]) {
        let work = &hit["evidence"]["performance"];
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["span"]["line"], hit["line"]);
        assert_eq!(trace[1]["path"], "helpers.c");
        assert_eq!(trace[1]["span"], work["operation_span"]);
        assert_eq!(trace[1]["span"]["line"], line);
        assert!(!hit.to_string().contains("private_marker"));
        assert!(!hit.to_string().contains("secret_column"));
    }
    app.write(
        "helpers.c",
        &helpers
            .replace("\"r\"", "\"w\"")
            .replace("CURLOPT_HTTPGET", "CURLOPT_POST")
            .replace("id=?", "id IN (?)"),
    );
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("helpers.c", helpers);
    assert_eq!(hits, app.scan("auto", BOTH, &sites));
}

#[test]
fn require_header_identity_and_uninterrupted_reads_on_the_same_handle() {
    let app = App::new("");
    for source in [
        format!("#include <stdbool.h>\n{DIRECT}")
            .replace("paths[i]", "paths[0]")
            .replace(
                "curl_easy_setopt(h, CURLOPT_URL, urls[i]);",
                "bool has_url = urls[i]; curl_easy_setopt(h, CURLOPT_URL, has_url);",
            )
            .replace("keys[i]", "keys[0]"),
        DIRECT.lines().skip(3).collect::<Vec<_>>().join("\n"),
        format!(
            "#define fopen custom_open\n#define CURLOPT_URL 0\n#define sqlite3_step advance\n{DIRECT}"
        ),
        DIRECT
            .replace("paths[i]", "paths[0]")
            .replace("urls[i]", "urls[0]")
            .replace("keys[i]", "keys[0]"),
        DIRECT
            .replace("paths[i]", "paths[0]")
            .replace("const char **urls", "const int *urls")
            .replace("sqlite3 *db", "void *db"),
        DIRECT
            .replace("const char **paths", "const char **path_batches")
            .replace("paths[i]", "path_batches[i]")
            .replace("urls[i]", "i")
            .replace("keys[i]", "keys[0]"),
        DIRECT
            .replace("fgetc(f);", "putchar(fgetc(f));")
            .replace(
                "curl_easy_perform(h);",
                "curl_easy_setopt(h, CURLOPT_POST, 1L); curl_easy_perform(h);",
            )
            .replace("sqlite3_reset(s);", ""),
        DIRECT
            .replace("fclose(f)", "fclose(stdin)")
            .replace("curl_easy_perform(h)", "curl_easy_perform(other)")
            .replace("sqlite3_bind_int(s,", "sqlite3_bind_int(other,"),
        DIRECT
            .replace("const char *p =", "if (seen[i]) continue; const char *p =")
            .replace(
                "curl_easy_perform(h);",
                "curl_easy_perform(h); wait_for_slot();",
            )
            .replace("sqlite3_step(s);", "if (!cached[i]) sqlite3_step(s);"),
        DIRECT
            .replace("fopen(p,", "fopen(normalize(p),")
            .replace("urls[i]", "lookup(urls[i])")
            .replace("keys[i]", "next_key(keys[i])"),
    ] {
        app.write("jobs.c", &source);
        app.scan("auto", BOTH, &[]);
    }
}

#[test]
fn sqlite_requires_one_bound_where_key_and_a_complete_execution() {
    let app = App::new("");
    let query = format!(
        "#include <stddef.h>\n#include <sqlite3.h>\nvoid people{}",
        DIRECT.split_once("void people").unwrap().1
    );
    app.write("jobs.c", &query);
    app.scan("off", BOTH, &[(QUERY, 8)]);
    for edit in [
        query.replace("SELECT secret_column FROM", "DELETE FROM"),
        query.replace("id=?", "id IN (?)"),
        query.replace("id=?", "active=1 LIMIT ?"),
        query.replace("id=?", "id=? AND tenant=?"),
        query.replace("id=?", "id=?; SELECT 1"),
        query.replace("id=?", "id='?'"),
        query.replace("id=?", "id=?1"),
        query.replace("s, 1, keys[i]", "s, 2, keys[i]"),
        query.replace("-1, &s", "5, &s"),
        query.replace(
            "sqlite3_step(s);",
            "sqlite3_bind_int(s, 1, 42); sqlite3_step(s);",
        ),
        query.replace("sqlite3_step(s);", ""),
    ] {
        app.write("jobs.c", &edit);
        app.scan("auto", BOTH, &[]);
    }
}
