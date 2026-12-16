//! Read-only C++ input streams, libcurl and SQLite proofs through the public scanner.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const FILE: &str = "perf.cpp.sequential_read";
const HTTP: &str = "perf.cpp.http_request_in_loop";
const QUERY: &str = "perf.cpp.query_in_loop";
const BOTH: &[&str] = &["--performance", "--database"];
const DIRECT: &str = r#"#include <fstream>
#include <string>
#include <vector>
#include <curl/curl.h>
#include <sqlite3.h>
void documents(const std::vector<std::string>& rows) {
    for (const auto& path : rows) {
        std::ifstream f(path);
        if (f) f.get();
    }
}
void pages(const std::vector<std::string>& rows) {
    CURL* h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https");
    for (const auto& url : rows) {
        curl_easy_setopt(h, CURLOPT_URL, url.c_str());
        curl_easy_perform(h);
    }
    curl_easy_cleanup(h);
}
void people(sqlite3* db, const std::vector<int>& rows) {
    sqlite3_stmt* s = nullptr;
    sqlite3_prepare_v2(db, "SELECT secret_column FROM people WHERE id=?", -1, &s, nullptr);
    for (int key : rows) {
        sqlite3_bind_int(s, 1, key);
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
        app.write("jobs.cpp", source);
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
fn direct_reads_count_opens_transfers_and_executions_in_their_own_domains() {
    let app = App::new(DIRECT);
    app.scan("off", &[], &[]);
    app.scan("off", &["--all-domains", "--mode", "ast"], &[]);
    app.scan("off", &["--performance"], &[(FILE, 8), (HTTP, 17)]);
    app.scan("off", &["--database", "--no-performance"], &[(QUERY, 26)]);
    let sites = [(FILE, 8), (HTTP, 17), (QUERY, 26)];
    let hits = app.scan("off", BOTH, &sites);
    assert_eq!(hits, app.scan("rebuild", BOTH, &sites));
    assert_eq!(hits, app.scan("auto", BOTH, &sites));
    for (hit, unit) in hits
        .iter()
        .zip(["file opens", "HTTP requests", "query executions"])
    {
        let work = &hit["evidence"]["performance"];
        assert_eq!(work["work_unit"], unit);
        assert_eq!(work["work_bound"], "rows.size()");
        assert_eq!(work["iteration_bound"], "rows.size()");
        assert_eq!(work["operation_span"]["line"], hit["line"]);
        assert_eq!(
            work["async_pattern"].as_str(),
            (hit["id"] == FILE).then_some("sequential_read")
        );
        assert!(!hit.to_string().contains("secret_column"));
    }
}

#[test]
fn rebind_only_consumed_arguments_and_replay_helper_edits() {
    let app = App::new(
        r#"#include <string>
#include <vector>
#include <sqlite3.h>
void document(const std::string&);
void fetch(const std::string&, const std::string&);
void person(sqlite3*, int);
void forward(const std::string& path) { document(path); }
void documents(const std::vector<std::string>& rows) {
    for (const auto& path : rows) forward(path);
}
void pages(const std::vector<std::string>& rows) {
    for (const auto& url : rows) fetch("private_marker", url);
}
void fixed(const std::vector<std::string>& rows) {
    for (const auto& url : rows) fetch(url, "https://example.test/private_marker");
}
void people(sqlite3* db, const std::vector<int>& rows) {
    for (int key : rows) person(db, key);
}
void ordered(const std::vector<std::string>& rows) {
    for (const auto& path : rows) { document(path); document("fixed"); }
}
"#,
    );
    let helpers = r#"#include <fstream>
#include <string>
#include <curl/curl.h>
#include <sqlite3.h>
void document(const std::string& path) {
    std::ifstream f{path, std::ios::binary};
    f.peek();
}
void fetch(const std::string& tag, const std::string& url) {
    auto* h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(h, CURLOPT_URL, url.c_str());
    curl_easy_perform(h);
    curl_easy_cleanup(h);
}
void person(sqlite3* db, int key) {
    sqlite3_stmt* s;
    sqlite3_prepare_v2(db, "SELECT secret_column FROM people WHERE id=?", -1, &s, nullptr);
    sqlite3_bind_int64(s, 1, key);
    sqlite3_step(s);
    sqlite3_finalize(s);
}
"#;
    app.write("helpers.cpp", helpers);
    let sites = [(FILE, 9), (HTTP, 12), (QUERY, 18)];
    let hits = app.scan("off", BOTH, &sites);
    assert_eq!(hits, app.scan("rebuild", BOTH, &sites));
    assert_eq!(hits, app.scan("auto", BOTH, &sites));
    for (hit, line) in hits.iter().zip([6, 14, 21]) {
        let work = &hit["evidence"]["performance"];
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), if hit["id"] == FILE { 3 } else { 2 });
        assert_eq!(trace[0]["span"]["line"], hit["line"]);
        let leaf = trace.last().unwrap();
        assert_eq!(leaf["path"], "helpers.cpp");
        assert_eq!(leaf["span"], work["operation_span"]);
        assert_eq!(leaf["span"]["line"], line);
        assert!(!hit.to_string().contains("private_marker"));
        assert!(!hit.to_string().contains("secret_column"));
    }
    app.write(
        "helpers.cpp",
        &helpers
            .replace("std::ios::binary", "std::ios::out")
            .replace("CURLOPT_HTTPGET", "CURLOPT_POST")
            .replace("id=?", "id IN (?)"),
    );
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("helpers.cpp", helpers);
    assert_eq!(hits, app.scan("auto", BOTH, &sites));
}

#[test]
fn stream_requires_a_local_open_on_a_visible_string_value() {
    let app = App::new(
        r#"#include <fstream>
#include <string>
#include <vector>
using Path = std::string;
void stream(const std::vector<std::string>& rows) {
    for (const auto& path : rows) {
        std::ifstream f;
        f.open(path.c_str(), std::ios::in | std::ios::binary);
        f.get();
        f.close();
    }
}
void declaration(const std::vector<std::string>& rows) {
    for (const auto& path : rows) { std::ifstream f(Path); }
}
void shared(const std::vector<std::string>& rows) {
    for (const auto& path : rows) { static std::ifstream f(path); }
}
void output(const std::vector<std::string>& rows) {
    for (const auto& path : rows) { std::ifstream f(path, std::ios::out); }
}
void cached(const std::vector<std::string>& rows) {
    for (const auto& path : rows) { if (path.empty()) continue; std::ifstream f(path); }
}
void batches(const std::vector<std::string>& chunks) {
    for (const auto& path : chunks) { std::ifstream f(path); }
}
"#,
    );
    app.scan("off", BOTH, &[(FILE, 8)]);
}

#[test]
fn skip_unproven_headers_unrelated_inputs_and_incomplete_handle_sequences() {
    let app = App::new("");
    for source in [
        DIRECT
            .replace("#include <fstream>", "")
            .replace("#include <curl/curl.h>", "")
            .replace("#include <sqlite3.h>", ""),
        format!(
            "#define ifstream other\n#define CURLOPT_URL 0\n#define sqlite3_step advance\n{DIRECT}"
        ),
        DIRECT
            .replace("f(path)", "f(\"fixed\")")
            .replace("url.c_str()", "url.size()")
            .replace("s, 1, key", "s, 1, 42"),
        DIRECT
            .replace("if (f) f.get();", "publish(f.get());")
            .replace("\"https\"", "\"ftp\"")
            .replace("id=?", "active=1 LIMIT ?"),
        DIRECT
            .replace("if (f) f.get();", "other.get();")
            .replace("curl_easy_perform(h)", "curl_easy_perform(other)")
            .replace("sqlite3_bind_int(s", "sqlite3_bind_int(other"),
        DIRECT
            .replace("f(path)", "f(normalize(path))")
            .replace(
                "curl_easy_perform(h);",
                "wait_for_slot(); curl_easy_perform(h);",
            )
            .replace("sqlite3_reset(s);", ""),
        DIRECT
            .replace("f(path)", "f(rows.front())")
            .replace(
                "curl_easy_perform(h);",
                "curl_easy_setopt(h, CURLOPT_POST, 1L); curl_easy_perform(h);",
            )
            .replace("s, 1, key", "s, 2, key"),
        DIRECT
            .replace(
                "std::ifstream f(path);",
                "if (path.empty()) break; std::ifstream f(path);",
            )
            .replace(
                "curl_easy_perform(h);",
                "if (!cached(url)) curl_easy_perform(h);",
            )
            .replace("id=?", "id=? AND tenant=?"),
    ] {
        app.write("jobs.cpp", &source);
        app.scan("auto", BOTH, &[]);
    }
}

#[test]
fn competing_standard_overload_cannot_export_a_file_open() {
    let source = r#"#include <optional>
#include <fstream>
#include <vector>
#include <string>
void document(const std::string& path) { std::ifstream file(path); }
void report(std::vector<std::string>& rows) {
    for (auto& row : rows) document(row);
}
"#;
    let app = App::new(source);
    app.scan("rebuild", BOTH, &[(FILE, 7)]);
    app.write("jobs.cpp", &source.replace("document", "make_optional"));
    app.scan("auto", BOTH, &[]);
    app.scan("off", BOTH, &[]);
    let swap = source
        .replace("document", "swap")
        .replace("string& path)", "string& path, const std::string& other)")
        .replace("string>& rows)", "string>& rows, std::string& other)")
        .replace("swap(row)", "swap(row, other)");
    app.write("jobs.cpp", &swap);
    app.scan("auto", BOTH, &[]);
}
