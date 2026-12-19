//! Go read evidence through the public CLI, including helper-only edits.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const BOTH: &[&str] = &["--database", "--performance"];
const HTTP: &str = "perf.go.http_request_in_loop";
const FILE: &str = "perf.go.sequential_read";
const QUERY: &str = "perf.go.query_in_loop";

struct Project(TempDir);

impl Project {
    fn new(body: &str) -> Self {
        let project = Self(tempfile::tempdir().unwrap());
        fs::create_dir(project.0.path().join("app")).unwrap();
        project.write("jobs.go", body);
        project
    }

    fn write(&self, file: &str, body: &str) {
        fs::write(self.0.path().join("app").join(file), body).unwrap();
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
        let mut reads: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| matches!(d["id"].as_str(), Some(HTTP | FILE | QUERY)))
            .cloned()
            .collect();
        reads.sort_by_key(|d| d["line"].as_u64());
        let actual: Vec<_> = reads
            .iter()
            .map(|d| (d["id"].as_str().unwrap(), d["line"].as_u64().unwrap()))
            .collect();
        assert_eq!(actual, sites, "{flags:?} {report}");
        reads
    }
}

fn work(finding: &Value) -> &Value {
    &finding["evidence"]["performance"]
}

#[test]
fn direct_reads_use_their_own_domains_and_only_the_consumed_inputs() {
    let app = Project::new(
        r#"package jobs
import (
    web "net/http"
    dbsql "database/sql"
    "context"
    files "os"
)
func pages(ids []string) {
    for _, id := range ids {
        web.Get("https://example.test/private_marker/" + id)
    }
}
func users(ids []string, ctx context.Context, db *dbsql.DB, client *web.Client) {
    var name string
    for _, id := range ids {
        if response, err := client.Get(id); err == nil { response.Body.Close() }
        db.QueryRowContext(ctx, "SELECT secret_column FROM t WHERE id = $1", id).Scan(&name)
        db.QueryRow("SELECT secret_column FROM t WHERE id = $1", "fixed").Scan(&name)
    }
}
func contents(ids []string) [][]byte {
    out := make([][]byte, 0, len(ids))
    for _, id := range ids {
        data, _ := files.ReadFile(id)
        out = append(out, data)
    }
    return out
}
func stats(ids []string) {
    for _, id := range ids {
        _, _ = files.Stat(id)
    }
}
"#,
    );
    app.scan("auto", &[], &[]);
    app.scan(
        "auto",
        &["--performance", "--database", "--mode", "ast"],
        &[],
    );
    app.scan(
        "auto",
        &["--performance"],
        &[(HTTP, 10), (HTTP, 16), (FILE, 24), (FILE, 31)],
    );
    app.scan("auto", &["--database", "--no-performance"], &[(QUERY, 17)]);
    let sites = [(HTTP, 10), (HTTP, 16), (QUERY, 17), (FILE, 24), (FILE, 31)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    assert_eq!(work(&clean[0])["async_pattern"], "sequential_read");
    assert!(work(&clean[1])["async_pattern"].is_null());
    assert_eq!(work(&clean[2])["work_unit"], "query executions");
    assert_eq!(work(&clean[3])["work_unit"], "file reads");
    assert_eq!(work(&clean[4])["async_pattern"], "sequential_read");
    for finding in clean {
        assert_eq!(work(&finding)["work_bound"], "len(ids)");
        assert_eq!(work(&finding)["operation_span"]["line"], finding["line"]);
        assert!(!finding.to_string().contains("private_marker"));
        assert!(!finding.to_string().contains("secret_column"));
    }
}

#[test]
fn typed_initializers_and_separate_row_consumers_resolve_to_their_declarations() {
    let app = Project::new(
        r#"package jobs
import "database/sql"
import "net/http"
import "os"
import "context"
func load(ids []string) {
    db, _ := sql.Open("sqlite", "data.db")
    client := &http.Client{}
    var name string
    for _, id := range ids {
        row := db.QueryRow(`SELECT name FROM users WHERE id=? ORDER BY name LIMIT 1`, id)
        row.Scan(&name)
        client.Get(id)
    }
    for _, id := range ids {
        rows, _ := db.Query("SELECT name FROM users WHERE id=? AND tenant=?", id, 1)
        for rows.Next() { rows.Scan(&name) }
        rows.Close()
    }
}
func indexed(paths []string) {
    for i := 0; i < len(paths); i++ {
        os.ReadFile(paths[i])
    }
}
func contexts(ctx context.Context, db *sql.DB, ids []int) {
    for _, id := range ids {
        rows, _ := db.QueryContext(ctx, "SELECT name FROM t WHERE id=$1", id)
        for rows.Next() {}
        rows.Close()
    }
}
"#,
    );
    let sites = [
        (QUERY, 11),
        (HTTP, 13),
        (QUERY, 16),
        (FILE, 23),
        (QUERY, 28),
    ];
    assert_eq!(
        app.scan("off", BOTH, &sites),
        app.scan("auto", BOTH, &sites)
    );
}

#[test]
fn helpers_rebind_positional_inputs_and_invalidate_reads_on_edits() {
    let app = Project::new(
        r#"package jobs
import "database/sql"
func pages(ids []string) {
    for _, id := range ids {
        page("default", id)
        page(id, "fixed")
    }
}
func contents(paths []string) {
    for _, path := range paths {
        load(path)
    }
}
func users(ids []int, db *sql.DB) {
    for _, id := range ids {
        lookup(db, id)
    }
}
"#,
    );
    let helper = r#"package jobs
import "net/http"
import "os"
import "database/sql"
func page(other, url string) {
    http.Get(url)
}
func load(path string) ([]byte, error) {
    return os.ReadFile(path)
}
func lookup(db *sql.DB, id int) {
    var name string
    db.QueryRow("SELECT name FROM users WHERE id=$1", id).Scan(&name)
}
"#;
    app.write("helpers.go", helper);
    let sites = [(HTTP, 5), (FILE, 11), (QUERY, 16)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("rebuild", BOTH, &sites));
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    for (finding, line) in clean.iter().zip([6, 9, 13]) {
        let evidence = work(finding);
        let trace = evidence["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["span"]["line"], finding["line"]);
        assert_eq!(trace[1]["span"], evidence["operation_span"]);
        assert_eq!(trace[1]["span"]["line"], line);
    }
    app.write(
        "helpers.go",
        &helper
            .replace("http.Get(url)", "go http.Get(url)")
            .replace("return os.ReadFile", "println(path); return os.ReadFile")
            .replace("id=$1", "id=ANY($1)"),
    );
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("helpers.go", helper);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
}

#[test]
fn skip_shadowed_cached_batched_paced_and_ordered_reads() {
    let app = Project::new(
        r#"package jobs
import "net/http"
import "os"
import "time"
type Mock struct{}
func (Mock) Get(url string) {}
func (Mock) ReadFile(path string) {}
func shadowed(urls []string, http, os Mock) {
    for _, url := range urls { http.Get(url) }
    for _, path := range urls { os.ReadFile(path) }
}
func download(url string) { http.Get(url) }
func deferred(urls []string) {
    for _, url := range urls {
        go http.Get(url)
        defer http.Get(url)
        go download(url)
        defer download(url)
        go func() { http.Get(url) }()
        http.Get("fixed")
    }
}
func paced(urls []string) {
    for _, url := range urls {
        http.Get(url)
        time.Sleep(time.Second)
    }
    for _, url := range urls {
        time.Sleep(time.Second)
        download(url)
    }
}
func cached(urls []string, cache map[string]bool) {
    for _, url := range urls {
        if _, ok := cache[url]; ok { continue }
        http.Get(url)
    }
    for _, url := range urls {
        if !cache[url] { download(url) }
    }
}
func grouped(batches []string) {
    for _, group := range batches { http.Get(group) }
}
func shared(paths []string, output [][]byte) {
    for _, path := range paths {
        data, _ := os.ReadFile(path)
        output = append(output, data)
    }
}
func ordered(paths []string) {
    for _, path := range paths {
        data, err := os.ReadFile(path)
        if err != nil { return }
        println(len(data))
    }
}
func constant(paths []string) {
    for range paths { os.Stat("fixed") }
    for _, url := range paths {
        url = "fixed"
        http.Get(url)
    }
    for _, url := range []string{"one", "two"} { http.Get(url) }
}
type Request struct { URL string }
func overwrittenField(requests []Request) {
    for _, req := range requests {
        req.URL = "fixed"
        http.Get(req.URL)
    }
}
func overwritten(urls []string) {
    for _, url := range urls {
        url = "fixed"
        u := url
        http.Get(u)
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn skip_unconsumed_or_non_lookup_sql_and_unrelated_inputs() {
    let app = Project::new(
        r#"package jobs
import "database/sql"
import "context"
type Mock struct{}
func (Mock) QueryRow(query string, id int) *sql.Row { return nil }
func users(ids []int, db *sql.DB, args []any, other Mock, tx *sql.Tx) {
    var name string
    for _, id := range ids {
        db.QueryRow("SELECT name FROM users WHERE id=$1", id)
        db.Query("SELECT name FROM users WHERE id=$1", id)
        db.QueryRow("SELECT name FROM users WHERE id=$1", 1, id).Scan(&name)
        db.QueryRow("SELECT name FROM users WHERE id=$2", id, 1).Scan(&name)
        db.QueryRow("SELECT name FROM users WHERE id IN (?)", id).Scan(&name)
        db.QueryRow("SELECT name FROM users WHERE id=? FOR UPDATE", id).Scan(&name)
        db.QueryRow("SELECT name FROM users WHERE id=?", args...).Scan(&name)
        db.QueryRow("SELECT nextval('seq') FROM users WHERE id=?", id).Scan(&name)
        db.QueryRow("DELETE FROM users WHERE id=$1 RETURNING name", id).Scan(&name)
        tx.QueryRow("SELECT name FROM users WHERE id=$1", id).Scan(&name)
        other.QueryRow("SELECT name FROM users WHERE id=$1", id).Scan(&name)
        row := db.QueryRow("SELECT name FROM users WHERE id=$1", id)
        defer row.Scan(&name)
        {
            row := db.QueryRow("SELECT name FROM users WHERE id=$1", 1)
            row.Scan(&name)
        }
    }
}
func contexts(ctxs []context.Context, db *sql.DB) {
    var name string
    for _, ctx := range ctxs {
        db.QueryRowContext(ctx, "SELECT name FROM users WHERE id=?", 1).Scan(&name)
    }
}
func pages(offsets []int, db *sql.DB) {
    var id int
    for _, offset := range offsets {
        db.QueryRow("SELECT id FROM users WHERE active=1 ORDER BY id LIMIT 1 OFFSET ?", offset).Scan(&id)
        db.QueryRow("SELECT id FROM users WHERE active=1 ORDER BY id LIMIT 1 OFFSET $1", offset).Scan(&id)
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}
