//! Java read evidence through the public CLI, including helper-only edits.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const BOTH: &[&str] = &["--database", "--performance"];
const HTTP: &str = "perf.java.http_request_in_loop";
const FILE: &str = "perf.java.sequential_read";
const QUERY: &str = "perf.java.query_in_loop";

struct Project(TempDir);

impl Project {
    fn new(body: &str) -> Self {
        let project = Self(tempfile::tempdir().unwrap());
        fs::create_dir(project.0.path().join("app")).unwrap();
        project.write("Jobs.java", body);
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
        r#"import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
class Jobs {
    void pages(String[] ids, HttpClient client) throws Exception {
        for (String id : ids) {
            URI uri = URI.create("https://example.test/private_marker/" + id);
            var request = HttpRequest.newBuilder().uri(uri).GET().build();
            client.send(request, HttpResponse.BodyHandlers.ofString());
        }
    }
    List<byte[]> contents(List<Path> ids) throws Exception {
        var out = new ArrayList<byte[]>(ids.size());
        for (Path path : ids) {
            out.add(Files.readAllBytes(path));
        }
        return out;
    }
    void users(int[] ids, Connection db) throws SQLException {
        String sql = "SELECT secret_column FROM users WHERE tenant=? AND id=?";
        try (PreparedStatement query = db.prepareStatement(sql)) {
            for (int id : ids) {
                query.setInt(2, id);
                query.setString(1, "tenant");
                try (ResultSet rs = query.executeQuery()) { rs.next(); }
            }
        }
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
    app.scan("auto", &["--performance"], &[(HTTP, 11), (FILE, 17)]);
    app.scan("auto", &["--database", "--no-performance"], &[(QUERY, 27)]);
    let sites = [(HTTP, 11), (FILE, 17), (QUERY, 27)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    assert!(work(&clean[0])["async_pattern"].is_null());
    assert_eq!(work(&clean[1])["async_pattern"], "sequential_read");
    assert_eq!(work(&clean[1])["work_unit"], "file reads");
    assert_eq!(work(&clean[2])["work_unit"], "query executions");
    for finding in clean {
        assert_eq!(work(&finding)["work_bound"], "len(ids)");
        assert_eq!(work(&finding)["operation_span"]["line"], finding["line"]);
        assert!(!finding.to_string().contains("private_marker"));
        assert!(!finding.to_string().contains("secret_column"));
    }
}

#[test]
fn qualified_calls_aliases_and_indexed_inputs_resolve_to_their_declarations() {
    let app = Project::new(
        r#"import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.List;
class Jobs {
    void pages(java.net.URI[] urls) throws Exception {
        var client = HttpClient.newHttpClient();
        for (var url : urls) {
            client.send(HttpRequest.newBuilder(url).build(), HttpResponse.BodyHandlers.discarding());
        }
    }
    void documents(String[] paths) throws Exception {
        for (int i = 0; i < paths.length; ++i)
            java.nio.file.Files.readString(Path.of(paths[i]), StandardCharsets.UTF_8);
    }
    void indexed(List<Path> paths) throws Exception {
        for (int i = 0; i < paths.size(); i++) Files.readAllLines(paths.get(i));
    }
    void metadata(String[] names) throws Exception {
        for (var name : names) {
            Path p = java.nio.file.Paths.get("/tmp", name);
            Files.size(p);
        }
    }
}
"#,
    );
    let sites = [(HTTP, 12), (FILE, 17), (FILE, 20), (FILE, 25)];
    assert_eq!(
        app.scan("off", BOTH, &sites),
        app.scan("auto", BOTH, &sites)
    );
}

#[test]
fn resolving_an_absolute_child_does_not_depend_on_the_loop_item() {
    let app = Project::new(
        r#"import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
class Jobs {
    void paths(Path[] rows) throws Exception {
        for (Path base : rows) Files.readString(base.resolve("index"));
    }
    void fixed(Path[] rows) throws Exception {
        for (Path base : rows) Files.readString(base.resolve("/fixed"));
    }
    void unknown(Path[] rows, String name) throws Exception {
        for (Path base : rows) Files.readString(base.resolve(name));
    }
    void names(String[] rows, Path base) throws Exception {
        for (String name : rows) Files.readString(base.resolve(name));
    }
    void pages(URI[] rows, HttpClient client) throws Exception {
        for (URI base : rows) {
            client.send(HttpRequest.newBuilder(base.resolve("index")).build(), HttpResponse.BodyHandlers.ofString());
            client.send(HttpRequest.newBuilder(base.resolve("https://fixed.test/")).build(), HttpResponse.BodyHandlers.ofString());
        }
    }
}
"#,
    );
    let sites = [(FILE, 6), (FILE, 15), (HTTP, 19)];
    assert_eq!(
        app.scan("off", BOTH, &sites),
        app.scan("auto", BOTH, &sites)
    );
}

#[test]
fn helpers_rebind_positions_and_invalidate_reads_on_edits() {
    let app = Project::new(
        r#"package sample;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.sql.Connection;
class Jobs {
    static void pages(String[] urls, HttpClient c) throws Exception {
        for (String url : urls) {
            Helpers.fetch(url, "fixed", c);
            Helpers.fetch("fixed", url, c);
        }
    }
    static void contents(Path[] paths) throws Exception {
        for (Path path : paths) Helpers.load(path);
    }
    static void users(int[] ids, Connection db) throws Exception {
        for (int id : ids) Helpers.lookup(db, id);
    }
    static void qualified(Path[] paths) throws Exception {
        for (Path path : paths) sample.Helpers.load(path);
    }
}
"#,
    );
    let helper = r#"package sample;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.sql.*;
class Helpers {
    static void fetch(String tag, String url, HttpClient client) throws Exception {
        var req = HttpRequest.newBuilder(URI.create(url)).header("X-Tag", tag).build();
        client.send(req, HttpResponse.BodyHandlers.ofString());
    }
    static byte[] load(Path path) throws Exception {
        return Files.readAllBytes(path);
    }
    static void lookup(Connection db, int id) throws SQLException {
        var stmt = db.prepareStatement("SELECT code FROM t WHERE id=?");
        stmt.setInt(1, id);
        stmt.executeQuery();
    }
}
"#;
    app.write("Helpers.java", helper);
    let sites = [(HTTP, 9), (FILE, 13), (QUERY, 16), (FILE, 19)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("rebuild", BOTH, &sites));
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    for (finding, line) in clean.iter().zip([9, 12, 17, 12]) {
        let evidence = work(finding);
        let trace = evidence["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["span"]["line"], finding["line"]);
        assert_eq!(trace[1]["span"], evidence["operation_span"]);
        assert_eq!(trace[1]["span"]["line"], line);
    }
    app.write(
        "Helpers.java",
        &helper
            .replace("client.send(", "client.sendAsync(")
            .replace("return Files", "System.out.println(path); return Files")
            .replace("id=?", "id IN (?)"),
    );
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("Helpers.java", helper);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
}

#[test]
fn skip_shadowed_cached_batched_paced_deferred_and_ordered_reads() {
    let app = Project::new(
        r#"import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.util.*;
class Jobs {
    static class Mock {
        void readString(Path p) {}
        void send(HttpRequest request, HttpResponse.BodyHandler<String> handler) {}
    }
    void shadowed(Path[] paths, Mock Files) {
        for (Path path : paths) Files.readString(path);
    }
    void unused(URI[] urls, HttpClient c, Mock other) throws Exception {
        for (URI url : urls) {
            var request = HttpRequest.newBuilder(url).build();
            c.sendAsync(request, HttpResponse.BodyHandlers.ofString());
            other.send(request, HttpResponse.BodyHandlers.ofString());
            c.send(HttpRequest.newBuilder(url).DELETE().build(), HttpResponse.BodyHandlers.ofString());
            c.send(HttpRequest.newBuilder(url).POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            c.send(HttpRequest.newBuilder(url).uri(URI.create("https://fixed.test")).build(), HttpResponse.BodyHandlers.ofString());
        }
    }
    void constant(String[] ids, HttpClient c) throws Exception {
        for (String id : ids) {
            var request = HttpRequest.newBuilder(URI.create("https://fixed.test")).header("X-ID", id).build();
            c.send(request, HttpResponse.BodyHandlers.ofString());
        }
        for (String id : ids) {
            id = "fixed";
            c.send(HttpRequest.newBuilder(URI.create(id)).build(), HttpResponse.BodyHandlers.ofString());
        }
    }
    void ordered(Path[] paths, List<String> shared) throws Exception {
        for (Path path : paths) shared.add(Files.readString(path));
    }
    void charset(java.nio.charset.Charset[] charsets, Path fixed) throws Exception {
        for (var charset : charsets) Files.readString(fixed, charset);
    }
    static void page(URI uri, HttpClient c) throws Exception {
        c.send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString());
    }
    void cached(URI[] urls, Map<URI, String> cache, HttpClient c) throws Exception {
        for (URI url : urls) {
            if (cache.containsKey(url)) continue;
            page(url, c);
        }
    }
    void paced(URI[] urls, HttpClient c) throws Exception {
        for (URI url : urls) {
            c.send(HttpRequest.newBuilder(url).build(), HttpResponse.BodyHandlers.ofString());
            Thread.sleep(50);
        }
    }
    void deferred(URI[] urls, HttpClient c) {
        for (URI url : urls) {
            Runnable download = () -> {
                try { page(url, c); } catch (Exception e) { throw new RuntimeException(e); }
            };
        }
    }
    void bulk(URI[] urlBatches, HttpClient c) throws Exception {
        for (URI url : urlBatches) page(url, c);
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn jdbc_requires_an_executed_lookup_and_the_same_statement_and_positions() {
    let app = Project::new(
        r#"import java.sql.*;
class Jobs {
    static int reset(PreparedStatement q) throws SQLException {
        q.setInt(1, 0);
        return 0;
    }
    static AutoCloseable open(PreparedStatement q) throws SQLException {
        reset(q);
        return () -> {};
    }
    void users(Connection db, int[] ids, PreparedStatement unknown) throws Exception {
        var byKey = db.prepareStatement("SELECT value FROM t WHERE id=?");
        var byOther = db.prepareStatement("SELECT value FROM t WHERE id=?");
        var two = db.prepareStatement("SELECT value FROM t WHERE id=? AND owner=?");
        var update = db.prepareStatement("UPDATE t SET active=1 WHERE id=?");
        var locked = db.prepareStatement("SELECT value FROM t WHERE id=? FOR UPDATE");
        var bulk = db.prepareStatement("SELECT value FROM t WHERE id IN (?)");
        for (int id : ids) {
            unknown.setInt(1, id);
            unknown.executeQuery();
            byKey.setInt(1, id);
            byOther.executeQuery();
            byKey.setInt(1, id);
            byKey.setInt(1, 7);
            byKey.executeQuery();
            byKey.setInt(1, id);
            byKey.clearParameters();
            byKey.executeQuery();
            if (id > 0) byKey.setInt(1, id);
            byKey.executeQuery();
            two.setInt(1, id);
            two.executeQuery();
            two.setInt(2, id);
            two.setInt(2, 42);
            two.executeQuery();
            two.setInt(1, 42);
            two.setInt(3, id);
            two.executeQuery();
            update.setInt(1, id);
            update.executeQuery();
            locked.setInt(1, id);
            locked.executeQuery();
            bulk.setInt(1, id);
            bulk.executeQuery();
            byKey.setInt(1, id);
            int ignored = reset(byKey), size = byKey.executeQuery().getFetchSize();
            byKey.setInt(1, id);
            try (var first = open(byKey); var rs = byKey.executeQuery()) { rs.next(); }
            byKey.setInt(1, id);
        }
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}
