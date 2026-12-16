//! PHP stream and PDO evidence through the public CLI.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const BOTH: &[&str] = &["--database", "--performance"];
const HTTP: &str = "perf.php.http_request_in_loop";
const FILE: &str = "perf.php.sequential_read";
const QUERY: &str = "perf.php.query_in_loop";

struct App(TempDir);

impl App {
    fn new(source: &str) -> Self {
        let app = Self(tempfile::tempdir().unwrap());
        fs::create_dir(app.0.path().join("app")).unwrap();
        app.write("Jobs.php", source);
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
fn direct_reads_preserve_domains_bounds_and_private_inputs() {
    let app = App::new(
        r#"<?php
function pages(array $ids) {
    foreach ($ids as $id) {
        $uri = "https://example.test/private_marker/{$id}";
        file_get_contents($uri);
    }
}
function contents(array $ids) {
    $out = [];
    foreach ($ids as $id) {
        $out[] = file_get_contents(__DIR__ . '/docs/' . $id);
    }
    return $out;
}
function users(array $ids, PDO $db) {
    $sql = 'SELECT secret_column FROM people WHERE tenant=? AND id=?';
    $q = $db->prepare($sql);
    foreach ($ids as $id) {
        $q->execute([1, $id]);
        $q->execute([1, 42]);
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
    app.scan("auto", &["--performance"], &[(HTTP, 5), (FILE, 11)]);
    app.scan("auto", &["--database", "--no-performance"], &[(QUERY, 19)]);
    let sites = [(HTTP, 5), (FILE, 11), (QUERY, 19)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    assert_eq!(work(&clean[0])["work_unit"], "HTTP requests");
    assert!(work(&clean[0])["async_pattern"].is_null());
    assert_eq!(work(&clean[1])["async_pattern"], "sequential_read");
    assert_eq!(work(&clean[1])["work_unit"], "file reads");
    assert_eq!(work(&clean[2])["work_unit"], "query executions");
    for finding in clean {
        assert_eq!(work(&finding)["work_bound"], "count($ids)");
        assert_eq!(work(&finding)["operation_span"]["line"], finding["line"]);
        assert!(!finding.to_string().contains("private_marker"));
        assert!(!finding.to_string().contains("secret_column"));
    }
}

#[test]
fn qualified_and_aliased_reads_follow_only_the_used_positions() {
    let app = App::new(
        r"<?php
namespace Jobs;
use function file_get_contents as readItem;
use PDO as Connection;
function pages(array $ids) {
    $base = 'http://example.test/';
    foreach ($ids as $id) {
        readItem($base . \rawurlencode($id['code']), false);
    }
}
function contents(array $names) {
    for ($i = 0; $i < \count($names); $i++) {
        $path = '../' . $names[$i];
        \FILE_GET_CONTENTS($path);
    }
}
function users(array $ids, Connection $db) {
    $stmt = $db->prepare('SELECT name FROM people WHERE id=:key AND owner=:owner');
    foreach ($ids as $id) {
        $stmt->execute([':owner' => 1, 'key' => $id]);
    }
}
function accounts(array $ids) {
    $db = new \PDO('sqlite:example.db');
    foreach ($ids as $id) {
        $stmt = $db->prepare('SELECT code FROM accounts WHERE id = ? LIMIT 1');
        $stmt->execute(array($id));
    }
}",
    );
    let sites = [(HTTP, 8), (FILE, 14), (QUERY, 20), (QUERY, 27)];
    assert_eq!(
        app.scan("off", BOTH, &sites),
        app.scan("auto", BOTH, &sites)
    );
}

#[test]
fn helper_reads_rebind_only_consumed_arguments_and_follow_warm_edits() {
    let app = App::new(
        r"<?php
function pages(array $ids) {
    foreach ($ids as $tag) fetchItem($tag, 'fixed');
    foreach ($ids as $id) {
        fetchItem('fixed', $id);
    }
}
function contents(array $ids) {
    foreach ($ids as $id) loadItem($id);
}
function users(array $ids, PDO $db) {
    foreach ($ids as $id) findPerson($db, $id);
}
function replaced(array $ids) {
    foreach ($ids as $id) {
        replaceKey($id);
        fetchItem('fixed', $id);
    }
}",
    );
    let helpers = r"<?php
function fetchItem($tag, $id) {
    return file_get_contents('https://example.test/' . $id);
}
function loadItem($name) {
    return file_get_contents('./data/' . $name);
}
function findPerson(PDO $db, $id) {
    $stmt = $db->prepare('SELECT name FROM people WHERE id=?');
    $stmt->execute([$id]);
}";
    app.write("Helpers.php", helpers);
    let sites = [(HTTP, 5), (FILE, 9), (QUERY, 12)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("rebuild", BOTH, &sites));
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    for (finding, line) in clean.iter().zip([3, 6, 10]) {
        let evidence = work(finding);
        let trace = evidence["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["span"]["line"], finding["line"]);
        assert_eq!(trace[1]["span"], evidence["operation_span"]);
        assert_eq!(trace[1]["span"]["line"], line);
        assert_eq!(trace[1]["path"], "Helpers.php");
    }
    app.write(
        "Helpers.php",
        &helpers
            .replace(" . $id)", ")")
            .replace(
                "return file_get_contents('./",
                "echo $name; return file_get_contents('./",
            )
            .replace("id=?", "id IN (?)"),
    );
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("Helpers.php", helpers);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
}

#[test]
fn unknown_streams_options_shadowing_and_intervening_work_are_not_independent() {
    let app = App::new(
        r"<?php
namespace Jobs;
use function usleep as pause;
function file_get_contents($value) { return $value; }
function custom(array $ids) {
    foreach ($ids as $id) file_get_contents('https://example.test/' . $id);
}
function unknown(array $ids) {
    foreach ($ids as $id) \file_get_contents($id);
}
function wrapper(array $ids) {
    foreach ($ids as $id) \file_get_contents('php://filter/' . $id);
}
function ordered(array $ids) {
    $out = [];
    foreach ($ids as $id) {
        $data = \file_get_contents('/data/' . $id);
        echo $data;
        $out[] = $data;
    }
    return $out;
}
function options(array $ids, $context) {
    foreach ($ids as $id) {
        \file_get_contents('https://example.test/' . $id, false, $context);
        \file_get_contents('https://example.test/', false, null, $id);
        \file_get_contents('http://example.test/#' . $id);
        \file_get_contents(filename: 'https://example.test/' . $id);
        $f = fn() => \file_get_contents('https://example.test/' . $id);
    }
}
function cached(array $ids, array $cache) {
    foreach ($ids as $id) $cache[$id] ??= \file_get_contents('https://example.test/' . $id);
}
function paced(array $ids) {
    foreach ($ids as $id) {
        \file_get_contents('https://example.test/' . $id);
        pause(20);
    }
}
function limited(array $ids, $limiter) {
    foreach ($ids as $id) {
        $limiter?->wait();
        \file_get_contents('https://example.test/' . $id);
    }
}
function batched(array $idChunks) {
    foreach ($idChunks as $item) \file_get_contents('https://example.test/' . $item);
}
function replaced(array $ids) {
    foreach ($ids as $id) {
        $id = 1;
        \file_get_contents('https://example.test/' . $id);
    }
}",
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn pdo_requires_a_stable_statement_and_complete_matched_lookup_values() {
    let app = App::new(
        r"<?php
function users(array $ids, PDO $db, $other, PDOStatement $unknown) {
    $byKey = $db->prepare('SELECT name FROM t WHERE id=:key');
    $two = $db->prepare('SELECT name FROM t WHERE id=? AND owner=?');
    $mock = $other->prepare('SELECT name FROM t WHERE id=?');
    $update = $db->prepare('UPDATE t SET active=1 WHERE id=?');
    $locked = $db->prepare('SELECT name FROM t WHERE id=? FOR UPDATE');
    $bulk = $db->prepare('SELECT name FROM t WHERE id IN (?)');
    $offset = $db->prepare('SELECT name FROM t WHERE active=1 LIMIT ?');
    $changed = $db->prepare('SELECT name FROM t WHERE id=?');
    $changed = $other->prepare('SELECT name FROM t WHERE id=?');
    foreach ($ids as $id) {
        $unknown->execute([$id]);
        $byKey->execute(['key' => $id, 'key' => 42]);
        $byKey->execute(['other' => $id]);
        $byKey->execute([$id]);
        $two->execute([$id]);
        $two->execute([7, 8, $id]);
        $mock->execute([$id]);
        $update->execute([$id]);
        $locked->execute([$id]);
        $bulk->execute([$id]);
        $offset->execute([$id]);
        $changed->execute([$id]);
        $db->prepare('SELECT name FROM t WHERE id=?');
    }
}
function setters(array $ids, PDO $db) {
    $q = $db->prepare('SELECT name FROM t WHERE id=?');
    foreach ($ids as $id) {
        $q->bindValue(1, $id);
        $q->execute();
        $q->execute([transform($id)]);
    }
}",
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn unknown_calls_may_replace_streams_connections_and_statements_by_reference() {
    let app = App::new(
        r"<?php
function changedBase(array $ids) {
    $prefix = 'https://example.test/';
    change($prefix);
    $alias = $prefix;
    foreach ($ids as $id) file_get_contents($alias . $id);
}
function changedUrl(array $ids) {
    foreach ($ids as $id) {
        $url = 'https://example.test/' . $id;
        change($url);
        file_get_contents($url);
    }
}
function changedConnection(array $ids, PDO $db) {
    change($db);
    $alias = $db;
    $q = $alias->prepare('SELECT name FROM t WHERE id=?');
    foreach ($ids as $id) $q->execute([$id]);
}
function changedSql(array $ids, PDO $db) {
    $sql = 'SELECT name FROM t WHERE id=?';
    change($sql);
    $q = $db->prepare($sql);
    foreach ($ids as $id) $q->execute([$id]);
}
function changedStatement(array $ids, PDO $db) {
    $q = $db->prepare('SELECT name FROM t WHERE id=?');
    change($q);
    foreach ($ids as $id) $q->execute([$id]);
}",
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn unsent_fragments_and_one_time_keys_do_not_drive_requests() {
    let app = App::new(
        r"<?php
function load($prefix,$id) { return file_get_contents('https://example.test/' . $prefix . $id); }
function pages(array $ids) { foreach ($ids as $id) load('#', $id); }
function first(array $ids, $wanted) {
    foreach ($ids as $key => $id) {
        if ($key !== $wanted) continue;
        file_get_contents('https://example.test/' . $id);
    }
}",
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}
