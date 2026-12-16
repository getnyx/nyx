//! Per-item Python reads through the CLI, including the existing fresh-client rule.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path};
use tempfile::TempDir;

const HTTP: &str = "perf.python.http_request_in_loop";
const QUERY: &str = "perf.python.query_in_loop";
const FRESH: &str = "perf.python.http_client_per_iteration";
const BOTH: &[&str] = &["--performance", "--database"];

struct Project(TempDir);

impl Project {
    fn new(source: &str) -> Self {
        let project = Self(tempfile::tempdir().unwrap());
        fs::create_dir(project.0.path().join("app")).unwrap();
        project.write("reports.py", source);
        project
    }

    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.path().join("app").join(name), source).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str]) -> Vec<Value> {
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
        let mut findings: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| matches!(d["id"].as_str(), Some(HTTP | QUERY | FRESH)))
            .cloned()
            .collect();
        findings.sort_by_key(|d| d["line"].as_u64().unwrap());
        findings
    }
}

fn sites(findings: &[Value]) -> Vec<(&str, u64)> {
    findings
        .iter()
        .map(|d| (d["id"].as_str().unwrap(), d["line"].as_u64().unwrap()))
        .collect()
}

#[test]
fn direct_reads_respect_domain_flags_and_share_the_fresh_client_finding() {
    let app = Project::new(
        r#"from requests import get as fetch
from httpx import Client, AsyncClient
from sqlite3 import Connection

def report(keys: list[int], client: Client, db: Connection):
    for key in keys:
        row = db.execute("SELECT private_column FROM items WHERE id = ?", (key,)).fetchone()
        status = client.head("https://example.test/private_path", params={"id": key})
        response = fetch(f"https://example.test/private_path/{key}", timeout=3)

async def statuses(keys: list[int]):
    async with AsyncClient() as client:
        for key in keys:
            result = await client.get(f"https://example.test/private_path/{key}")
"#,
    );
    let clean = app.scan("off", BOTH);
    assert_eq!(
        sites(&clean),
        [(QUERY, 7), (HTTP, 8), (FRESH, 9), (HTTP, 14)],
        "{clean:?}"
    );
    for finding in &clean {
        let work = &finding["evidence"]["performance"];
        let unit = if finding["id"] == QUERY {
            "query executions"
        } else {
            "HTTP requests"
        };
        assert_eq!(work["work_unit"], unit);
        assert_eq!(work["work_bound"], "len(keys)");
        assert_eq!(work["operation_span"]["line"], finding["line"]);
        assert_eq!(
            work["loop_span"]["line"],
            if finding["line"] == 14 { 13 } else { 6 }
        );
        assert!(!finding.to_string().contains("private_path"));
        assert!(!finding.to_string().contains("private_column"));
    }
    assert!(app.scan("auto", &[]).is_empty());
    assert_eq!(
        sites(&app.scan("auto", &["--database", "--no-performance"])),
        [(QUERY, 7)]
    );
    assert_eq!(
        sites(&app.scan("auto", &["--performance"])),
        [(HTTP, 8), (FRESH, 9), (HTTP, 14)]
    );
    assert_eq!(app.scan("auto", BOTH), clean);
}

#[test]
fn psycopg_reads_follow_typed_and_constructed_clients_and_used_keys() {
    let app = Project::new(
        r#"import psycopg as pg
from psycopg2 import connect as open_db
from repository import lookup

async def report(keys: list[int], db: pg.AsyncConnection, owner, dsn):
    with pg.connect(dsn) as conn:
        for key in keys:
            conn.execute("SELECT private_column FROM t WHERE id = %s", (key,))
            await db.execute("SELECT name FROM t WHERE id = %s", [key])
            db.execute("SELECT name FROM t WHERE id = %s", [key])
            lookup(conn, key, owner)
            lookup(conn, owner, key)

def legacy(keys: list[int], dsn):
    cur = open_db(dsn).cursor()
    for key in keys:
        cur.execute("SELECT name FROM t WHERE id = %s", (key,))
"#,
    );
    let helper = r#"from psycopg import Connection as Database

def lookup(conn: Database, key, note):
    with conn.cursor() as cur:
        cur.execute("SELECT name FROM t WHERE id = %(id)s", {"id": key, "note": note})
        return cur.fetchone()
"#;
    app.write("repository.py", helper);
    let flags = &["--database", "--no-performance"];
    let clean = app.scan("off", flags);
    assert_eq!(
        sites(&clean),
        [(QUERY, 8), (QUERY, 9), (QUERY, 11), (QUERY, 17)],
        "{clean:?}"
    );
    assert_eq!(
        clean[2]["evidence"]["performance"]["operation_span"]["line"],
        5
    );
    for finding in &clean {
        assert_eq!(
            finding["evidence"]["performance"]["work_unit"],
            "query executions"
        );
        assert!(!finding.to_string().contains("private_column"));
    }
    assert_eq!(app.scan("auto", flags), clean);
    app.write(
        "repository.py",
        &helper.replace("from psycopg", "from other"),
    );
    assert_eq!(
        sites(&app.scan("auto", flags)),
        [(QUERY, 8), (QUERY, 9), (QUERY, 17)]
    );
    assert!(app.scan("auto", &["--performance"]).is_empty());
}

#[test]
fn async_psycopg_requires_awaited_connections_and_executions() {
    let app = Project::new(
        r#"from psycopg import AsyncConnection as Db
import psycopg

async def run(keys: list[int], dsn):
    conn = await Db.connect(dsn)
    pending = Db.connect(dsn)
    async with await psycopg.AsyncConnection.connect(dsn) as managed:
        for key in keys:
            await conn.execute("SELECT name FROM t WHERE id = %s", (key,))
            await managed.execute("SELECT name FROM t WHERE id = %s", (key,))
            await pending.execute("SELECT name FROM t WHERE id = %s", (key,))
            managed.execute("SELECT name FROM t WHERE id = %s", (key,))
    for key in keys:
        await managed.execute("SELECT name FROM t WHERE id = %s", (key,))
    async with Db.connect(dsn) as unawaited:
        for key in keys:
            await unawaited.execute("SELECT name FROM t WHERE id = %s", (key,))

def combined(keys: list[int], dsn):
    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        for key in keys:
            cur.execute("SELECT name FROM t WHERE id = %s", (key,))

async def custom(keys: list[int], dsn):
    conn = await Db.connect(dsn, cursor_factory=custom_cursor)
    for key in keys:
        await conn.execute("SELECT name FROM t WHERE id = %s", (key,))
"#,
    );
    let clean = app.scan("off", BOTH);
    assert_eq!(
        sites(&clean),
        [(QUERY, 9), (QUERY, 10), (QUERY, 22)],
        "{clean:?}"
    );
    assert_eq!(app.scan("auto", BOTH), clean);
}

#[test]
fn cross_file_reads_trace_only_the_key_and_awaited_helper() {
    let app = Project::new(
        r#"from repository import lookup, remote as load

async def report(keys: list[int], db, client, owner):
    for key in keys:
        row = lookup(db, key, owner)
        response = await load(client, key)
        dropped = load(client, key)
        fixed = lookup(db, owner, key)
"#,
    );
    let helper = r#"import sqlite3
import httpx

def lookup(db: sqlite3.Connection, key: int, other: int):
    cur = db.cursor()
    return cur.execute("SELECT name FROM items WHERE id = :id", {"id": key, "extra": other}).fetchone()

async def remote(client: httpx.AsyncClient, key: int):
    return await client.get(f"https://example.test/items/{key}")
"#;
    app.write("repository.py", helper);
    let clean = app.scan("off", BOTH);
    assert_eq!(sites(&clean), [(QUERY, 5), (HTTP, 6)], "{clean:?}");
    for (d, name, line) in [(&clean[0], "lookup", 6), (&clean[1], "remote", 9)] {
        let work = &d["evidence"]["performance"];
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["function"], "report");
        assert_eq!(trace[0]["span"]["line"], d["line"]);
        assert_eq!(work["loop_span"]["line"], 4);
        assert_eq!(trace[1]["function"], name);
        assert!(Path::new(trace[1]["path"].as_str().unwrap()).ends_with("repository.py"));
        assert_eq!(trace[1]["span"]["line"], line);
        assert_eq!(trace[1]["span"], work["operation_span"]);
    }
    assert_eq!(app.scan("rebuild", BOTH), clean);
    assert_eq!(app.scan("auto", BOTH), clean);
    app.write(
        "repository.py",
        &helper.replace("await client.get", "client.get"),
    );
    let edited = app.scan("auto", BOTH);
    assert_eq!(sites(&edited), [(QUERY, 5)]);
    assert_eq!(edited, app.scan("off", BOTH));
}

#[test]
fn writes_batches_shadows_and_fixed_or_unexecuted_reads_do_not_count() {
    let app = Project::new(
        r#"import requests
import sqlite3
import httpx

def shadow(keys: list[int], requests, cursor):
    for key in keys:
        requests.get(key, timeout=3)
        cursor.execute("SELECT name FROM items WHERE id = ?", (key,))

def report(keys: list[int], cursor: sqlite3.Cursor, client: httpx.Client, owner: int):
    for key in keys:
        cursor.execute("UPDATE items SET hidden = 1 WHERE id = ?", (key,))
        cursor.execute("SELECT name FROM items WHERE id IN (?, ?)", (owner, key))
        cursor.execute("SELECT name FROM items WHERE id = ?", (owner,))
        client.post(f"https://example.test/items/{key}")
        client.get("https://example.test/catalog", timeout=key)
        client.build_request("GET", f"https://example.test/items/{key}")

async def dropped(keys: list[int], client: httpx.AsyncClient):
    for key in keys:
        pending = client.get(f"https://example.test/items/{key}")
"#,
    );
    let findings = app.scan("off", BOTH);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn repeated_paths_count_each_read_and_follow_positional_inputs() {
    let app = Project::new(
        r#"import sqlite3

def read(db: sqlite3.Connection, key, note):
    return db.execute("SELECT name FROM users WHERE id=?", (key,))

def twice(note, key, db):
    return read(db, key, note), read(db, key, note)

def report(rows: list[int], db, fixed):
    for row in rows:
        user = row
        result = twice(fixed, user, db)
        ignored = twice(user, fixed, db)
"#,
    );
    let findings = app.scan("off", BOTH);
    assert_eq!(sites(&findings), [(QUERY, 12)], "{findings:?}");
    let work = &findings[0]["evidence"]["performance"];
    assert_eq!(work["trace"].as_array().unwrap().len(), 3);
    assert_eq!(work["work_bound"], "len(rows) × 2");
    assert_eq!(work["work_unit"], "query executions");
    assert!(app.scan("off", &["--database", "--mode", "ast"]).is_empty());
    assert_eq!(
        app.scan("auto", &["--database", "--no-performance", "--mode", "cfg"]),
        findings
    );
}

#[test]
fn cached_batched_and_shadowed_helper_reads_are_quiet() {
    let app = Project::new(
        r#"import itertools
import httpx
import sqlite3

def read(key, client: httpx.Client):
    return client.get("https://example.test",params={"ids":key})

def cached(key, client, cache):
    value = cache.get(key)
    if value:
        return value
    return read(key,client)

def via_dict(db: sqlite3.Connection, params):
    return db.execute("SELECT name FROM users WHERE id=:key",params)

def queries(keys,db: sqlite3.Connection):
    for key in keys:
        params = {"key": 1, "other": key}
        db.execute("SELECT name FROM users WHERE id=:key",params)
        via_dict(db,params)

def collect(keys,client,cache):
    for key in keys:
        cached(key,client,cache)
        if key in cache:
            continue
        # Fetch a missing key.
        cache[key] = read(key,client)
    groups = itertools.batched(keys, 50)
    for group in groups:
        read(group,client)
    return [read(key,client) for key in keys if key not in cache]

def outer(read):
    def inner(keys,client):
        for key in keys:
            read(key,client)
    return inner

class Store:
    def lookup(self, key, client: httpx.Client):
        return client.get(key)
    def collect(self,keys,client,fake):
        self.lookup = fake
        for key in keys:
            self.lookup(key,client)
"#,
    );
    let findings = app.scan("off", BOTH);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn aliases_preserve_read_evidence_and_ignore_unused_named_binds() {
    let app = Project::new(
        r#"import requests
import sqlite3
def report(rows: list[int], db: sqlite3.Connection):
    fetch = requests.get
    for row in rows:
        fetch(row,timeout=3)
        binds = {"key": row, "other": 1}
        db.execute("SELECT name FROM users WHERE id=:key",binds)
"#,
    );
    let findings = app.scan("off", BOTH);
    assert_eq!(sites(&findings), [(FRESH, 6), (QUERY, 8)], "{findings:?}");
    for d in findings {
        assert_eq!(d["evidence"]["performance"]["work_bound"], "len(rows)");
    }
}

#[test]
fn module_rebindings_shadowed_self_and_overwritten_values_do_not_drive_reads() {
    let app = Project::new(
        r#"import httpx

def first(c: httpx.Client, key):
    return c.get(key)
def second(c: httpx.Client, key):
    return c.get(key)

if use_local:
    first = local
(second, other) = (local, None)

def run(keys, c: httpx.Client):
    for key in keys:
        first(c,key)
        second(c,key)
        c.get('https://example.test', params={'key':key, 'key':'fixed'})

class Service:
    def download(self,c:httpx.Client,key):
        return c.get(key)
    def run(owner,self,keys,c):
        for key in keys:
            self.download(c,key)
"#,
    );
    let findings = app.scan("off", BOTH);
    assert!(findings.is_empty(), "{findings:?}");
}
