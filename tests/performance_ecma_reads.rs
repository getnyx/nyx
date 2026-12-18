//! Read and event-loop evidence through the CLI, including helper-only edits.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const FULL: &[&str] = &["--performance"];
const DATABASE: &[&str] = &["--database", "--no-performance"];
const BOTH: &[&str] = &["--database", "--performance"];
const HTTP: &str = "perf.javascript.http_request_in_loop";
const FILE: &str = "perf.javascript.sequential_await";
const SYNC: &str = "perf.javascript.blocking_in_async";
const QUERY: &str = "perf.javascript.query_in_loop";
const TS_HTTP: &str = "perf.typescript.http_request_in_loop";
const TS_FILE: &str = "perf.typescript.sequential_await";
const TS_SYNC: &str = "perf.typescript.blocking_in_async";
const TS_QUERY: &str = "perf.typescript.query_in_loop";

struct Project(TempDir);

impl Project {
    fn new(file: &str, body: &str) -> Self {
        let project = Self(tempfile::tempdir().unwrap());
        fs::create_dir(project.0.path().join("app")).unwrap();
        project.write(file, body);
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
            .filter(|d| {
                matches!(
                    d["id"].as_str(),
                    Some(HTTP | FILE | SYNC | QUERY | TS_HTTP | TS_FILE | TS_SYNC | TS_QUERY)
                )
            })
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
fn javascript_counts_only_the_request_key_and_consumed_sql_binds() {
    let app = Project::new(
        "jobs.js",
        r#"const { Pool } = require("pg");
const client = new Pool();
const request = fetch;
/** @param {Row[]} rows */
async function pages(rows) {
    for (const row of rows) {
        await request(`https://example.test/private_marker/${row.id}`, {method: "GET"});
    }
}
/** @param {Row[]} rows */
async function paced(rows) {
    for (const row of rows) {
        await delay();
        await globalThis.fetch(row.url);
        await fetch("https://example.test", {headers: {"X-Id": row.id}});
        await client.query("SELECT secret_column FROM t WHERE id=$1", [row.id]);
        await client.query("SELECT * FROM t WHERE id=$1", [42]);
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
    app.scan("auto", FULL, &[(HTTP, 7), (HTTP, 14)]);
    app.scan("auto", DATABASE, &[(QUERY, 16)]);
    let sites = [(HTTP, 7), (HTTP, 14), (QUERY, 16)];
    let reads = app.scan("off", BOTH, &sites);
    assert_eq!(app.scan("auto", BOTH, &sites), reads);
    assert_eq!(work(&reads[0])["async_pattern"], "sequential_await");
    assert!(work(&reads[1])["async_pattern"].is_null());
    assert_eq!(work(&reads[2])["work_unit"], "query executions");
    for read in reads {
        assert_eq!(work(&read)["operation_span"]["line"], read["line"]);
        assert_eq!(work(&read)["work_bound"], "rows.length");
        assert!(!read.to_string().contains("private_marker"));
        assert!(!read.to_string().contains("secret_column"));
    }
}

#[test]
fn mysql_promises_require_a_consumed_select_and_exact_question_mark_binds() {
    let app = Project::new(
        "jobs.js",
        r#"const mysql = require("mysql2/promise");
const pool = mysql.createPool(config);
const other = require("mysql2");
const callbacks = other.createPool(config);
/** @param {number[]} ids */
async function users(ids, owner) {
    const db = await mysql.createConnection(config);
    const pending = mysql.createConnection(config);
    for (const id of ids) {
        await pool.query("SELECT private_column FROM t WHERE owner=? AND id=?", [owner, id]);
        await db.execute("SELECT '?' FROM t WHERE id=? LIMIT 1", [id]);
        await pool.query("SELECT '?' FROM t WHERE id=?", [id]);
        await pool.query("SELECT name FROM t WHERE id=?", [owner, id]);
        await pool.query("SELECT name FROM t WHERE id=?", [owner]);
        await pool.query("SELECT name FROM t WHERE id=$1", [id]);
        await pool.query("SELECT name FROM t WHERE id=??", [id, id]);
        await pool.execute("SELECT name FROM t WHERE id=?", [...id]);
        await pool.execute("SELECT name FROM t WHERE id=?", [id], callback);
        await pool.execute("SELECT name FROM t WHERE id IN (?)", [id]);
        await pool.execute("DELETE FROM t WHERE id=?", [id]);
        await pool.execute("SELECT name FROM t WHERE id=? FOR UPDATE", [id]);
        await callbacks.query("SELECT name FROM t WHERE id=?", [id]);
        await pending.execute("SELECT name FROM t WHERE id=?", [id]);
        pool.query("SELECT name FROM t WHERE id=?", [id]);
    }
}
async function shadow(ids, pool) {
    for (const id of ids) await pool.execute("SELECT name FROM t WHERE id=?", [id]);
}
"#,
    );
    let sites = [(QUERY, 10), (QUERY, 11)];
    let reads = app.scan("off", DATABASE, &sites);
    assert_eq!(app.scan("auto", BOTH, &sites), reads);
    app.scan("auto", FULL, &[]);
    for read in reads {
        assert_eq!(work(&read)["work_unit"], "query executions");
        assert!(!read.to_string().contains("private_column"));
    }
}

#[test]
fn mysql_types_and_returned_helper_promises_preserve_database_evidence() {
    let app = Project::new(
        "jobs.ts",
        r#"import type { Pool as Db } from "mysql2/promise";
import { load } from "./helpers";
async function users(ids: number[], db: Db) {
    for (const id of ids) {
        await db.execute("SELECT name FROM t WHERE id=?", [id]);
        await load(id);
        load(id);
    }
    const conn = await db.getConnection();
    for (const id of ids) await conn.query("SELECT name FROM t WHERE id=?", [id]);
    conn.release();
}
async function other<Db>(ids: number[], db: Db) {
    for (const id of ids) await db.execute("SELECT name FROM t WHERE id=?", [id]);
}
"#,
    );
    let helper = r#"import { createPool as pool } from "mysql2/promise";
const client = pool(config);
export function load(key: number) {
    return client.query("SELECT name FROM t WHERE id=?", [key]);
}
"#;
    app.write("helpers.ts", helper);
    let sites = [(TS_QUERY, 5), (TS_QUERY, 6), (TS_QUERY, 10)];
    let reads = app.scan("off", DATABASE, &sites);
    assert_eq!(app.scan("auto", DATABASE, &sites), reads);
    assert_eq!(work(&reads[1])["trace"].as_array().unwrap().len(), 2);
    app.write("helpers.ts", &helper.replace("mysql2/promise", "mysql2"));
    app.scan("auto", DATABASE, &[sites[0], sites[2]]);
}

#[test]
fn type_parameters_shadow_client_annotations_but_leave_constructor_values_visible() {
    let app = Project::new(
        "jobs.ts",
        r#"import { Pool } from "pg";
async function users<Pool>(ids: number[], unknown: Pool) {
    const db = new Pool();
    for (const id of ids) {
        await db.query("SELECT name FROM t WHERE id=$1", [id]);
        await unknown.query("SELECT name FROM t WHERE id=$1", [id]);
    }
}
"#,
    );
    app.scan("off", DATABASE, &[(TS_QUERY, 5)]);
}

#[test]
fn typed_receivers_aliased_imports_and_fresh_results_are_supported() {
    let app = Project::new(
        "jobs.ts",
        r#"import { Client as Sql } from "pg";
import { fetch as download } from "undici";
import { readFile as contents } from "node:fs/promises";
import * as files from "node:fs";
async function query(ids: number[], client: Sql) {
    for (const id of ids) {
        await client.query("SELECT name FROM t WHERE id=$1", [id,]);
    }
}
async function pages(urls: string[]) {
    for (const url of urls) await download(url);
}
async function documents(paths: string[]) {
    const output: string[] = [];
    for (const path of paths) {
        const result = await contents(path, "utf8");
        output.push(result);
    }
    return output;
}
async function startup(path: string) {
    return files.readFileSync(path, "utf8");
}
"#,
    );
    let sites = [(TS_QUERY, 7), (TS_HTTP, 11), (TS_FILE, 16), (TS_SYNC, 22)];
    let reads = app.scan("off", BOTH, &sites);
    assert_eq!(app.scan("auto", BOTH, &sites), reads);
    assert_eq!(work(&reads[1])["async_pattern"], "sequential_await");
    assert_eq!(work(&reads[2])["async_pattern"], "sequential_await");
    assert_eq!(work(&reads[2])["work_bound"], "paths.length");
    assert_eq!(work(&reads[3])["async_pattern"], "blocking");
    assert!(work(&reads[3])["loop_span"].is_null());
}

#[test]
fn helpers_rebind_positional_inputs_and_lose_their_witness_on_an_edit() {
    let app = Project::new(
        "jobs.js",
        r#"import { page, read, sync, lookup } from "./helpers.js";
async function pages(urls) {
    for (const url of urls) {
        await page("default", url);
        await page(url, "fixed");
    }
}
/** @param {string[]} paths */
async function documents(paths) {
    for (const path of paths) {
        await read(path);
    }
}
async function startup() {
    sync(false);
    sync(true);
}
async function users(ids) {
    for (const id of ids) {
        await lookup(id);
    }
}
"#,
    );
    let helper = r#"import fs from "node:fs";
import { Pool } from "pg";
const pool = new Pool();
export async function page(other, url) {
    return await fetch(url);
}
export async function read(path) {
    return await fs.promises.readFile(path);
}
export function sync(run) {
    if (run) fs.statSync("fixed.txt");
}
export async function lookup(id) {
    return await pool.query("SELECT value FROM t WHERE id=$1", [id]);
}
"#;
    app.write("helpers.js", helper);
    let sites = [(HTTP, 4), (FILE, 11), (SYNC, 16), (QUERY, 20)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(app.scan("rebuild", BOTH, &sites), clean);
    assert_eq!(app.scan("auto", BOTH, &sites), clean);
    for (read, line) in clean.iter().zip([5, 8, 11, 14]) {
        let work = work(read);
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["span"]["line"], read["line"]);
        assert_eq!(trace[1]["span"], work["operation_span"]);
        assert_eq!(work["operation_span"]["line"], line);
    }
    app.write(
        "helpers.js",
        &helper
            .replace("fetch(url)", "fetch(url, {method: 'POST'})")
            .replace("return await fs", "await delay(); return await fs")
            .replace("fs.statSync", "fs.promises.stat")
            .replace("id=$1", "id=ANY($1)"),
    );
    app.scan("auto", BOTH, &[]);
    app.scan("off", BOTH, &[]);
}

#[test]
fn skip_ambiguous_mutating_cached_batched_deferred_and_ordered_operations() {
    let app = Project::new(
        "controls.js",
        r#"const fs = require("fs");
const { readFile: read } = require("fs/promises");
const { Client } = require("pg");
const db = new Client();
async function shadow(fetch, fs, db, urls) {
    fs.readFileSync("fixed");
    for (const url of urls) {
        await fetch(url);
        await db.query("SELECT name FROM t WHERE id=$1", [url]);
    }
}
async function mutations(urls, options, cache) {
    for (const url of urls) {
        await fetch(url, {method: "POST"});
        await fetch(url, {method: "GET", ...options});
        await fetch(url, {method: "GET", body: url});
        await fetch(url, {method: "POST", method: "GET"});
        await fetch(url, options);
        if (!cache.has(url)) await fetch(url);
        if (cache.get(url)) continue;
        await fetch(url);
    }
}
async function queries(ids, fixed) {
    for (const id of ids) {
        await db.query("DELETE FROM t WHERE id=$1", [id]);
        await db.query("SELECT value FROM t WHERE id IN ($1)", [id]);
        await db.query("SELECT value FROM t WHERE id=$1", [fixed, id]);
        await db.query("SELECT value FROM t WHERE id=$2", [id, fixed]);
        await db.query("SELECT value FROM t WHERE id=$1", [...id]);
        await db.query("SELECT value FROM t WHERE id=$1", [,id]);
        await db.query("SELECT value FROM t WHERE id=?", [id]);
        await db.query("SELECT value FROM t WHERE id=$1 FOR SHARE", [id]);
        await db.query("SELECT value FROM t WHERE id=SOME($1)", [id]);
        await db.query("SELECT value FROM t WHERE id=$1 FOR KEY SHARE", [id]);
        await db.query("SELECT pg_advisory_lock($1)", [id]);
        await db.query("SELECT nextval('seq') FROM t WHERE id=$1", [id]);
        await db?.query("SELECT value FROM t WHERE id=$1", [id]);
        await db.query(`SELECT value FROM t WHERE id=${id}`);
    }
}
/** @param {string[]} paths */
async function files(paths, out) {
    for (const path of paths) out.push(await read(path));
    for (const path of paths) await fs.promises.writeFile(path, "data");
    for (const path of paths) await fs.promises.readFile("constant");
    for (const path of paths) fs.promises.readFile(path);
    return paths.map(path => fs.readFileSync(path));
}
/** @param {string[]} paths */
async function paced(paths) {
    for (const path of paths) {
        await delay();
        await read(path);
    }
}
async function buffered(paths) {
    return Promise.all(paths.map(async path => await read(path)));
}
/** @param {string[]} paths */
async function writes(paths) {
    for (const path of paths) await read(path, {flag: "w"});
}
async function batchesOnly(batches) {
    for (const batch of batches) await fetch(batch.url);
}
async function prepared(urls) {
    const groups = chunks(urls, 64);
    for (const group of groups) await fetch(group.url);
}
async function rebound(urls, delegate) {
    const fetch = delegate;
    for (const url of urls) await fetch(url);
}
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn skip_request_objects_shared_offsets_and_unrelated_object_fields() {
    let app = Project::new(
        "objects.ts",
        r#"import { readFile, FileHandle } from "node:fs/promises";
async function requests(items: Request[]) {
    for (const item of items) await fetch(item);
}
async function contents(handles: FileHandle[]) {
    for (const handle of handles) await readFile(handle);
}
async function payloads(urls: string[]) {
    for (const url of urls) {
        const request = { tracking: url, endpoint: "/fixed" };
        await fetch(request.endpoint);
        await fetch(new Request(url, {method: "POST"}));
    }
}
"#,
    );
    app.scan("off", BOTH, &[]);
}

#[test]
fn replacing_methods_through_aliases_invalidates_original_receivers() {
    let body = r#"import fs from "node:fs";
import { Pool } from "pg";
const client = new Pool();
const alias = fs;
const readers = fs.promises;
const lookup = client;
const globals = globalThis;
alias.readFileSync = customRead;
readers.readFile = customAsyncRead;
lookup.query = customQuery;
globals.fetch = customDownload;
async function startup() {
    fs.readFileSync("startup.txt");
}
/** @param {string[]} paths */
async function files(paths) {
    for (const path of paths) await fs.promises.readFile(path);
}
async function users(ids) {
    for (const id of ids) await client.query("SELECT name FROM t WHERE id=$1", [id]);
}
async function pages(urls) {
    for (const url of urls) await fetch(url);
}
"#;
    let app = Project::new("jobs.js", body);
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
    let original = body
        .lines()
        .filter(|line| !line.contains(" = custom"))
        .collect::<Vec<_>>()
        .join("\n");
    app.write("jobs.js", &original);
    let sites = [(SYNC, 9), (FILE, 13), (QUERY, 16), (HTTP, 19)];
    assert_eq!(
        app.scan("auto", BOTH, &sites),
        app.scan("off", BOTH, &sites)
    );
}

#[test]
fn a_generic_read_helper_cannot_turn_request_objects_or_handles_into_independent_reads() {
    let source = r#"import { page, read } from './helpers';
import type { FileHandle } from 'node:fs/promises';
async function pages(items: Request[]) {
    for (const x of items) { const alias = x; await page(alias); }
}
async function files(handles: FileHandle[]) {
    for (const x of handles) await read(x);
}
"#;
    let app = Project::new("jobs.ts", source);
    app.write(
        "helpers.ts",
        "import {readFile} from 'node:fs/promises';
export async function page(value: any) { return await fetch(value); }
export async function read(value: any) { return await readFile(value); }",
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
    app.write(
        "jobs.ts",
        &source
            .replace("Request[]", "string[]")
            .replace("FileHandle[]", "string[]"),
    );
    app.scan("auto", BOTH, &[(TS_HTTP, 4), (TS_FILE, 7)]);
    let js = Project::new(
        "jobs.js",
        "/** @param {Request[]} requests */
async function run(requests) {for (const r of requests) await fetch(r);}",
    );
    js.scan("off", BOTH, &[]);
}

#[test]
fn a_promise_returned_through_plain_functions_must_reach_a_consumer() {
    let app = Project::new(
        "jobs.js",
        "import {load, forward} from './api.js';
async function users(ids) {
    for (const id of ids) await load(id);
}
async function pages(urls) {
    for (const url of urls) await forward(url);
}
function dispatched(ids) {
    for (const id of ids) load(id);
    for (const url of ids) forward(url);
}",
    );
    app.write(
        "api.js",
        "import {Pool} from 'pg';
const pool=new Pool();
export function load(id){return pool.query('SELECT name FROM t WHERE id=$1',[id]);}
function page(url){return fetch(url);}
export function forward(url){return page(url);}",
    );
    let expected = [(QUERY, 3), (HTTP, 6)];
    let sites = app.scan("off", BOTH, &expected);
    assert_eq!(sites, app.scan("auto", BOTH, &expected));
    assert_eq!(work(&sites[1])["trace"].as_array().unwrap().len(), 3);
}

#[test]
fn blocking_respects_short_circuit_ternary_and_early_return_guards() {
    let app = Project::new(
        "jobs.js",
        "import fs from 'node:fs';
function and(enabled){return enabled && fs.readFileSync('a');}
function or(skip){return skip || fs.readFileSync('a');}
function pick(skip){return skip ? 0 : fs.readFileSync('a');}
function early(enabled){if (!enabled) return; fs.readFileSync('a');}
async function test(){
    and(false); or(true); pick(true); early(false);
    and(true);
    or(false);
    pick(false);
    early(true);
    for(const path of []) fs.statSync(path);
    for(const path of []) and(true);
}",
    );
    app.scan("off", FULL, &[(SYNC, 8), (SYNC, 9), (SYNC, 10), (SYNC, 11)]);
}
