//! Database review across all supported source languages in one project.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::{fs, path::Path};

const CASES: [(&str, &str, u64, &str); 10] = [
    (
        "people.c",
        "perf.c.query_in_loop",
        8,
        r#"#include <stddef.h>
#include <sqlite3.h>
void people(sqlite3 *db, const int *keys, size_t n) {
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(db, "SELECT name FROM people WHERE id=?", -1, &s, NULL);
    for (size_t i = 0; i < n; ++i) {
        sqlite3_bind_int(s, 1, keys[i]);
        sqlite3_step(s);
        sqlite3_reset(s);
    }
    sqlite3_finalize(s);
}
"#,
    ),
    (
        "accounts.cpp",
        "perf.cpp.query_in_loop",
        8,
        r#"#include <vector>
#include <sqlite3.h>
void accounts(sqlite3* db, const std::vector<int>& rows) {
    sqlite3_stmt* s = nullptr;
    sqlite3_prepare_v2(db, "SELECT name FROM accounts WHERE id=?", -1, &s, nullptr);
    for (int key : rows) {
        sqlite3_bind_int(s, 1, key);
        sqlite3_step(s);
        sqlite3_reset(s);
    }
    sqlite3_finalize(s);
}
"#,
    ),
    (
        "users.go",
        "perf.go.query_in_loop",
        6,
        r#"package jobs
import "database/sql"
func users(ids []int, db *sql.DB) {
    var name string
    for _, id := range ids {
        db.QueryRow("SELECT name FROM users WHERE id=$1", id).Scan(&name)
    }
}
"#,
    ),
    (
        "Jobs.java",
        "perf.java.query_in_loop",
        8,
        r#"import java.sql.*;
class Jobs {
    void users(int[] ids, Connection db) throws SQLException {
        String sql = "SELECT name FROM users WHERE id=?";
        try (PreparedStatement query = db.prepareStatement(sql)) {
            for (int id : ids) {
                query.setInt(1, id);
                try (ResultSet rs = query.executeQuery()) { rs.next(); }
            }
        }
    }
}
"#,
    ),
    (
        "customers.js",
        "perf.javascript.query_in_loop",
        6,
        r#"const { Pool } = require("pg");
const client = new Pool();
/** @param {Row[]} rows */
async function customers(rows) {
    for (const row of rows) {
        await client.query("SELECT name FROM customers WHERE id=$1", [row.id]);
    }
}
"#,
    ),
    (
        "users.php",
        "perf.php.query_in_loop",
        5,
        r"<?php
function users(array $ids, PDO $db) {
    $q = $db->prepare('SELECT name FROM users WHERE id=?');
    foreach ($ids as $id) {
        $q->execute([$id]);
    }
}
",
    ),
    (
        "items.py",
        "perf.python.query_in_loop",
        4,
        r#"from sqlite3 import Connection
def report(keys: list[int], db: Connection):
    for key in keys:
        row = db.execute("SELECT name FROM items WHERE id=?", (key,)).fetchone()
"#,
    ),
    (
        "users.rb",
        "perf.ruby.query_in_loop",
        4,
        r"class ReadUser < ActiveRecord::Base; end
def users(rows)
  rows.each do |id|
    ReadUser.find(id)
  end
end
",
    ),
    (
        "lib.rs",
        "perf.rust.query_in_loop",
        4,
        r#"use rusqlite::Connection;
fn load(ids: &[i64], conn: &Connection) {
    for id in ids {
        let _ = conn.query_row("SELECT name FROM users WHERE id = ?1", [id], |row| row.get::<_, String>(0));
    }
}
"#,
    ),
    (
        "orders.ts",
        "perf.typescript.query_in_loop",
        4,
        r#"import { Client as Sql } from "pg";
async function orders(ids: number[], client: Sql) {
    for (const id of ids) {
        await client.query("SELECT name FROM orders WHERE id=$1", [id]);
    }
}
"#,
    ),
];

#[test]
fn per_item_queries_follow_database_review_across_indexed_scans() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("app");
    fs::create_dir(&root).unwrap();
    for (file, _, _, source) in CASES {
        fs::write(root.join(file), source).unwrap();
    }

    let scan = |index: &str, flags: &[&str]| {
        let output = cargo_bin_cmd!("nyx")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_DATA_HOME", home.path().join("data"))
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--quiet",
                "--all",
                "--no-verify",
                "--format",
                "json",
                "--index",
                index,
            ])
            .args(flags)
            .arg(&root)
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        let mut queries: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"].as_str().unwrap().ends_with(".query_in_loop"))
            .cloned()
            .collect();
        queries.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        queries
    };

    let database = ["--database", "--no-performance"];
    let clean = scan("off", &database);
    assert_eq!(clean.len(), CASES.len(), "{clean:?}");
    for (file, id, line, _) in CASES {
        let finding = clean
            .iter()
            .find(|d| d["id"] == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(Path::new(finding["path"].as_str().unwrap()).ends_with(file));
        assert_eq!(finding["line"], line, "{id}");
        let work = &finding["evidence"]["performance"];
        assert_eq!(work["work_unit"], "query executions", "{id}");
        assert_eq!(work["operation_span"]["line"], line, "{id}");
    }

    assert_eq!(scan("rebuild", &database), clean);
    assert_eq!(scan("auto", &database), clean);
    assert!(scan("auto", &[]).is_empty());
    assert!(scan("auto", &["--performance"]).is_empty());
    assert_eq!(scan("auto", &["--database"]), clean);
}
