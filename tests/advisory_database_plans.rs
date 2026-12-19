//! File-based SQL and plan review stays independent of source language and performance mode.
use nyx_scanner::{
    commands::scan::{Diag, scan_with_index_parallel},
    database::index::Indexer,
    scan_no_index,
    utils::config::{AnalysisMode, Config, PerformanceMode},
};
use std::fs;

fn signatures(findings: &[Diag]) -> Vec<(String, usize, usize)> {
    let mut sites: Vec<_> = findings
        .iter()
        .map(|d| (d.id.clone(), d.line, d.col))
        .collect();
    sites.sort();
    sites
}

#[test]
fn saved_plans_and_sql_respect_gating_overrides_and_cache_refresh() {
    let project = tempfile::tempdir().unwrap();
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("plans.db")).unwrap();
    let root = project.path();
    let mysql = root.join("audit.mysql-plan.json");
    let sqlite = root.join("people.sqlite-plan.json");
    let plan = r#"{"query_block":{"table":{"table_name":"private_value","access_type":"ALL","rows_examined_per_scan":98000,"filtered":"0.50"}}}"#;
    fs::write(&mysql, plan).unwrap();
    fs::write(root.join("ignored.json"), plan).unwrap();
    fs::write(
        &sqlite,
        r#"[{"id":10,"parent":0,"detail":"USE TEMP B-TREE FOR ORDER BY"},
      {"id":15,"parent":0,"detail":"SEARCH private_value USING AUTOMATIC COVERING INDEX (id=?)"}]"#,
    )
    .unwrap();
    fs::write(
        root.join("sample.sqlite.sql"),
        "SELECT id FROM people ORDER BY random() LIMIT 2;",
    )
    .unwrap();
    fs::write(
        root.join("page.mysql.sql"),
        "SELECT id FROM orders ORDER BY id LIMIT 20000, 20;",
    )
    .unwrap();
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Off;
    let indexed =
        |cfg: &Config| scan_with_index_parallel("plans", pool.clone(), cfg, false, root).unwrap();
    assert!(indexed(&cfg).is_empty());
    cfg.advisory.database = true;
    for mode in [AnalysisMode::Ast, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let direct = scan_no_index(root, &cfg).unwrap();
        let sites = signatures(&direct);
        let ids: Vec<_> = sites.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "mysql.plan.selective_full_scan",
                "sql.query.deep_offset",
                "sql.query.random_order",
                "sqlite.plan.automatic_index",
                "sqlite.plan.temporary_btree"
            ]
        );
        for _ in 0..2 {
            let cached = indexed(&cfg);
            assert_eq!(signatures(&cached), sites);
            assert!(
                !serde_json::to_string(&cached)
                    .unwrap()
                    .contains("private_value")
            );
        }
    }
    cfg.analysis
        .disabled_rules
        .push("sql.query.deep_offset".into());
    fs::write(mysql, plan.replace("ALL", "ref")).unwrap();
    fs::write(
        sqlite,
        r#"[{"id":4,"parent":0,"detail":"SCAN people USING COVERING INDEX by_name"}]"#,
    )
    .unwrap();
    let fresh = indexed(&cfg);
    assert_eq!(fresh.len(), 1, "{fresh:?}");
    assert_eq!(fresh[0].id, "sql.query.random_order");
    cfg.advisory.database = false;
    assert!(indexed(&cfg).is_empty());
}

#[test]
fn engine_markers_keep_unrelated_indexes_out_of_postgres_catalog() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE users (id INT, age INT); CREATE INDEX by_age ON users(age);",
    )
    .unwrap();
    for suffix in ["mysql", "sqlite", "mssql"] {
        fs::write(
            root.join(format!("other.{suffix}.sql")),
            format!("CREATE INDEX by_age_{suffix} ON users(age);"),
        )
        .unwrap();
    }
    assert!(scan_no_index(root, &cfg).unwrap().is_empty());
    fs::write(
        root.join("extra.sql"),
        "CREATE INDEX also_age ON users(age);",
    )
    .unwrap();
    assert!(
        scan_no_index(root, &cfg)
            .unwrap()
            .iter()
            .any(|d| d.id == "postgres.duplicate-index")
    );
}

// MySQL 8.4.0, 810,000 synthetic rows, 90,000 customer IDs. We captured the
// same SELECT with the by_customer index visible, then invisible. Replaying
// the recorded timings keeps the test independent of the host's speed.
#[test]
fn mysql_optimizer_replay_separates_estimates_from_measured_rows() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let pair = include_str!("fixtures/mysql_optimizer/orders.mysql-plan-review.json");
    let plans: serde_json::Value = serde_json::from_str(pair).unwrap();
    fs::write(root.join("orders.mysql-plan-review.json"), pair).unwrap();
    for phase in ["before", "after"] {
        fs::write(
            root.join(format!("{phase}.mysql-plan.json")),
            plans[phase].to_string(),
        )
        .unwrap();
    }
    fs::write(
        root.join("before.mysql-analyze.txt"),
        include_str!("fixtures/mysql_optimizer/before.mysql-analyze.txt"),
    )
    .unwrap();
    fs::write(
        root.join("after.mysql-analyze.txt"),
        include_str!("fixtures/mysql_optimizer/after.mysql-analyze.txt"),
    )
    .unwrap();
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let hits = scan_no_index(root, &cfg).unwrap();
    assert_eq!(hits.len(), 3, "{hits:?}");
    assert!(hits.iter().all(|h| !h.path.contains("before.mysql-")));
    let lookup = |id: &str| hits.iter().find(|hit| hit.id == id).unwrap();
    let comparison = lookup("mysql.plan.lost_index_access");
    let msg = comparison.message.as_deref().unwrap();
    assert!(msg.contains("859281") && msg.contains("possible_keys"));
    assert_eq!(comparison.labels[0].1, "/after/query_block/table");
    let query = lookup("mysql.plan.selective_full_scan");
    assert!(query.message.as_deref().unwrap().contains("estimates"));
    let actual = lookup("mysql.analyze.slow_table_scan");
    assert_eq!(actual.line, 2);
    let msg = actual.message.as_deref().unwrap();
    assert!(msg.contains("810000") && msg.contains("104.0 ms"));
    assert!(actual.labels.iter().any(|(_, v)| v == "9 (<0.01%)"));
    let rendered = serde_json::to_string(&hits).unwrap();
    assert!(!rendered.contains("by_customer") && !rendered.contains("nyx_sample"));
}
