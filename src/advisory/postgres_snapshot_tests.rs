use super::{PostgresSummarySnapshot, scan_postgres};
use crate::database::index::Indexer;
use crate::summary::merge_summaries;
use crate::utils::Config;
use std::collections::HashMap;
use std::fs;

#[test]
fn postgres_project_analysis_skips_changed_inputs_before_cache_access() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir(root.join("migrations")).unwrap();
    let inputs = [
        (
            root.join("schema.sql"),
            "CREATE TABLE orders (id bigint PRIMARY KEY, old_status text);",
        ),
        (
            root.join("migrations/001_drop_status.sql"),
            "ALTER TABLE orders DROP COLUMN old_status;",
        ),
        (
            root.join("orders.rs"),
            r#"fn fetch() {
                sqlx::query::<sqlx::Postgres>("SELECT old_status FROM orders");
            }"#,
        ),
        (root.join("other.rs"), "fn other() {}"),
    ];
    let files: Vec<_> = inputs.iter().map(|(path, _)| path.clone()).collect();
    let hashes: HashMap<_, _> = inputs
        .iter()
        .map(|(path, source)| {
            fs::write(path, source).unwrap();
            (path.clone(), blake3::hash(source.as_bytes()))
        })
        .collect();
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let (query_file, query_source) = &inputs[2];
    let summaries = merge_summaries(
        crate::ast::extract_summaries_from_bytes(query_source.as_bytes(), query_file, &cfg)
            .unwrap(),
        None,
    );

    let db_dir = tempfile::tempdir().unwrap();
    let db_path = db_dir.path().join("scan.db");
    let pool = Indexer::init(&db_path).unwrap();
    let index = Indexer::from_pool("postgres", &pool).unwrap();
    let reader = rusqlite::Connection::open(&db_path).unwrap();
    let cache_count = || {
        reader
            .query_row(
                "SELECT COUNT(*) FROM project_analysis WHERE analyzer = 'postgres'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let scan = || {
        scan_postgres(
            &files,
            &cfg,
            Some(&index),
            Some(PostgresSummarySnapshot {
                summaries: &summaries,
                file_hash: &|path| hashes.get(path).copied(),
            }),
        )
        .unwrap()
    };

    for (file_index, changed_source) in [
        (0, "CREATE TABLE orders (id bigint, old_status text);"),
        (1, "-- changed\nALTER TABLE orders DROP COLUMN old_status;"),
        (2, "fn fetch() {}"),
        (3, *query_source),
    ] {
        let (path, original) = &inputs[file_index];
        fs::write(path, changed_source).unwrap();
        assert!(
            scan().is_empty(),
            "{} changed during the scan",
            path.display()
        );
        assert_eq!(cache_count(), 0);
        fs::write(path, original).unwrap();
    }

    assert!(
        scan()
            .iter()
            .any(|diag| diag.id == "postgres.migration-dropped-column")
    );
    assert_eq!(cache_count(), 1);
    fs::write(query_file, "fn fetch() {}").unwrap();
    assert!(scan().is_empty());
    fs::remove_file(query_file).unwrap();
    assert!(scan().is_empty());
    assert_eq!(cache_count(), 1);
}

#[test]
fn postgres_project_analysis_ignores_rollback_files_before_reads_and_snapshot_checks() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let migrations = root.join("migrations");
    fs::create_dir_all(migrations.join("rollback")).unwrap();
    let schema = root.join("schema.sql");
    let forward = migrations.join("001_index.up.sql");
    let down = migrations.join("001_index.down.sql");
    let rollback = migrations.join("rollback").join("001_index.sql");
    let missing = migrations.join("002_missing.down.sql");
    let inputs = [
        (
            schema.as_path(),
            "CREATE TABLE events (id int); CREATE INDEX first_event ON events (id);",
        ),
        (
            forward.as_path(),
            "CREATE INDEX CONCURRENTLY second_event ON events (id);",
        ),
    ];
    let hashes: HashMap<_, _> = inputs
        .iter()
        .map(|(path, source)| {
            fs::write(path, source).unwrap();
            (*path, blake3::hash(source.as_bytes()))
        })
        .collect();
    fs::write(&down, [0xff]).unwrap();
    fs::write(&rollback, "DROP INDEX first_event;").unwrap();
    let files = [schema.clone(), forward.clone(), down, rollback, missing];

    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let findings = scan_postgres(
        &files,
        &cfg,
        None,
        Some(PostgresSummarySnapshot {
            summaries: &Default::default(),
            file_hash: &|path| Some(hashes[path]),
        }),
    )
    .unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, "postgres.duplicate-index");
}
