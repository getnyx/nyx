use super::{
    COMPOSITE_INDEX, MIGRATION_DROPPED_COLUMN, MIGRATION_LOCK, MIGRATION_REWRITE,
    MIGRATION_TRANSACTION_STATEMENT, analyze,
};

#[test]
fn insert_population_tracks_transaction_and_savepoint_rollbacks() {
    let findings = analyze(&[(
        "migrations/001_combined.sql",
        "\
         CREATE TABLE combined (published int);\n\
         CREATE TABLE retained (published int);\n\
         BEGIN;\n\
         INSERT INTO combined VALUES (1);\n\
         ROLLBACK;\n\
         ALTER TABLE combined ADD COLUMN rolled_back_id serial;\n\
         BEGIN;\n\
         INSERT INTO retained VALUES (1);\n\
         SAVEPOINT before_insert;\n\
         INSERT INTO combined (published) VALUES (2);\n\
         ROLLBACK TO SAVEPOINT before_insert;\n\
         ALTER TABLE combined ADD COLUMN rolled_back_savepoint_id serial;\n\
         ALTER TABLE retained ADD COLUMN retained_id serial;\n\
         INSERT INTO combined (published) VALUES (3);\n\
         COMMIT;\n\
         ALTER TABLE combined ADD COLUMN committed_id serial;",
    )]);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.line, finding.rule_id))
            .collect::<Vec<_>>(),
        [(13, MIGRATION_REWRITE), (16, MIGRATION_REWRITE)],
        "{findings:?}",
    );
}

#[test]
fn truncate_population_tracks_transaction_and_savepoint_rollbacks() {
    let findings = analyze(&[(
        "migrations/001_truncate.sql",
        "\
         CREATE TABLE combined (published int);\n\
         INSERT INTO combined VALUES (1);\n\
         BEGIN;\n\
         TRUNCATE combined;\n\
         ROLLBACK;\n\
         ALTER TABLE combined ADD COLUMN rolled_back_id serial;\n\
         BEGIN;\n\
         SAVEPOINT before_truncate;\n\
         TRUNCATE combined;\n\
         ROLLBACK TO SAVEPOINT before_truncate;\n\
         ALTER TABLE combined ADD COLUMN rolled_back_savepoint_id serial;\n\
         TRUNCATE combined;\n\
         COMMIT;\n\
         ALTER TABLE combined ADD COLUMN emptied_id serial;",
    )]);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.line, finding.rule_id))
            .collect::<Vec<_>>(),
        [(6, MIGRATION_REWRITE), (11, MIGRATION_REWRITE)],
        "{findings:?}",
    );
}

#[test]
fn regular_reindex_on_partitioned_relations_requires_autocommit() {
    let findings = analyze(&[
        (
            "schema.sql",
            "\
            CREATE TABLE events (tenant int, id int, kept int,
                PRIMARY KEY (tenant, id)) PARTITION BY LIST (tenant);\n\
            CREATE TABLE events_1 PARTITION OF events FOR VALUES IN (1);",
        ),
        (
            "migrations/001_rebuild.sql",
            "\
            BEGIN;\n\
            REINDEX TABLE events;\n\
            ALTER TABLE events DROP COLUMN kept;\n\
            COMMIT;\n\
            BEGIN;\n\
            REINDEX INDEX events_pkey;\n\
            COMMIT;\n\
            REINDEX TABLE events;",
        ),
        ("queries.sql", "SELECT kept FROM events;"),
    ]);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.line, finding.rule_id))
            .collect::<Vec<_>>(),
        [
            (2, MIGRATION_TRANSACTION_STATEMENT),
            (6, MIGRATION_TRANSACTION_STATEMENT),
            (8, MIGRATION_LOCK),
        ],
        "{findings:?}"
    );
}

#[test]
fn rollback_to_savepoint_preserves_older_checkpoints_and_discards_newer_ones() {
    let findings = analyze(&[
        (
            "schema.sql",
            "CREATE TABLE events (id int, kept_outer int, kept_inner int, retired int);",
        ),
        (
            "queries.sql",
            "SELECT kept_outer, kept_inner, retired FROM events;",
        ),
        (
            "migrations/001_retire.sql",
            "\
            BEGIN;\n\
            SAVEPOINT checkpoint;\n\
            ALTER TABLE events DROP COLUMN kept_outer;\n\
            SAVEPOINT CHECKPOINT;\n\
            ALTER TABLE events DROP COLUMN kept_inner;\n\
            ROLLBACK TO SAVEPOINT checkpoint;\n\
            SAVEPOINT \"Checkpoint\";\n\
            ALTER TABLE events DROP COLUMN kept_inner;\n\
            ROLLBACK TO checkpoint;\n\
            ROLLBACK TO \"Checkpoint\";\n\
            ALTER TABLE events ALTER COLUMN id TYPE bigint;\n\
            ROLLBACK TO checkpoint;\n\
            RELEASE checkpoint;\n\
            ROLLBACK WORK TO CHECKPOINT;\n\
            ALTER TABLE events DROP COLUMN retired;\n\
            COMMIT;",
        ),
    ]);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule_id, MIGRATION_DROPPED_COLUMN);
    assert_eq!(findings[0].line, 15);
    assert!(findings[0].message.contains("public.events.retired"));
}

#[test]
fn releasing_parent_keeps_its_changes_and_discards_nested_savepoints() {
    let findings = analyze(&[
        (
            "schema.sql",
            "CREATE TABLE events (id int, retired int, kept int);",
        ),
        ("queries.sql", "SELECT retired, kept FROM events;"),
        (
            "migrations/001_retire.sql",
            "\
            BEGIN;\n\
            SAVEPOINT parent;\n\
            ALTER TABLE events DROP COLUMN retired;\n\
            SAVEPOINT nested;\n\
            RELEASE SAVEPOINT parent;\n\
            SAVEPOINT recovery;\n\
            ROLLBACK TO nested;\n\
            ALTER TABLE events ALTER COLUMN id TYPE bigint;\n\
            ROLLBACK TO recovery;\n\
            COMMIT;",
        ),
    ]);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule_id, MIGRATION_DROPPED_COLUMN);
    assert_eq!(findings[0].line, 3);
}

#[test]
fn savepoint_restores_local_search_path_and_tables_created_in_the_migration() {
    let findings = analyze(&[
        (
            "schema.sql",
            "\
            CREATE SCHEMA app;\n\
            CREATE SCHEMA stage;\n\
            CREATE TABLE public.events (id int, stamp int);\n\
            CREATE TABLE app.events (id int, stamp int);\n\
            CREATE TABLE stage.events (id int, stamp int);",
        ),
        (
            "migrations/001_indexes.sql",
            "\
            BEGIN;\n\
            SET search_path TO app;\n\
            CREATE TABLE created_here (id int);\n\
            SET LOCAL search_path TO stage;\n\
            SAVEPOINT restore;\n\
            SET SESSION search_path TO public;\n\
            DROP TABLE app.created_here;\n\
            ROLLBACK TO restore;\n\
            CREATE INDEX stage_index ON events (id);\n\
            CREATE INDEX scratch_index ON app.created_here (id);\n\
            COMMIT;\n\
            CREATE INDEX app_index ON events (id);\n\
            SET LOCAL search_path TO stage;\n\
            CREATE INDEX app_extra ON events (stamp);\n\
            RESET search_path;\n\
            CREATE INDEX public_index ON events (id);\n\
            SET search_path TO app;\n\
            SET search_path TO DEFAULT;\n\
            CREATE INDEX public_extra ON events (stamp);",
        ),
    ]);

    let expected = [
        (9, "\"stage\".events"),
        (12, "app.events"),
        (14, "app.events"),
        (16, "public.events"),
        (19, "public.events"),
    ];
    assert_eq!(findings.len(), expected.len(), "{findings:?}");
    for (finding, (line, table)) in findings.iter().zip(expected) {
        assert_eq!((finding.line, finding.rule_id), (line, MIGRATION_LOCK));
        assert!(finding.message.contains(table), "{finding:?}");
    }
}

#[test]
fn failed_transaction_cannot_commit_changes_and_skips_later_ordinary_ddl() {
    let findings = analyze(&[
        (
            "schema.sql",
            "CREATE TABLE events (id int, account int, stamp int, retained int);",
        ),
        (
            "queries.sql",
            "SELECT retained FROM events WHERE account = 1 ORDER BY stamp;",
        ),
        (
            "migrations/001_indexes.sql",
            "\
            BEGIN;\n\
            ALTER TABLE events DROP COLUMN retained;\n\
            ALTER TABLE events ALTER COLUMN id TYPE bigint;\n\
            CREATE UNIQUE INDEX CONCURRENTLY online ON events (account, stamp);\n\
            ALTER TABLE events ALTER COLUMN id SET NOT NULL;\n\
            COMMIT;",
        ),
    ]);

    let rules: Vec<_> = findings
        .iter()
        .map(|finding| (finding.path.as_str(), finding.line, finding.rule_id))
        .collect();
    assert_eq!(
        rules,
        [
            ("migrations/001_indexes.sql", 3, MIGRATION_REWRITE),
            (
                "migrations/001_indexes.sql",
                4,
                MIGRATION_TRANSACTION_STATEMENT,
            ),
            ("queries.sql", 1, COMPOSITE_INDEX),
        ],
        "{findings:?}"
    );
}

#[test]
fn known_duplicate_objects_abort_migration_transactions() {
    for statement in [
        "CREATE TABLE events (id int);",
        "CREATE INDEX existing ON events (id);",
        "ALTER TABLE events ADD COLUMN id int;",
    ] {
        let migration = format!(
            "BEGIN; ALTER TABLE events DROP COLUMN retained; {statement} \
             ALTER TABLE events ALTER COLUMN id TYPE bigint; COMMIT;"
        );
        let findings = analyze(&[
            (
                "migrations/000_create.sql",
                "CREATE TABLE events (id int, retained int); CREATE INDEX existing ON events (id);",
            ),
            ("queries.sql", "SELECT retained FROM events;"),
            ("migrations/001_retire.sql", &migration),
        ]);
        assert!(findings.is_empty(), "{statement}: {findings:?}");
    }
}

#[test]
fn creating_what_a_schema_file_shows_keeps_the_transaction_and_its_advice() {
    let findings = analyze(&[
        (
            "schema.sql",
            "\
            CREATE TABLE events (id int, made uuid, tag uuid);\n\
            CREATE INDEX events_id ON events (id);\n\
            CREATE TABLE logs (id int, made uuid);\n\
            CREATE TABLE copy (id int);",
        ),
        (
            "migrations/001_create.sql",
            "\
            BEGIN;\n\
            CREATE TABLE events (id int);\n\
            ALTER TABLE events ADD COLUMN tag uuid DEFAULT gen_random_uuid();\n\
            CREATE TABLE logs (id int, made uuid);\n\
            CREATE TABLE copy AS SELECT id FROM logs;\n\
            ALTER TABLE copy ADD COLUMN made uuid DEFAULT gen_random_uuid();\n\
            COMMIT;",
        ),
        (
            "migrations/002_extend.sql",
            "\
            BEGIN;\n\
            ALTER TABLE events ADD COLUMN made uuid DEFAULT gen_random_uuid();\n\
            CREATE INDEX events_id ON events (id);\n\
            ALTER TABLE events ADD COLUMN IF NOT EXISTS tag uuid DEFAULT gen_random_uuid();\n\
            CREATE INDEX IF NOT EXISTS events_id ON events (id);\n\
            ALTER TABLE events ALTER COLUMN id SET NOT NULL;\n\
            COMMIT;",
        ),
        (
            "migrations/003_again.sql",
            "\
            BEGIN;\n\
            ALTER TABLE logs ADD COLUMN made uuid DEFAULT gen_random_uuid();\n\
            ALTER TABLE logs ALTER COLUMN id SET NOT NULL;\n\
            COMMIT;\n\
            BEGIN;\n\
            ALTER TABLE events ADD COLUMN made uuid DEFAULT gen_random_uuid();\n\
            ALTER TABLE events ALTER COLUMN id SET NOT NULL;\n\
            COMMIT;\n\
            BEGIN;\n\
            CREATE INDEX events_id ON events (id);\n\
            ALTER TABLE events ALTER COLUMN id SET NOT NULL;\n\
            COMMIT;",
        ),
    ]);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line, finding.rule_id))
            .collect::<Vec<_>>(),
        [
            ("migrations/001_create.sql", 6, MIGRATION_REWRITE),
            ("migrations/002_extend.sql", 2, MIGRATION_REWRITE),
            ("migrations/002_extend.sql", 3, MIGRATION_LOCK),
            ("migrations/002_extend.sql", 6, MIGRATION_LOCK),
        ],
        "{findings:?}"
    );
}

#[test]
fn guarded_duplicate_objects_leave_the_transaction_active() {
    let findings = analyze(&[
        (
            "schema.sql",
            "CREATE TABLE events (id int, retired int); CREATE INDEX existing ON events (id);",
        ),
        ("queries.sql", "SELECT retired FROM events;"),
        (
            "migrations/001_retire.sql",
            "\
            BEGIN;\n\
            CREATE TABLE IF NOT EXISTS events (id int);\n\
            CREATE INDEX IF NOT EXISTS existing ON events (id);\n\
            ALTER TABLE events ADD COLUMN IF NOT EXISTS id int UNIQUE;\n\
            ALTER TABLE events ADD COLUMN IF NOT EXISTS id int DEFAULT random();\n\
            ALTER TABLE events DROP COLUMN retired;\n\
            COMMIT;",
        ),
    ]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule_id, MIGRATION_DROPPED_COLUMN);
    assert_eq!(findings[0].line, 6);
}

#[test]
fn rollback_to_savepoint_recovers_the_transaction_after_a_forbidden_command() {
    let findings = analyze(&[
        (
            "schema.sql",
            "\
            CREATE TABLE events (id int, account int, stamp int, retired int, retained int);\n\
            CREATE INDEX existing ON events (account, stamp);",
        ),
        (
            "queries.sql",
            "SELECT retired, retained FROM events WHERE account = 1 ORDER BY stamp;",
        ),
        (
            "migrations/001_retire.sql",
            "\
            BEGIN;\n\
            ALTER TABLE events DROP COLUMN retired;\n\
            SAVEPOINT recovery;\n\
            ALTER TABLE events DROP COLUMN retained;\n\
            DROP INDEX CONCURRENTLY IF EXISTS existing;\n\
            RELEASE recovery;\n\
            ROLLBACK TO recovery;\n\
            ALTER TABLE events ALTER COLUMN id TYPE bigint;\n\
            COMMIT;",
        ),
    ]);

    let rules: Vec<_> = findings
        .iter()
        .map(|finding| (finding.line, finding.rule_id))
        .collect();
    assert_eq!(
        rules,
        [
            (2, MIGRATION_DROPPED_COLUMN),
            (5, MIGRATION_TRANSACTION_STATEMENT),
            (8, MIGRATION_REWRITE),
        ],
        "{findings:?}"
    );
}

#[test]
fn chained_and_unfinished_transactions_respect_migration_file_boundaries() {
    let findings = analyze(&[
        (
            "schema.sql",
            "CREATE TABLE events (a int, b int, c int, d int);",
        ),
        (
            "queries.sql",
            "\
            SELECT b FROM events;\n\
            SELECT * FROM events WHERE a = 1 ORDER BY c, d;",
        ),
        (
            "migrations/001_changes.sql",
            "\
            START TRANSACTION;\n\
            ALTER TABLE events DROP COLUMN b;\n\
            COMMIT AND CHAIN;\n\
            ALTER TABLE events DROP COLUMN c;\n\
            ABORT AND CHAIN;\n\
            ALTER TABLE events DROP COLUMN d;",
        ),
        (
            "migrations/002_index.sql",
            "CREATE INDEX CONCURRENTLY online ON events (a, c, d);",
        ),
    ]);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule_id, MIGRATION_DROPPED_COLUMN);
    assert_eq!(findings[0].line, 2);
    assert!(findings[0].message.contains("public.events.b"));
}
