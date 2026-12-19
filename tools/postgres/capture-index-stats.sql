-- psql -XqAt -v source_id=app-primary -f capture-index-stats.sql DBNAME > baseline.json
-- Requires PostgreSQL 15+. Give each primary or physical standby its own stable source_id.
\set ON_ERROR_STOP on

BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL stats_fetch_consistency = 'snapshot';

SELECT :'source_id' AS capture_source_id WHERE btrim(:'source_id') <> ''
\gset

WITH database AS MATERIALIZED (
    SELECT oid, dattablespace, pg_stat_get_db_stat_reset_time(oid) AS stats_reset,
           pg_is_in_recovery() AS in_recovery
    FROM pg_database
    WHERE datname = current_database()
), index_rows AS MATERIALIZED (
    SELECT coalesce(jsonb_agg(jsonb_build_object(
        'schema', namespace.nspname,
        'table', table_class.relname,
        'index', index_class.relname,
        'table_oid', table_class.oid::bigint,
        'index_oid', index_class.oid::bigint,
        'table_filenode', pg_relation_filenode(table_class.oid)::bigint,
        'index_filenode', pg_relation_filenode(index_class.oid)::bigint,
        'table_tablespace', coalesce(nullif(table_class.reltablespace, 0), database.dattablespace)::bigint,
        'index_tablespace', coalesce(nullif(index_class.reltablespace, 0), database.dattablespace)::bigint,
        'valid', indexes.indisvalid,
        'ready', indexes.indisready,
        'live', indexes.indislive,
        'primary', indexes.indisprimary,
        'unique', indexes.indisunique,
        'constraint_backing', EXISTS (
            SELECT 1 FROM pg_constraint WHERE conindid = indexes.indexrelid
        ),
        'clustered', indexes.indisclustered,
        'replica_identity', indexes.indisreplident,
        'partition_related', table_class.relispartition OR index_class.relispartition,
        'size_bytes', CASE WHEN NOT database.in_recovery THEN pg_relation_size(index_class.oid)::text END,
        'idx_scan', pg_stat_get_numscans(index_class.oid)::text,
        'n_tup_ins', pg_stat_get_tuples_inserted(table_class.oid)::text,
        'n_tup_upd', pg_stat_get_tuples_updated(table_class.oid)::text,
        'n_tup_hot_upd', pg_stat_get_tuples_hot_updated(table_class.oid)::text
    ) ORDER BY index_class.oid), '[]'::jsonb) AS rows
    FROM pg_index AS indexes
    JOIN pg_class AS table_class ON table_class.oid = indexes.indrelid
    JOIN pg_class AS index_class ON index_class.oid = indexes.indexrelid
    JOIN pg_namespace AS namespace ON namespace.oid = table_class.relnamespace
    CROSS JOIN database
    WHERE (table_class.relkind = 'r'
           OR (table_class.relkind = 'm' AND table_class.relispopulated))
      AND index_class.relkind = 'i'
      AND table_class.relpersistence <> 't'
      AND namespace.nspname NOT IN ('pg_catalog', 'information_schema')
      AND namespace.nspname !~ '^pg_toast'
)
SELECT jsonb_build_object(
    'source_id', :'capture_source_id',
    'server_version_num', current_setting('server_version_num')::integer,
    'dbid', database.oid::bigint,
    'captured_at', pg_stat_get_snapshot_timestamp(),
    'postmaster_started_at', pg_postmaster_start_time(),
    'stats_reset', database.stats_reset,
    'in_recovery', database.in_recovery,
    'track_counts', current_setting('track_counts')::boolean,
    'indexes', index_rows.rows
)
FROM database CROSS JOIN index_rows;

COMMIT;
