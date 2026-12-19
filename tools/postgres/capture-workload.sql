-- psql -XqAt -v source_id=app-primary -f capture-workload.sql DBNAME > before.json
-- Use the same opaque source_id for each capture from this server and database.
-- Requires PostgreSQL 17+, pg_stat_statements with stats_since, and pg_read_all_stats access.
\set ON_ERROR_STOP on

BEGIN READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL TIME ZONE 'UTC';

-- Require exactly one extension visible to a role that can read all statement IDs.
SELECT namespace.nspname AS pgss_schema
FROM pg_extension AS extension
JOIN pg_namespace AS namespace ON namespace.oid = extension.extnamespace
WHERE extension.extname = 'pg_stat_statements'
  AND current_setting('server_version_num')::integer >= 170000
  AND pg_has_role('pg_read_all_stats', 'USAGE')
  AND btrim(:'source_id') <> ''
\gset

SELECT coalesce(stats_reset::text, '') AS pgss_reset_before
FROM :"pgss_schema".pg_stat_statements_info
\gset

WITH database AS (
    SELECT oid FROM pg_database WHERE datname = current_database()
), statement_rows AS MATERIALIZED (
    SELECT count(*) FILTER (WHERE statements.queryid IS NULL) = 0 AS complete,
           coalesce(jsonb_agg(jsonb_build_object(
        'userid', statements.userid::bigint,
        'queryid', statements.queryid::text,
        'toplevel', statements.toplevel,
        'stats_since', statements.stats_since,
        'calls', statements.calls::text,
        'total_exec_time', statements.total_exec_time,
        'plans', statements.plans::text,
        'total_plan_time', statements.total_plan_time,
        'temp_blks_written', statements.temp_blks_written::text
    ) ORDER BY statements.userid, statements.queryid, statements.toplevel)
        FILTER (WHERE statements.queryid <> 0), '[]'::jsonb) AS rows
    FROM :"pgss_schema".pg_stat_statements(false) AS statements
    JOIN database ON database.oid = statements.dbid
)
SELECT jsonb_build_object(
    'source_id', :'source_id',
    'server_version_num', current_setting('server_version_num')::integer,
    'dbid', database.oid::bigint,
    'block_size', current_setting('block_size')::integer,
    'captured_at', clock_timestamp(),
    'postmaster_started_at', pg_postmaster_start_time(),
    'stats_reset', nullif(:'pgss_reset_before', '')::timestamptz,
    'statements_complete', statement_rows.complete,
    'statements', statement_rows.rows
)
AS workload_capture
FROM statement_rows
CROSS JOIN database
\gset

-- Publish the capture only when the global statistics epoch stayed stable.
SELECT true AS pgss_reset_unchanged
FROM :"pgss_schema".pg_stat_statements_info
WHERE coalesce(stats_reset::text, '') = :'pgss_reset_before'
\gset

COMMIT;
\echo :workload_capture
