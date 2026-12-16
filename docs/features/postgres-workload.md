# Collect PostgreSQL workload evidence

Nyx reads saved PostgreSQL statistics locally. Use the scripts in
`tools/postgres` from a Nyx repository checkout. Each capture runs a read-only
transaction. The collectors keep counters and object identifiers. The workload
collector omits statement text.

## Statements

Run `capture-workload.sql` against PostgreSQL 17 or later with the
`pg_stat_statements` extension and a role that can read the statement IDs.
Use the same opaque `source_id` on one database node for every capture.

```sh
psql -XqAt -v source_id=orders-primary \
  -f tools/postgres/capture-workload.sql "$PGDATABASE" > before.json
```

Capture again during or after the workload of interest and save that result
as `after.json`. If PostgreSQL resets statement statistics during a capture,
the collector exits before writing the snapshot. Bundle the two exports into
a `*.pg-workload.json` file.

```sh
jq -n --slurpfile before before.json --slurpfile after after.json \
  '{version: 1, before: $before[0], after: $after[0]}' > orders.pg-workload.json
nyx scan orders.pg-workload.json --database --no-verify --all
```

To compare consecutive windows, capture three snapshots and put the earliest
one under the optional `baseline` key. Nyx then compares
`baseline → before` with `before → after` for statement identities with
comparable counters in both windows.
The regression advisory describes an increase in measured mean execution
time. Parameters, traffic, concurrency, and plans can all affect it.

Nyx uses the database OID, role OID, query ID, and top-level flag to match
statements. Distinct server starts, version or database changes, or a global
statistics reset make a pair unusable. Rows with different `stats_since`
timestamps or decreasing required counters are excluded from the comparison.
When a statement is missing from the earlier snapshot, Nyx uses its
accumulated counters if the earlier snapshot is complete or `stats_since`
proves the entry started after that snapshot. PostgreSQL can parse a statement
before a capture and leave it out of the statistics view until its first
measured plan or execution. Execution shares use the comparable top-level
statements present in the file.
The planner captures planning time only when tracking is enabled.

The advisory collector CI job runs the capture on PostgreSQL 17 using a
non-superuser statistics role. It checks that real captures produce execution
hotspot, regression, and temporary I/O advisories with the recorded query IDs.

The workload JSON shape has `version: 1` and the `before`, `after`, and
optional `baseline` snapshot objects. Each snapshot includes `source_id`,
`server_version_num`, `dbid`, `block_size`, `captured_at`,
`postmaster_started_at`, `stats_reset` (which may be null), and `statements`.
The collector sets `statements_complete: true` when it can read the query IDs
of all recorded statement rows for that database. Omit the flag for partial
snapshots.
Statement rows include `userid`, `queryid`, `toplevel`, `stats_since`,
`calls`, and `total_exec_time`. Include `plans`, `total_plan_time`, and
`temp_blks_written` when available. PostgreSQL measures times in milliseconds.
Query IDs and counters can be decimal strings to preserve 64-bit precision.

[PostgreSQL statement statistics](https://www.postgresql.org/docs/17/pgstatstatements.html)

For a measured plan from the same environment, include `VERBOSE` in the
saved PostgreSQL `EXPLAIN` output. When PostgreSQL computes a query ID, Nyx
shows it on plan findings so you can look up the related workload entry.
[PostgreSQL EXPLAIN options](https://www.postgresql.org/docs/17/sql-explain.html)

## Indexes

Use `capture-index-stats.sql` on PostgreSQL 15 or later. Capture the primary
and every physical replica that serves reads. Give each node its own stable
`source_id` and capture each replica before the first primary snapshot and
after the final primary snapshot. This covers the entire primary window.
The collector includes ordinary tables and populated materialized views.
Use a representative workload window of at least 30 days for review.

```sh
psql -XqAt -v source_id=orders-primary \
  -f tools/postgres/capture-index-stats.sql "$PGDATABASE" > primary-before.json
# Capture primary-after.json from the same node at the end of the window.
python3 tools/postgres/bundle-index-stats.py \
  --before primary-before.json --after primary-after.json \
  --confirm-observation > orders.pg-index-stats.json
nyx scan orders.pg-index-stats.json --database --no-verify --all
```

Repeat `--before` and `--after` for each additional read node. Use
`--confirm-observation` when the capture covers representative traffic and
every read node, and operations records support uninterrupted statistics
tracking and index identity. Paired snapshot counters can reveal resets and
recreations, but PostgreSQL endpoints alone cannot rule out every per-object
reset or an intervening topology change.

The bundler compares stable catalog identities and storage identifiers,
sums index scan deltas across the captured nodes, and uses primary deltas
for table writes. Nyx reports zero-scan indexes with at least 64 MiB of index
storage or at least 10,000 table inserts and non-HOT updates. Protected
indexes, partitions, incomplete observations, and evidence of interruptions
are excluded. The captures also identify indexes designated for `CLUSTER` so
Nyx can exclude them. Before changing an index, review infrequent workloads
and foreign-key operations, and measure its actual write and storage costs.

The import format has `version: 1`, an `observation` object with
`started_at`, `ended_at`, `representative`, and `all_read_nodes_observed`,
and an `indexes` array. Rows contain `schema`, `table`, `index`, OIDs
`table_oid` and `index_oid`, state flags `continuous`, `valid`, `ready`,
`live`, `primary`, `unique`, `constraint_backing`, `replica_identity`,
`partition_related`, and integer measurements `size_bytes`, `idx_scan`,
`n_tup_ins`, `n_tup_upd`, and `n_tup_hot_upd`. New captures also carry the
`clustered` flag. Older observations can omit it.

[PostgreSQL cumulative statistics](https://www.postgresql.org/docs/current/monitoring-stats.html)
