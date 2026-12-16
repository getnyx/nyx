# Database, performance, infrastructure, and API review

```sh
nyx scan . --database --no-verify --format sarif
nyx scan . --infrastructure --no-verify --format json
nyx scan . --performance --no-verify
nyx scan . --apis --no-verify
```

These options work with the normal index. Use `--all-domains` to enable them
together. Use `--all` to see every advisory that passes the severity,
confidence, and suppression filters. Set `database`, `infrastructure`,
`performance`, or `apis` under `[advisory]` in `nyx.local` for local dashboard scans.
List rule IDs with `nyx rules list --kind advisory`.

When a saved artifact for an enabled domain exceeds `scanner.max_file_size_mb`,
Nyx reports `advisory.artifact_size_limit` so the scan shows why it skipped the file.

## Database

| Input | Findings |
|---|---|
| Python | Django ORM calls that evaluate a loop-dependent query inside a loop |
| PostgreSQL `.sql` files | Equivalent indexes, candidate composite indexes, commands that require autocommit, and migrations that can rewrite tables, block writes, or drop columns still referenced by queries |
| Rust SQLx | Explicitly PostgreSQL-typed calls with literal SQL join schema and migration analysis in a full scan |
| `*.pg-plan.json` | Measured sort spills, including incremental sorts, batched hash operations, large row-estimate errors, and scans that filter out many rows |
| `*.pg-workload.json` | Execution hotspots, temporary I/O, planning costs, and slower mean execution in a later observation |
| `*.pg-index-stats.json` | Indexes with zero scans during an observed workload and evidence of storage or write overhead |

Scan the directory containing the schema and migrations together to review
queries against the resulting schema. Use `schema.sql` or `structure.sql` as the
baseline and place forward migrations under a migration directory or use
versioned filenames. Supply one logical PostgreSQL database per scan scope.
Index suggestions describe candidates whose benefit depends on the actual
workload, including the cost of maintaining the index.

Nyx tracks explicit transactions and savepoints within each migration file.
Schema advice uses the committed changes. Executed statements can still
produce lock or rewrite findings when their changes are later rolled back.
The transaction check flags commands such as `CREATE INDEX CONCURRENTLY`
inside an explicit transaction block. [PostgreSQL savepoints](https://www.postgresql.org/docs/current/sql-savepoint.html) · [PostgreSQL CREATE INDEX](https://www.postgresql.org/docs/current/sql-createindex.html)

Nyx tracks names generated for primary key and unique constraints using the
tables, indexes, and named constraints visible in the scan. For existing
databases with objects outside the scan, use a schema dump with the recorded
constraint names as the baseline. A deferrable key can cover the query's
ordering, but equality on that key can still return multiple rows.

Save PostgreSQL `EXPLAIN (FORMAT JSON)` output as a file ending in
`.pg-plan.json`. Execution-based rules use observations from an existing
`EXPLAIN (ANALYZE, FORMAT JSON)` capture. PostgreSQL executes the statement
when collecting `ANALYZE` data. For example, Nyx can compare estimates with
the full input consumed by an ordinary sort below `LIMIT`, even though the
sort itself returned only the requested rows.
[PostgreSQL EXPLAIN documentation](https://www.postgresql.org/docs/current/sql-explain.html)

See [Collect PostgreSQL workload evidence](postgres-workload.md) for the capture scripts and artifact formats.

## Application performance

| Area | Python | Rust |
|---|---|---|
| Memory | Unbounded `functools` caches with high-cardinality keys | Clones of known `String` or `Vec` buffers used only for length checks, repeated scratch-buffer allocations, and unchecked growth of a known `Vec` in an endless loop |
| Concurrency | Blocking sleep and synchronous HTTP calls in async code, including calls through resolvable same-file synchronous helpers | Standard `Mutex` or `RwLock` guards live across `await`, and selected standard library and Tokio blocking calls in async bodies |
| Networking | Requests calls without timeouts, including calls through a proven local session, repeated client setup or fixed GET and HEAD requests inside loops, and JSON encoded before being passed to `json=` | |
| Caching | Eager `dict.get` or `setdefault` fallbacks, duplicate dictionary lookups inside a loop, and cached coroutine or generator objects | |

Findings use resolvable imports, call arguments, and local type evidence. [Requests timeouts](https://requests.readthedocs.io/en/latest/user/quickstart/#timeouts) · [HTTPX clients](https://www.python-httpx.org/advanced/clients/) · [Python `functools`](https://docs.python.org/3/library/functools.html) · [Rust destructor scopes](https://doc.rust-lang.org/reference/destructors.html)

Rust lock findings follow known local guards through tuple and struct fields,
standard owners such as `Box`, pinned boxes, `std::iter::once`, and vectors
created from arrays. Nyx follows resolvable synchronous helpers in the same
file and tracks ownership changes from `push`, `pop`, `remove`, `truncate`,
and `append` on known vectors. The blocking check recognizes standard thread
joins and blocking Tokio channel methods.

The repeated-request advisory follows local Requests sessions and synchronous
or asynchronous HTTPX clients. It reviews eager GET and HEAD calls in repeating
`for` loops with a fixed HTTP URL and supported fixed arguments, such as query
parameters, representation headers, or a timeout. Findings omit request values.
Before sharing a response across iterations, check freshness and session state.
[Requests sessions](https://requests.readthedocs.io/en/latest/user/advanced/#session-objects) · [HTTPX async clients](https://www.python-httpx.org/async/#opening-and-closing-clients)

### Cargo builds and dependencies

Nyx reviews resolved dependency graphs, unused externs reported by rustc,
per-unit Cargo timings, and repeated build comparisons. See
[Review Cargo builds and dependencies](cargo-review.md) for capture commands
and the evidence each advisory uses.

## Terraform

With `--infrastructure`, Nyx reviews native `.tf` source for disabled RDS
automated backups, disabled DynamoDB point-in-time recovery, and explicitly
configured EBS gp2 volumes. It evaluates known scalar values, cross-file
locals, and known inputs in discovered local modules. It handles null defaults,
conditional expressions, `coalesce`, and conversions between supported scalar
values. It evaluates logical short-circuit cases when the configuration requires
Terraform 1.12 or later. Modules with unresolved inputs, overrides, or
`.tf.json` companions can leave checks without evidence.
Scan from a directory that includes the configuration and its local modules.
The index refreshes child findings when a module caller changes.

Save a plan as `*.tfplan.json` using `terraform show -json` on an existing
plan file. Nyx reports planned deletion or replacement of supported stateful
resources, reductions in selected protection settings, and changes to known
capacity or billing drivers. Cost findings describe the changed driver and
its direction when the values allow a comparison. Monetary cost depends on
pricing and usage data.

Terraform plan exports and PostgreSQL plan captures can contain sensitive
values. Keep the original artifacts local and use your normal secret handling
rules. Nyx emits the Terraform resource address or PostgreSQL plan node
location plus the evidence needed for the advisory.
[Terraform JSON plan format](https://developer.hashicorp.com/terraform/internals/json-format)

## AWS utilization and transfer

With `--infrastructure`, Nyx reads saved `*.aws-utilization.json` captures
and identifies low-activity EC2 instances, gp3 EBS volumes with potential
provisioned IOPS headroom, and EC2 Auto Scaling groups pinned at a capacity
limit. Findings require complete, representative
measurements and stable configuration. See [Review AWS utilization](aws-utilization.md)
for metric queries and the offline bundling command.

Nyx also checks Terraform for cross-zone NAT routing with a known same-zone
alternative and reviews saved `*.aws-transfer.json` evidence for same-region
S3 or DynamoDB traffic that could use a gateway endpoint. See
[Review AWS data transfer](aws-transfer.md).

## Kubernetes and Docker

| Input | Findings |
|---|---|
| Kubernetes YAML or JSON manifest | Selectors that fail to match Pod labels, explicit selectors on CronJob job templates, invalid rollout settings, resource requests above limits, and port-declaring workloads without readiness probes |
| `Dockerfile`, `Containerfile`, or a named variant | Explicit or locally inherited root defaults, shell-form startup commands, and npm dependency installs after a full-context copy |

For Helm, scan the rendered manifests. Kubernetes review handles multiple
documents, built-in workload types, and saved API collections such as
`DeploymentList`. Resource request and limit comparisons apply Kubernetes
quantity rounding. Dockerfile review uses the instructions and the local
stage graph. A project scan also checks local Compose build definitions for
Dockerfiles whose default stage builds exclusively for WASI. Runtime user and
startup recommendations are omitted for those builds. External base image
settings require image metadata.

## OpenAPI compatibility

Bundle two OpenAPI JSON documents, with the published contract under `before`
and the proposed contract under `after`.

```sh
jq -n --slurpfile before published.json --slurpfile after proposed.json \
  '{version: 1, before: $before[0], after: $after[0]}' > service.openapi-review.json
nyx scan service.openapi-review.json --apis --no-verify --all
```

Nyx reports removed operations, newly required request parameters, and removed
successful responses or their documented media types. It checks exact success
statuses and `2XX` ranges, accounting for exact status overrides. For supported
request schemas, it also checks required bodies and properties, media types, and
narrowed string or Boolean enums. Media matching accounts for parameters such as
`charset` and the most specific applicable declaration. Nyx resolves local
references and skips comparisons that depend on unresolved references or
unsupported schema features. Add [consumer cases](openapi-consumers.md) to
identify which recorded requests or response expectations a change affects.
[OpenAPI specification](https://spec.openapis.org/oas/v3.1.2.html)
