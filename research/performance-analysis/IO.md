# Stage 5B · Per-item database and network reads

[Run the checks](../../docs/features/advisory-scans.md#per-item-requests-and-queries) on the directory containing both the loop and its helpers. Use `--database` for queries and `--performance` for HTTP. `--database --no-performance` keeps database review active. Neither group adds an automatic suggestion.

## Following a read

In the [SQLite example](io_growth.py), the call `account(db, row)` in `report` binds `row` to the second formal of the helper. That formal supplies a SQL placeholder. Nyx shows the call inside the loop as the primary location, links to the executed SELECT and reports up to `len(rows)` query executions. A changing connection alone cannot establish this dependency.

- The [read classifiers](../../src/performance/io.rs) identify execution sites using the existing Python, Django and Rust bindings. [Input tracking](../../src/performance/io/inputs.rs) retains bit sets for formal and loop item dependencies. The saved proofs omit SQL, URLs and request values.
- [Project analysis](../../src/performance/project/reads.rs) maps those inputs back through resolved positional calls. A helper can perform other work. Read evidence never justifies moving a call out of a loop. Async calls require a matching await. A constructed future alone is insufficient.
- One driver call can reach the same read twice. The report shows one representative path and counts both paths in the upper bound. A conditional path can run fewer times. Different driver sites stay separate. The model counts calls in source, excluding retries, redirects and database internals.
- The [existing direct Django rule](../../src/advisory/query_loops.rs) retains its AST behavior. A recognized pre-existing Python client warning gets loop evidence at its original site. The new structural rules require LOW severity and full, CFG or taint mode.
- The [shared facts](FUNCTION_FACTS.md) use schema version 5. The [project cache](CROSS_FUNCTION.md) includes settings, source digests and resolved targets. Only file-local results are replayed before the project join.

## Coverage and exclusions

| Rule | Supported cases | Examples left out |
| --- | --- | --- |
| `perf.django.query_in_loop` | Resolved model managers, supported predicate chains, terminal evaluations and eager materialization in helpers | Lazy filters, recognized QuerySet caches, bulk predicates, writes |
| `perf.python.query_in_loop` | SQLite connection or cursor, literal SELECT with positional or visible named binds | Extra dictionary entries, opaque named mappings, dynamic SQL, `executemany` |
| `perf.rust.query_in_loop` | SQLx query builders followed by binds and an awaited fetch, rusqlite row queries | SQLx macros, stored builders, unawaited fetches, recognized batch predicates |
| `perf.python.http_request_in_loop` | Requests and HTTPX GET or HEAD operations, including supported typed clients, aliases and awaited async calls | Changing only headers or timeout, writes, unknown clients, unawaited coroutines |
| `perf.rust.http_request_in_loop` | Blocking or awaited reqwest GET, including inline builders with query parameters and a send | Unsent builders, unawaited requests, custom clients, changing authentication alone |

The structural checks skip small known loops through eight iterations, unresolved dispatch, recursively dependent summaries and recognized cache or batch patterns. They follow up to eight frames and retain at most sixteen effects per helper. They do not model arbitrary transforms, custom caching, runtime monkey-patching, all SQL dialects, or the response behavior of external services. Review actual key cardinality, consistency and service limits before adopting a change.

## Executed example

The [paired example](io_growth.py) runs only its own two implementations against an in-memory SQLite database. It checks both outputs against the expected row sequence, including repeats and missing records, and counts SELECTs with SQLite's trace callback. It also scans those functions and verifies that only the original caller gets the finding.

| Input rows | Distinct keys | Original SELECTs | SELECTs in batches of 64 |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 1 | 1 | 1 | 1 |
| 64 | 64 | 64 | 🟢 1 |
| 65 | 65 | 65 | 🟢 2 |
| 130 | 130 | 130 | 🟢 3 |
| 1,000 | 130 | 1,000 | 🟢 3 |
| 4,000 | 130 | 4,000 | 🟢 3 |

The comparison assumes a stable table with a unique primary key. Latency and memory use were not measured.

## Qualification

The [labeled fixture](io_qualification.py) evaluates 56 matching and 56 control sites across four review configurations. Each pair changes one part of the operation or its execution context. The scores include 42 cross-file pairs. They measure regression coverage on examples used during development. Precision on real repositories remains open for [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).

| Rule | Hits | Correct exclusions | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| `perf.django.query_in_loop` | 12/12 | 12/12 | 100% | 100% |
| `perf.python.query_in_loop` | 11/11 | 11/11 | 100% | 100% |
| `perf.rust.query_in_loop` | 11/11 | 11/11 | 100% | 100% |
| `perf.python.http_request_in_loop` | 11/11 | 11/11 | 100% | 100% |
| `perf.rust.http_request_in_loop` | 11/11 | 11/11 | 100% | 100% |

The fixture checks that default review stays quiet for these rules and that combined review agrees with each domain run separately. With `--check`, the script also compares complete reports from unindexed, prebuilt, rebuilt, warm and incrementally verified scans. It edits only a helper and checks again for stale caller evidence. The [CLI tests](../../tests/performance_project_cli.rs) cover JSON, SARIF, stable triage IDs, rule controls, caller suppression and LOW gates with performance turned off.

Both feature configurations produced identical scores and SQLite counts, with zero duplicate sites, domain leaks or verification mismatches. The targeted suites passed 695 tests with default features and 684 with `--no-default-features`. The [memory](MEMORY.md) and [automatic](AUTOMATIC.md) samples retained their previous results. Static-only Clippy retained the existing large enum variant warning in [incremental.rs](../../src/commands/incremental.rs#L70).

Run the checks from the repository root. Repeat with `--no-default-features` on the Cargo command to check the static-only build.

```sh
cargo test --locked --test performance_io_django --test performance_io_python --test performance_io_rust --test performance_project_cli --test performance_cli --test advisory_http_repetition
python3 -B research/performance-analysis/io_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/io_growth.py --binary target/debug/nyx
```
