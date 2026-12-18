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
The [local dashboard](../serve.md#advisory-checks) offers the same choices under **Start scan**.
List rule IDs with `nyx rules list --kind advisory`.

When a saved artifact for an enabled domain exceeds `scanner.max_file_size_mb`,
Nyx reports `advisory.artifact_size_limit` so the scan shows why it skipped the file.

## Database

Choose **Database** in Start scan or run `nyx scan . --database --all --no-verify`.
Nyx reads source files and saved reports locally. It never connects to the database.
In **Findings**, filter by **Database** to see the operation, evidence and suggested review.

### Application queries

Nyx checks for a separate database operation for each loop item in all ten
supported languages. Full, CFG and taint analysis can follow a lookup into a
resolved helper. The [per-item query table](#per-item-requests-and-queries)
lists the evidence required for each driver.

| Language | Recognized database operations |
|---|---|
| Python | Django ORM, SQLite, Psycopg 3 including awaited calls, and psycopg2 cursor reads |
| JavaScript and TypeScript | Consumed `pg` queries and `mysql2/promise` queries or prepared executions |
| Rust | SQLx fetches and rusqlite row queries |
| Go | Parameterized `database/sql` reads |
| Java | JDBC prepared statements |
| PHP | PDO prepared statements with positional or named binds |
| Ruby | Active Record lookups on a recognized model |
| C and C++ | SQLite prepare, bind and step sequences |

These checks require a demonstrated link between the current item and a query.
Custom drivers, dynamic SQL and unrecognized wrappers can hide that link.
Database review works independently of `--performance`.

### SQL queries

For top-level SELECTs with a positive literal page size, Nyx checks for
offsets of 10,000 or more and for leading random ordering before a limit.
For example, `LIMIT 100000, 20` in a MySQL file asks the server to skip
100,000 rows to return up to 20. Check the query plan before changing pagination.

Name dialect-specific files `*.mysql.sql`, `*.sqlite.sql` or `*.mssql.sql`.
Nyx also recognizes the `mariadb`, `sqlite3` and `sqlserver` suffixes.
These files stay out of the PostgreSQL schema history. Plain `.sql` files
retain PostgreSQL migration review. Query checks skip files that fail to parse.

### MySQL optimizer

Save the JSON object from [MySQL EXPLAIN FORMAT=JSON](https://dev.mysql.com/doc/refman/8.4/en/explain.html)
in a file such as `orders.mysql-plan.json`. Use the version 1 format with a
`query_block` root. Nyx follows nested loops and supported subqueries.
For a full table scan with at least 10,000 estimated rows per scan and at most
10% expected to pass, Nyx distinguishes two cases.

- **Candidates listed, none selected**. Check join order, statistics and actual timings. A listed index may be unusable at this position in the join.
- **No candidate listed**. Compare the predicates with the available indexes. The plan alone cannot establish whether an index exists.

The [MySQL plan fields](https://dev.mysql.com/doc/refman/8.4/en/explain-output.html)
describe estimates. A scan may be the best choice, particularly if many rows qualify.

To check a change, save two plans for the **same query and parameter values**
together as `orders.mysql-plan-review.json`. You can combine two exported
JSON objects with `jq` and scan the result directly.

```sh
jq -s '{version: 1, before: .[0], after: .[1]}' before.mysql-plan.json after.mysql-plan.json > orders.mysql-plan-review.json
nyx scan orders.mysql-plan-review.json --database --all --no-verify
```

This example shows a switch from indexed access to a full scan.

```json
{
  "version": 1,
  "before": {"query_block": {"select_id": 1, "table": {
    "table_name": "orders", "access_type": "ref", "key": "by_customer",
    "rows_examined_per_scan": 4
  }}},
  "after": {"query_block": {"select_id": 1, "table": {
    "table_name": "orders", "access_type": "ALL", "possible_keys": ["by_customer"],
    "rows_examined_per_scan": 150000, "filtered": "0.10"
  }}}
}
```

Nyx reports a lost index access path when a matched table switches to a full
scan of at least 10,000 estimated rows and the estimate grows at least tenfold.
It checks whether the previous index still appears among the candidates.
Comparison matches unique table aliases in the same query block, including
reordered joins and plans wrapped in sort, grouping or duplicate-removal
operations. Ambiguous aliases and runtime index selection are skipped.
Keep the saved plans local if the SQL contains private values.

For measured evidence, save existing [EXPLAIN ANALYZE](https://dev.mysql.com/doc/refman/8.4/en/explain.html)
TREE output as `orders.mysql-analyze.txt`. Collecting that output executes the
statement. Nyx only reads the saved text. It reports table scans that return
at least 10,000 rows to their parent and spend at least 100 ms across loops.
The time comes from the iterator's average completion time multiplied by its
loop count. Parent timings include their children, so avoid adding those times
together. For a direct filter with the same loop count, Nyx also shows the
percentage of rows that passed.

### SQLite query plans

Save [EXPLAIN QUERY PLAN](https://www.sqlite.org/eqp.html) rows as a JSON array
in `*.sqlite-plan.json` with `id`, `parent` and `detail` fields. The SQLite CLI
can export this format with `-json` and `.explain off`. Nyx recognizes temporary
B-trees for sorting, grouping or DISTINCT and [automatic indexes](https://www.sqlite.org/optoverview.html#autoindex).
For frequently repeated lookups, compare the plan and timings before and after an index change.
SQLite can change the detail text between releases. Unknown descriptions are skipped.

### PostgreSQL

| Input | Findings |
|---|---|
| PostgreSQL `.sql` files | Equivalent indexes, candidate composite indexes, commands that require autocommit, and migrations that can rewrite tables, block writes, or drop columns still referenced by queries |
| Rust | In a full scan, explicitly PostgreSQL-typed SQLx calls with literal SQL also join schema and migration analysis |
| `*.pg-plan.json` | Measured sort spills, including incremental sorts, batched hash operations, large row-estimate errors, and scans that filter out many rows |
| `*.pg-workload.json` | Execution hotspots, temporary I/O, planning costs, and slower mean execution in a later observation |
| `*.pg-index-stats.json` | Indexes with zero scans during an observed workload and evidence of storage or write overhead |

Scan the directory containing the schema and migrations together to review
queries against the resulting schema. Use `schema.sql` or `structure.sql` as the
baseline and place forward migrations under a migration directory or use
versioned filenames. Supply one logical PostgreSQL database per scan scope.
Index suggestions describe candidates whose benefit depends on the actual
workload, including the cost of maintaining the index.

The baseline can be a dump taken after the migrations ran. A migration that
creates a table, index, or column the baseline already shows is reviewed as the
statement that created it. With `IF NOT EXISTS`, Nyx assumes the object was
already there. A column the baseline shows gets no advice when the same file
adds it after `CREATE TABLE IF NOT EXISTS`, because the table may be new. A
change to exactly the timestamp type or length limit the baseline shows is
reported as a rewrite, because the earlier type is not known.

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

| Command | Coverage | Output |
|---|---|---|
| `nyx scan .` | Direct blocking sleeps in Python coroutines | Separate **Performance** section |
| `nyx scan . --performance` | Full source review, saved Cargo reports and [CPU profiles](#measured-cpu-profiles) | Regular LOW findings and a separate CPU ranking |
| `nyx scan . --no-performance` | Skip performance checks and report imports | No performance section |

Automatic mode checks parsed source, including in AST mode. `perf.python.blocking_sleep` flags a direct call such as `time.sleep(0.2)` in a Python coroutine when the standard import resolves and the delay is a positive literal. For a coroutine delay, use `await asyncio.sleep(0.2)` with `asyncio` imported. Indirect calls, computed delays, deferred code and uncertain bindings can escape this check.

In the [release review](https://github.com/getnyx/nyx/blob/master/research/performance-analysis/RELEASE.md#promotion-decision), all 69 automatic reports matched the reviewed Python calls. The check missed two sleeps in async generators. Rust buffer copies had too few examples to qualify for automatic review.

Full review includes Python helpers and Rust buffer copies. For example, `perf.rust.redundant_buffer_clone` can flag `buffer.clone().len()` on a known owned `String` or supported `Vec`. Use `buffer.len()` directly. These source checks describe potential costs without running the application. Use a [CPU profile](#measured-cpu-profiles) to see which functions consumed CPU time for a particular workload.

You can triage repeated calls separately, even on the same line. Automatic and full review share the decision for each call. Older file-wide decisions still apply unless a more specific decision exists. See [dashboard triage](../serve.md#performance-checks).

Automatic suggestions respect disabled rules, triage, inline suppressions, and severity and confidence filters. Profiles that exclude LOW results skip this check. Automatic suggestions have no attack-surface score, so a positive `--min-score` hides them. They use no LOW slots. Ordinary findings have priority under `output.max_results`. Use `--performance --all` to see full review without the usual LOW budgets.

`--all-domains` enables full review. Add `--no-performance` to enable the other domains only. Per-item database reads belong to `--database`, including rules with IDs that start with `perf.`. See [configuration](../configuration.md#advisory-scans) for persistent defaults and [output formats](../output.md#automatic-performance-suggestions) for CI behavior.

### Measured CPU profiles

Use `--performance` to see where a measured workload spends CPU time, even
when no rule fires. Nyx reads an existing capture. It never starts a profiler
or runs the application to collect samples.

1. Use a CPU sampler to record a fixed amount of work. Export **one sampled
   profile** per [Speedscope JSON file](https://www.speedscope.app/file-format-schema.json).
   Include time weights, function names, source paths and one-based line numbers.
   Supply one-based byte columns when several functions share a line.
2. Put the capture in the project, in a directory included in the scan.
   Run `nyx cpu-profile` against the **exact source used to record it**.
   Generating a manifest for an old capture against newer code can misattribute samples.
3. Save the manifest with the suffix `.nyx-cpu.json` and scan the same root.
   Full, CFG and taint analysis support attribution.

```bash
nyx cpu-profile import.speedscope.json --workload 'import 10000 rows v1' > import.nyx-cpu.json
nyx scan . --performance --no-verify
```

Start with **Exclusive** to find the functions that used CPU directly.
Inspect **Inclusive** and the top call paths to find the callers that drove
the work. An unresolved leaf contributes to unattributed CPU. Check that
time before drawing conclusions about a partially symbolized workload.
The [output fields](../output.md#sampled-cpu) include related visible findings.

#### Compare a change

Record the original version, then save its manifest as ordinary JSON.
Keep both sets of captures under the root with distinct filenames.
Repeat the same work on the changed version, with the same machine, runtime,
build options and sampler. Use `--repeat` for additional independent runs.

```bash
# Before editing the source
nyx cpu-profile old-1.speedscope.json --repeat old-2.speedscope.json \
  --workload 'import 10000 rows v1' --environment 'worker-1 release cpu-1ms' > before.json

# After editing, rebuilding and recording the same workload
nyx cpu-profile new-1.speedscope.json --repeat new-2.speedscope.json \
  --workload 'import 10000 rows v1' --environment 'worker-1 release cpu-1ms' \
  --before before.json > import.nyx-cpu.json
nyx scan . --performance --no-verify
```

Nyx compares mean sampled CPU time per run. It reports observed ranges
when both versions have repeated runs. With a single run on either side,
run-to-run variation is unknown. A difference can reflect sampling noise.
Workload and environment labels must match exactly. You supply the meaning
of those labels and confirm that the samples measure CPU time.
Wall-clock captures, allocation profiles and call counts cannot establish CPU time.

Current source or capture changes invalidate the ranking. A changed baseline
capture removes the comparison while keeping a valid current ranking.
Recapture changed code before replacing its manifest. Automatic mode and
`--no-performance` skip this import.

### From a finding to a measured change

In the [worked example](https://github.com/getnyx/nyx/blob/master/research/performance-analysis/CPU_PROFILES.md#observed-result), a Python function called `missing` checked every row against a list of keys. Full review flagged `perf.python.repeated_linear_search`. The CPU profile ranked `missing` first. Building a set once per batch preserved the output order and duplicate rows for the integer inputs. Over three runs per version, mean sampled CPU fell from 949.09 ms to 315.11 ms (🟢 −66.8%). The rule cleared after the edit.

Check key equality and hashing before using a set. Measure the same workload again after the change, including the cost of building the set. A different mix of hits, misses or key counts can change the result.

### Full review

Full review covers Python, Rust, [JavaScript and TypeScript](#javascript-and-typescript), [Go](#go), [Java](#java), [PHP](#php), [Ruby](#ruby), the [C preview](#c-preview) and the [C++ preview](#c-performance-preview).
The structural checks use full, CFG or taint analysis. Use `--performance --all`
to include results beyond the usual LOW limits.

| Area | Python | Rust |
|---|---|---|
| Memory | Unbounded `functools` caches with high-cardinality keys | Clones of known `String` or `Vec` buffers used only for length checks, repeated scratch-buffer allocations, and unchecked growth of a known `Vec` in an endless loop |
| Recursion | Overlapping integer subproblems in direct recursive calls | Overlapping integer subproblems in direct recursive calls |
| Concurrency | Blocking sleep and synchronous HTTP calls in async code, including calls through synchronous helpers. Sequential file and HTTP reads | Standard `Mutex` or `RwLock` guards live across `await`, blocking calls in async code and synchronous helpers, and sequential file and HTTP reads |
| Networking | Requests calls without timeouts, including calls through a proven local session, repeated client setup or fixed GET and HEAD requests inside loops, and JSON encoded before being passed to `json=`. Per-item GET and HEAD requests through Requests or HTTPX | Per-item reqwest GET requests |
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

### Async helpers and sequential waits

Run `nyx scan . --performance --all` to see the full review. Two patterns can
delay async work for different reasons.

**Blocking a task** can stall other tasks on the same thread. A single call
can do this. For example, an async handler might call a synchronous helper
in a different file.

```python
# worker.py
import time

def pause(seconds):
    time.sleep(seconds)

# handler.py
from worker import pause

async def retry():
    pause(1)
```

Nyx points to `pause(1)` and traces the call to `time.sleep` in `worker.py`.
Use an async timer for a delay. For unavoidable synchronous work, consider
a bounded worker pool and check cancellation behavior. Passing `pause` to
`asyncio.to_thread` runs it in a worker. Passing `pause(1)` evaluates it first.

Full review follows resolved synchronous helpers for
`perf.python.blocking_sleep`, `perf.python.sync_http_in_async` and
`perf.rust.blocking_in_async`. Rust examples include standard file operations,
thread sleeps and blocking reqwest sends. Automatic review keeps its narrower
direct Python sleep check.

**Sequential waits** let other tasks run, but the next read starts only when
the previous one finishes.

```python
import asyncio
from pathlib import Path

async def read_all(paths: list[Path]):
    return [await asyncio.to_thread(path.read_bytes) for path in paths]
```

`perf.python.sequential_await` covers supported `Path` reads in
`asyncio.to_thread`. `perf.rust.sequential_await` covers selected awaited
`tokio::fs` and `async_std::fs` reads. For eligible HTTP requests Nyx adds
the evidence to the existing per-item finding. A loop with pacing or shared
state can still have a per-item finding without a concurrency suggestion.

Check that reads can overlap safely. Preserve result order, duplicates,
per-item errors and cancellation. Limit outstanding work to the available
capacity and respect rate limits. Measure with a representative workload
before changing concurrency.

Cross-file traces and sequential waits require full performance review in
CFG, taint or full analysis mode. [Output fields](../output.md#automatic-performance-suggestions)
distinguish these patterns from a measured runtime cost.

### JavaScript and TypeScript

Run `nyx scan . --performance` to review JavaScript and TypeScript, including
JSX and TSX. Consider a filter that scans a second array for every row.

```ts
function missing(rows: number[], keys: readonly number[]) {
    return rows.filter(row => !keys.includes(row))
}
```

Here `perf.typescript.repeated_linear_search` reports up to
`rows.length × keys.length` element visits. When the extra memory is
acceptable, build the index once per call.

```ts
function missing(rows: number[], keys: readonly number[]) {
    const known = new Set(keys)
    return rows.filter(row => !known.has(row))
}
```

Nyx looks for array annotations, JSDoc such as `@param {number[]} keys`,
or a guard such as `if (!Array.isArray(keys)) return []`. The receiver of
`includes` could also be a string. An unresolved receiver gets no array
indexing suggestion. A positional search with `indexOf` needs different
handling to preserve first matches, missing values, holes and `NaN`.

Rule IDs start with `perf.javascript.` or `perf.typescript.`.

| Rule suffix | What Nyx checks |
|---|---|
| `repeated_linear_search` | Repeated `includes` or `indexOf` on an unchanged array |
| `invariant_computation` | Repeated numeric sums with `reduce` |
| `repeated_allocation` | Full `slice()` or spread copies used for a length or element read |
| `growing_concatenation` | Replacing a private array with a longer copy using spread or `concat` |
| `http_request_in_loop` | Per-item fetch reads, including supported imports from Undici and node-fetch |
| `sequential_await` | Awaited Node.js file reads with no visible ordering dependency in a `for…of` loop |
| `blocking_in_async` | Synchronous Node.js file operations in async code or a synchronous helper |
| `overlapping_recursion` | Direct recursive functions and named constant arrows with overlapping argument paths |
| `query_in_loop` | Parameterized lookups with `pg` and `mysql2/promise` under `--database` |

Same-language calls can cross files through relative ES module imports.
Nyx skips ambiguous modules and unresolved dispatch. For a request trace,
verify method, rate limits, ordering and cancellation before batching
requests. For file reads, check whether the caller needs sequential
access. See [structured output](../output.md#automatic-performance-suggestions)
for bounds and call traces.

### Go

Run `nyx scan . --performance --all` from the module root to review Go
functions and their helpers together. For example, consider this lookup
in a function that imports `slices`.

```go
func missing(rows, keys []int) []int {
    var out []int
    for _, row := range rows {
        if !slices.Contains(keys, row) {
            out = append(out, row)
        }
    }
    return out
}
```

Each row can trigger a scan of every key. Nyx reports
`len(rows) × len(keys)` potential element visits at the call. If that work
matters for your inputs, build a membership map once and keep iterating over
`rows` to preserve order and duplicates. For a search that returns an index,
store the first position and preserve the missing value of `-1`.

Go review also covers repeated slice minima and maxima, regular expression
compilation, read-only clones, growing strings and overlapping recursion.
A trace can cross files in one package or follow an unambiguous import
within the scanned root module. Dynamic dispatch and external packages
do not supply helper bodies.

For a loop containing only `go work(item)`, Nyx can count launches.
Check the caller's input limits, cancellation and completion requirements
before introducing a worker pool. Sequential file reads and some HTTP reads
can also merit bounded concurrency. Check result ordering, shared state
and rate limits first. [Per-item SQL lookups](#per-item-requests-and-queries)
require `--database`. All Go checks here use full, CFG or taint analysis
and stay out of automatic review.

### Java

Use `nyx scan . --performance --all` to review Java methods together
with their helpers. Consider a filter that looks up each incoming key.

```java
import java.util.ArrayList;
import java.util.List;

class Report {
    static List<Integer> missing(List<Integer> rows, List<Integer> keys) {
        var out = new ArrayList<Integer>();
        for (int row : rows) {
            if (!keys.contains(row)) out.add(row);
        }
        return out;
    }
}
```

Nyx identifies `Report.missing`, the loop and the `contains` call.
The bound `len(rows) × len(keys)` describes potential element visits.
If the list stays unchanged and memory allows, build a `HashSet` on first
use and keep iterating over the rows. This preserves order and duplicates.
For position lookups, preserve first or last matches and the missing value
of `-1`. Check equality, hashing and null handling.

Java review also covers repeated reductions, regular expression compilation,
copies used for a single read, growing strings and overlapping recursion.
Traces can follow an unambiguous static helper across packages. Within a class,
they can follow an instance method when Java rules prevent overriding it.
Visible input changes and ambiguous targets limit those recommendations.

A loop calling `CompletableFuture.runAsync` or `supplyAsync` can submit
work faster than it finishes. Check the queue, outstanding work and memory
before choosing a limit. Sequential `Files` reads and synchronous HTTP
GETs can also merit batching. Check order, shared state, error handling
and rate limits first. JDBC lookups require `--database`. These Java checks
run in full, CFG and taint modes and stay out of automatic review.

### PHP

Run `nyx scan . --performance --all` to check repeated work on typed
arrays. Here each row can trigger a search through every key.

```php
<?php
function missing(array $rows, array $keys): array {
    $out = [];
    foreach ($rows as $row) {
        if (!in_array($row, $keys, true)) {
            $out[] = $row;
        }
    }
    return $out;
}
```

Nyx reports up to `count($rows) × count($keys)` element visits. If all
values are integers or strings, consider indexing them on first use.
Prefix the keys with their type so `1` and `"1"` stay distinct. Keep
iterating over the original rows to preserve order and duplicates.
For `array_search`, retain the first matching key and distinguish
key `0` from `false`.

Nyx also checks for repeated reductions, copies used for a read,
rebuilding a packed array on each append, overlapping recursion and
per-item calls to `file_get_contents`. A file read needs a recognizable
path and a simple loop with no visible ordering constraint. Check error
handling, order and storage throughput before overlapping reads.
Prepared PDO lookups require `--database`.

Calls can cross files through an unambiguous function or static method.
Inside a namespace, Nyx recognizes global built-ins through an explicit
global name such as `\in_array` or a matching `use function` import.
These PHP checks use full, CFG or taint mode and stay out of automatic review.

### Ruby

Run `nyx scan . --performance` to check what a method repeats inside
iterator blocks and `for` loops. For example, this method can scan the
whole `keys` array for each missing row.

```ruby
def missing(rows, keys)
  return [] unless keys.is_a?(Array)
  rows.reject { |row| keys.include?(row) }
end
```

Nyx reports up to `items(rows) × keys.length` element visits. When both
inputs contain integers, a hash of known keys can replace the repeated
search. Keep the traversal of `rows` to preserve order and duplicates.
Check equality before making this change. Ruby arrays compare with `==`
and hash keys use `hash` and `eql?`. For example, `1 == 1.0` is true
while `1.eql?(1.0)` is false.

Full review also checks repeated array reductions and copies, growing
arrays, overlapping integer recursion, per-item file and HTTP reads, and
thread creation without a visible limit. A thread count describes launches.
It cannot establish peak concurrency. Active Record lookups require
`--database`.

Nyx follows direct top-level helpers and unambiguous singleton methods,
including helpers loaded with a literal `require_relative`. It skips
untyped membership searches, opaque block arguments and dynamic dispatch.
These checks require full, CFG or taint mode. Automatic review stays unchanged.

### C preview

Run `nyx scan . --performance` on C source files to find repeated work.
For example, each unsuccessful lookup in this loop can scan every byte of
`keys` and its terminating null byte.

```c
#include <string.h>

size_t missing(const unsigned char *rows, size_t n, const char *keys) {
    size_t count = 0;
    for (size_t i = 0; i < n; ++i) {
        if (strchr(keys, rows[i]) == NULL) ++count;
    }
    return count;
}
```

Nyx reports up to `n × (strlen(keys) + 1)` byte positions. For frequent
lookups, consider indexing the bytes in a table on first use. Include zero
as a match, index by unsigned byte and stop at the first null byte. Measure
the cost of building the table on your typical inputs.

Full review also checks repeated `strlen`, scratch allocations, growing
`strcat` destinations, overlapping integer recursion, file opens, libcurl
GET transfers and POSIX thread creation. Use `--database` for SQLite lookups.

These preview checks run on `.c` files in full, CFG or taint mode. Nyx
follows direct helper calls with visible, compatible declarations. It skips
indirect calls, ambiguous definitions and files with unrecognized headers,
including quoted includes. It does not run the preprocessor or compile your
code. Check the optimized build before changing a loop, since the compiler
may already move invariant work outside it.

### C++ performance preview

Run `nyx scan . --performance --all` to review C++ functions. In this
example, a missing value forces `std::find` to visit every key.

```cpp
#include <algorithm>
#include <vector>

int missing(const std::vector<int>& rows, const std::vector<int>& keys) {
    int count = 0;
    for (int row : rows) {
        if (std::find(keys.begin(), keys.end(), row) == keys.end()) ++count;
    }
    return count;
}
```

Nyx reports up to `rows.size() × keys.size()` element visits. If you only
need membership, consider building a `std::unordered_set<int>` once when
there are rows to check. Include index construction and memory in your
benchmark. A set loses duplicate counts and positions.

Full review also covers repeated reductions, unnecessary copies, growing
strings, overlapping integer recursion, per-item file opens, libcurl GET
transfers and loops that start a thread per item before joining the group.
Use `--database` for SQLite lookups.

The preview runs in full, CFG and taint mode. It follows direct calls to
free functions with visible, matching declarations. It skips templates,
ambiguous overloads and files with unrecognized includes, including
project headers. Nyx does not run a preprocessor or a compiler. These
checks stay out of automatic review.

### Overlapping recursive calls

`nyx scan . --performance` checks for repeated subproblems in Python, Rust, JavaScript, TypeScript, Go, Java, PHP, Ruby, C and C++.
Consider a function that counts ways to climb stairs one or two at a time.

```python
def count_paths(n: int) -> int:
    if n <= 1:
        return 1
    return count_paths(n - 1) + count_paths(n - 2)
```

For five stairs, the two calls ask for four stairs and three stairs. Both
branches then ask for two stairs. Nyx points to the two call sites and shows
the shared arguments as `count_paths(n - 3)`. The same reasoning works for
several parameters when different routes reach the same tuple.

For a pure computation like this one, keep the previous two results and
calculate each new result once. A cache local to the computation is another
option when the state has more dimensions. Check memory use and whether the
result depends on anything outside the arguments. When two calls use the
same arguments immediately, a local variable may be enough.

The `overlapping_recursion` rules require CFG, taint or full analysis.
They cover direct calls with fixed integer decrements and recognizable
base cases. Nyx skips decorated functions, visible memo tables, separate
subtrees, fixed depth cutoffs and calls on mutually exclusive paths.
[Output fields](../output.md#automatic-performance-suggestions) describe
the two paths. Use a profiler to measure the cost on actual inputs.

### Repeated work in a function

Use `nyx scan . --performance` to review loops in Python and Rust. These eight
checks use control flow and function summaries in full, CFG and taint modes.
They are skipped in AST-only scans. Each finding points to an operation and
names the function and the loop that can repeat it.

```python
def missing(orders: list[int], customers: list[int]):
    return [order for order in orders if order not in customers]
```

Here `perf.python.repeated_linear_search` reports up to
`len(orders) × len(customers)` element visits. A match can stop a search early.
If keys are hashable and extra memory is acceptable, build the index once.
Guard empty inputs when building the index could do unnecessary work.

```python
def missing(orders: list[int], customers: list[int]):
    if not orders:
        return []
    known = set(customers)
    return [order for order in orders if order not in known]
```

| Python and Rust rule IDs | Python examples | Rust examples |
|---|---|---|
| `perf.python.repeated_linear_search`<br>`perf.rust.repeated_linear_search` | Membership, `index`, `count`, equality searches with `any`, `next` or `break` | Slice or vector `contains`, equality searches with `any`, `find`, `position` or `break` |
| `perf.python.invariant_computation`<br>`perf.rust.invariant_computation` | `sum`, `min` or `max` on unchanged numeric lists or tuples | Numeric iterator reductions, compiling a literal regex |
| `perf.python.repeated_allocation`<br>`perf.rust.repeated_allocation` | Temporary `bytearray` buffers, filled lists, read-only list copies and full list slices | Scratch vectors and strings, filled vectors, read-only copies of primitive slices and vectors |
| `perf.python.growing_concatenation`<br>`perf.rust.growing_concatenation` | Rebuilding a list, tuple, byte sequence or string with the previous result | Copying a `String` prefix with `format!` or `clone()` followed by addition |

Choose a frequency table for counts and a first-position index for the first
match. Preserve missing-value behavior, order and duplicates. Compute an
unchanged value on first use so an empty loop or skipped branch cannot raise
a new exception. For scratch storage, check ownership and restore any bytes
that must start at zero.

The [reported bounds](../output.md#automatic-performance-suggestions) describe
one execution of the indicated loop. Nyx can still report a repeated operation
when it lacks a trip count. Use a representative workload to measure the impact.

### Growing results and temporary storage

```python
def collect(rows: list[int]):
    values = []
    for row in rows:
        values = values + [row]
    return values
```

Each iteration copies the previous list and one new item into a new list.
With 1,000 rows that is 500,500 element references. Here
`values.append(row)` preserves the result and avoids rebuilding the prefix.
If other code keeps earlier versions of the list, appending in place can
change those snapshots. Nyx skips visible escapes and resets.

For a growing Rust `String`, try `push_str` for plain text or `write!` for
formatted values. If the size of each chunk is unknown, the finding reports
how many times the result can be rebuilt. It makes no estimate of bytes copied.

For a repeated `data[:][i]` on a list or `data.to_vec()[i]` on a primitive
slice, read from the original when a separate copy serves no purpose. For
temporary filled storage such as `[0] * width` or `vec![0u8; width]`, allocate
on first use. Keep the required length and reset every element whose initial
value matters. Check that the next iteration can reuse the storage safely.

### Repeated work across helpers

Scan the caller and its helpers together with `nyx scan . --performance`.
For example, a loop in `orders.py` can repeat a search in `helpers.py`.

```python
# orders.py
from helpers import has_customer

def missing(orders: list[int], customers: list[int]):
    return [o for o in orders if not has_customer(customers, o)]

# helpers.py
def has_customer(items: list[int], key: int):
    return key in items
```

Nyx reports one finding at the call in `missing` and traces it to
`key in items`. The bound uses the caller’s names, `len(orders) × len(customers)`.
For this integer membership check, consider passing a set built once before
the loop. Check that the helper’s other callers can use the updated interface.

Nyx follows direct Python and Rust calls, including supported imports,
forwarding helpers and calls on `self`. It skips unresolved targets, recursive
paths, and cases where it cannot establish that the input stays stable.
Findings are grouped by the function driving the loop. Use `--performance --all`
to see additional findings hidden by the LOW limits.

When a helper already has a Rust clone warning, full review adds the loop
evidence to that warning. Its rule ID, primary location and triage key stay
the same.

### Per-item requests and queries

```python
import sqlite3

def account(db: sqlite3.Connection, key: int):
    return db.execute("SELECT name FROM accounts WHERE id = ?", (key,)).fetchone()

def report(rows: list[int], db):
    for row in rows:
        print(account(db, row))
```

Run `nyx scan . --database` to see the call in `report` and the query in
`account`. The loop can execute the query up to `len(rows)` times. Consider
fetching the distinct keys in bounded batches and looking up the results
in the original order. Test repeated keys and missing accounts.

| Review | Rule | What must depend on the current item |
|---|---|---|
| `--database` | `perf.django.query_in_loop` | A predicate in a query that Django evaluates |
| `--database` | `perf.python.query_in_loop` | A SQLite bind or Psycopg `%s` or `%(name)s` bind in a SELECT |
| `--database` | `perf.rust.query_in_loop` | A bind in an awaited SQLx fetch or a rusqlite row query |
| `--database` | `perf.javascript.query_in_loop` and `perf.typescript.query_in_loop` | A numbered `pg` bind or a `mysql2/promise` question-mark bind in a consumed SELECT |
| `--database` | `perf.go.query_in_loop` | A `?` or `$1`-style WHERE bind in a consumed `database/sql` SELECT |
| `--database` | `perf.java.query_in_loop` | A JDBC predicate parameter set on a prepared SELECT before `executeQuery()` |
| `--database` | `perf.php.query_in_loop` | A positional or named WHERE bind supplied to a prepared PDO SELECT at `execute` |
| `--performance` | `perf.php.http_request_in_loop` | An HTTP or HTTPS URL passed to `file_get_contents` without an explicit context |
| `--database` | `perf.ruby.query_in_loop` | Per-item `find` or ID-based `find_by` and `find_by!` on a recognizable Active Record model |
| `--performance` | `perf.ruby.http_request_in_loop` | Per-item `Net::HTTP.get` or `get_response` |
| `--database` | `perf.c.query_in_loop` | SQLite `SELECT` with one bound lookup key and a step per item |
| `--performance` | `perf.c.http_request_in_loop` | libcurl GET with a per-item URL and an explicit HTTP or HTTPS protocol list |
| `--database` | `perf.cpp.query_in_loop` | SQLite `SELECT` with one bound lookup key and a step per item |
| `--performance` | `perf.cpp.http_request_in_loop` | libcurl GET with a per-item URL and an explicit HTTP or HTTPS protocol list |
| `--performance` | `perf.java.http_request_in_loop` | The URI of a GET submitted with `HttpClient.send` |
| `--performance` | `perf.go.http_request_in_loop` | A URL passed to `http.Get` or a typed `*http.Client` GET |
| `--performance` | `perf.javascript.http_request_in_loop` and `perf.typescript.http_request_in_loop` | A fetch URL in a consumed read |
| `--performance` | `perf.python.http_request_in_loop` | A Requests or HTTPX GET or HEAD URL or query parameter |
| `--performance` | `perf.rust.http_request_in_loop` | A reqwest GET URL or query parameter, sent synchronously or awaited |

These checks follow resolved positional calls in full, CFG and taint scans
at LOW severity. The direct Django check also runs in AST mode. A Python
request that already has a fresh-client warning keeps that warning and gains
the loop evidence. A changing timeout or header alone cannot establish a
per-item lookup. Nyx skips recognized cache guards, batches and unexecuted
builders. Dynamic dispatch and custom cache layers can obscure the evidence.

For HTTP, check that the service supports bulk requests and preserves the
required error and ordering behavior. The bounds count calls in the source.
Measure actual service traffic and latency separately.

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
| `Dockerfile`, `Containerfile`, or a named variant | Explicit or locally inherited root defaults, secret-bearing ARG and ENV names, shell-form startup commands, and npm dependency installs after a full-context copy |

For Helm, scan the rendered manifests. Kubernetes review handles multiple
documents, built-in workload types, and saved API collections such as
`DeploymentList`. Resource request and limit comparisons apply Kubernetes
quantity rounding. Dockerfile review uses the instructions and the local
stage graph. A project scan evaluates named stages selected by local Compose
builds, including Dockerfiles with custom filenames. Review uses checked-in
Compose layers and known interpolation defaults. Deployment-specific file lists
and environment values require that context in the scanned inputs. Runtime user
and startup recommendations are omitted for builds proven to target WASI exclusively.
External base image settings require image metadata. Root-user and secret-variable
findings are MEDIUM and appear with the `ci` profile.

## GitHub Actions

With `--infrastructure`, Nyx discovers `.github/workflows/*.yml` and
`.github/workflows/*.yaml` with the default hidden-file setting. It reports
`permissions: write-all`, mutable remote action and reusable-workflow
references, interpolation of recognized untrusted event fields through direct
expressions and supported wrappers in `run` scripts, and explicit checkout of
untrusted revisions in `pull_request_target` or `workflow_run` jobs. Project scans also recognize
action references covered by the workflow's local `actions.lock`. Remote
reusable-workflow references still require a full commit SHA.

```sh
nyx scan . --infrastructure --profile ci --no-verify --format sarif
```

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
