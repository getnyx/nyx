# Stage 2 · Function performance facts

Full review and database review save structural work for Python, Rust, JavaScript, TypeScript, Go and Java functions. Automatic mode saves none. You can review two occurrences of the same performance rule in one file independently. The automatic rule set and CI policy from [Stage 1](AUTOMATIC.md) stay in place. [Stage 3](LOCAL.md) uses the facts for local findings.

## How to read a function

```python
def check(orders: list, customers: list):
    alias = customers
    for order in orders:
        alias.index(order)
```

The [cost test](../../tests/performance_costs.rs) identifies the input to the loop as parameter 0 and the searched collection as parameter 1. The argument depends on the current item of loop 0. Each loop visit costs one modeled step and the search can inspect up to the length of `customers`.

| Orders | Customers | Loop visits | Maximum list entries inspected | Modeled CPU work |
|---:|---:|---:|---:|---:|
| 0 | 10 | 0 | 0 | 0 |
| 3 | 4 | 3 | 12 | 15 |
| 3 | 10 | 3 | 30 | 33 |

These are structural bounds for modeled operations. An early match or an exception can shorten a search. A dictionary or set lookup is a separate operation. Nyx assigns no elapsed time or expected speedup to these counts.

## Extraction and storage

- [Pass 1](../../src/ast/parsed_file.rs) borrows the existing tree, function CFGs and optimized SSA. The [fused](../../src/ast/scan.rs) and [indexed](../../src/ast/summaries.rs) paths both attach facts before the callee export size limit. The standalone coarse summary API also lowers once when facts are enabled. Pass 2 can reuse summaries. Automatic mode, AST-only scans, excluded LOW results and unsupported languages skip this collection. With performance off, database review can still request shared facts for per-item queries.
- [FunctionFacts](../../src/performance/model.rs) belongs to the canonical key of its [function summary](../../src/summary/mod.rs). A source span uses half-open byte offsets and one-based line and byte column. Operations carry argument identities, dependencies and a callee ordinal when one original call site matches. Each operation records its syntactic loop and the nearest loop in which it can repeat.
- [Flow analysis](../../src/performance/flow.rs) uses optimized reachability, live back edges, constants, copies and input dependencies. The extractor also preserves parameter writes, returned aliases and fresh allocation evidence from SSA summaries. A natural loop count describes graph structure. Trip counts come from source semantics. No solver or target execution is involved.
- [Costs](../../src/performance/model.rs) count modeled work, allocation volume in elements or bytes and I/O calls independently. Sequence adds, alternatives take a maximum and a loop scales by its supported bound. A terminating branch is charged at most once on entry. Scalar inputs and collection lengths are distinct. Missing inputs, unknown operations and arithmetic overflow prevent a total where the missing term matters.
- [Iterator models](../../src/performance/extract/iterators.rs) separate generator setup from consumption. Filters can inspect more elements than they yield. A Rust `filter(...).take(1)` may run the predicate on every input and run the downstream callback at most once.
- The original version 1 field is optional in JSON and MessagePack. Stage 3 adds a source digest in version 2. [Stage 4](CROSS_FUNCTION.md) adds optional call bindings and exportable operations in version 3 for full review. [Stage 5](MEMORY.md) adds memory operations and matching Rust clone locations in version 4. Version 5 adds [executed reads](IO.md), their parameter and item dependencies, and the await status of helper calls. Version 6 adds [async execution evidence](ASYNC.md), including synchronous call edges, compact conditions for blocking work and sequential read checks. Version 7 retains nested arithmetic calls for [recursion review](RECURSION.md) even when the CFG has no individual call ordinals. Version 8 adds [JavaScript and TypeScript](ECMASCRIPT.md) array operations, API witnesses and exact local or exported call targets for full and database review. Version 9 adds [Go](GO.md) range bindings, grouped parameter positions, goroutine launches, synchronous reads and package references. Version 10 adds [Java](JAVA.md) method dispatch, list and array work, task submissions and executed reads. Java review also records the declared package for trivial methods, so an unrelated namesake cannot hide a valid trace. Version 11 adds [PHP](PHP.md) array operations, stream and PDO reads, and the active namespace for function and static method resolution. Version 12 adds [Ruby](RUBY.md) iterator blocks, array and thread operations, per-item reads and helper identities with literal relative imports. Version 13 adds [C](C.md) translation-unit linkage, prototype identities, signed loop limits, string scans and per-item reads. Version 14 adds [C++](CPP.md) container and element identities, input-size bounds, thread creation, per-item reads and free-function signatures for direct calls in named namespaces and at global scope. Version 15 retains definition spans for [sampled CPU attribution](CPU_PROFILES.md) in full review, including functions with no static performance finding. The [cache encoding](../../src/performance/storage.rs) reads the version first and stores spans, loops and operations as arrays. Old rows without facts and unsupported versions preserve the other summary fields. Merges share immutable facts on the matching key. Changes to source or mode invalidate the index entries.
- [Incremental replay](../../src/commands/incremental.rs) compares a refinement without facts against the fields it supplies. Pass 1 keeps ownership of the snapshot. Replaying an identical refinement would be redundant. Read fingerprints still include the complete snapshot.

## Triage

A [site ID](../../src/performance/site.rs) includes the rule, function identity, relative position and the call text when available. Prepending an unrelated function leaves the ID stable. Editing the call or moving it within its function may change the ID. Sites outside a recognized function use a location fallback. The enclosing fingerprint includes the file path.

The [dashboard](../../docs/serve.md#performance-checks) and CLI share decisions between automatic and full review. A site-specific decision takes precedence over an exact location from an older snapshot and then a legacy file-wide decision. Portable sync accepts older Windows keys. Historical comparisons use the stored locations when an old index grouped several sites together. If an old snapshot exceeds the bounded read limit, history can be unavailable for that comparison. Baseline hashes keep their original format.

## Limits for rule authors

Treat unknown calls as unresolved effects. A missing mutation record alone cannot prove purity. Partial models include dynamic dispatch, shadowed or untyped collections, macros, exceptions, complex control flow, and iterators assigned to variables and consumed later. A write through an alias can invalidate a later size or a size read on the next iteration. Avoid deriving a complexity class from syntax alone.

The [extractor](../../src/performance/extract.rs) limits each body to 64 loops, 256 operations, 32 arguments per operation and 16,384 visited nodes. Separate bounds protect graph preprocessing, dependency walks and serialization depth. Oversized or ambiguous results can retain evidence with `incomplete` set and unknown totals. A missing fact set means no usable evidence was collected.

## Verification

[Cost tests](../../tests/performance_costs.rs) and [iterator tests](../../tests/performance_iterators.rs) cover the example, aliases, mutations, dead paths, unknown bounds, early exits, callbacks and lazy evaluation. [Summary tests](../../tests/performance_facts.rs) compare extraction paths, exercise a function beyond the 100-block export limit and verify warm, rebuilt and prebuilt indexes after edits. [Triage tests](../../tests/performance_triage.rs) cover same-line duplicates, cross-checkout sync, suppression and prior decisions.

The default build passed 300 focused unit tests and 88 integration tests. The static-only build passed 289 and 87. Clippy passed in both builds with one static-only size warning for the existing `GsOp::Ssa` and `GsOp::Body` variants in [incremental.rs](../../src/commands/incremental.rs).

The [release qualification](function-facts/qualification.json) reproduced the Stage 1 labels and results. Python detected 58 of 65 positives and Rust detected 56 of 65. There were zero false positives on this synthetic sample. Full review included each automatic site once. The [normalized fixture outputs](function-facts/original/reports.json) match Stage 1 after excluding the new source-site IDs.

## Scanner overhead

The first 16 rounds showed substantial overhead on unchanged indexes. The [original workload](function-facts/initial/original/samples.csv) measured 🔴 +7.29% time and 🔴 +10.75% index size. The [loop workload](function-facts/initial/loops/samples.csv) measured 🔴 +10.07% time, 🔴 +6.10% peak RSS and 🔴 +12.38% index size. The revised implementation shares snapshots, streams positional fields from the cache, skips redundant refinement writes and reuses output buffers.

The release build ran two 24-round batches on macOS arm64. Each workload uses 32 Python and 32 Rust files plus a saved Cargo report. The [loop workload](measure.py) extends each source file with both a repeated search and an indexed lookup. Each round covers all three modes and four index states, including a one-file edit verified against a clean scan. The two workloads total 1,152 timed scans.

| Workload | Index | Off | Automatic | Full | Paired time | Paired peak RSS | Paired index size |
|---|---|---:|---:|---:|---:|---:|---:|
| Original | Unindexed | 155.88 ms | 156.79 ms | 157.03 ms | 🔴 +1.26% | 🔴 +2.10% | — |
| Original | Empty | 291.93 ms | 280.39 ms | 284.90 ms | 🔴 +2.11% | 🔴 +0.90% | 🔴 +2.36% |
| Original | Warm | 37.45 ms | 37.47 ms | 38.75 ms | 🔴 +2.60% | 🔴 +1.67% | 🔴 +2.36% |
| Original | Edited | 108.80 ms | 109.88 ms | 110.17 ms | 🔴 +1.22% | 🔴 +1.79% | 🔴 +2.49% |
| Loops | Unindexed | 205.20 ms | 208.47 ms | 214.01 ms | 🔴 +2.40% | 🔴 +1.56% | — |
| Loops | Empty | 368.42 ms | 376.26 ms | 376.05 ms | 🔴 +0.05% | 🔴 +2.15% | 🔴 +4.57% |
| Loops | Warm | 41.26 ms | 43.69 ms | 43.86 ms | 🔴 +3.71% | 🔴 +2.47% | 🔴 +4.57% |
| Loops | Edited | 115.62 ms | 117.84 ms | 117.85 ms | 🔴 +1.61% | 🔴 +2.18% | 🔴 +4.69% |

These runs measured automatic mode while it still saved facts. It no longer does, and the table has not been measured again. Times are per-mode medians. Each paired column is the median percentage change from off to automatic within the same round. Separate medians can give different results when the machine changes speed. For example, the ratio of warm loop medians gives 🔴 +5.89%. The warm loop paired change was 🔴 +5.75% in the [first batch](function-facts/loops/samples.csv) and 🔴 +2.22% in the [repeat](function-facts/repeat/loops/samples.csv). Original workload samples are available for [batch one](function-facts/original/samples.csv) and [batch two](function-facts/repeat/original/samples.csv). The provisional 5% target held for the combined paired medians. Real-project evaluation remains open.

To reproduce from the repository root, run each test command again with `--no-default-features` before the first target selector for the static build.

```sh
cargo test --locked --lib -- performance:: performance_triage performance_facts performance_suppression_note finding_history:: triage_sync:: server::models:: server::health:: server::app::tests::automatic_performance server::app::tests::dashboard_scans_inherit server::routes::overview:: server::routes::scans:: server::routes::findings:: database::index::tests::scans:: advisory::application:: advisory::rust_ advisory::cargo_ utils::config:: commands::config:: fmt::tests:: output::json:: output::sarif:: baseline::tests:: commands::scan::tests::post_process --quiet
cargo test --locked --test performance_cli --test performance_facts --test performance_costs --test performance_iterators --test performance_triage --test performance_health --test advisory_scan --test advisory_http_repetition --test cli_admin_output --no-fail-fast -- --quiet
cargo build --locked --release --bin nyx
python3 -B research/performance-analysis/qualify.py --check --binary target/release/nyx
out=target/performance-analysis/stage2-review
for batch in first repeat; do
    for workload in original loops; do
        python3 -B research/performance-analysis/measure.py --samples 24 --binary target/release/nyx \
            --workload "$workload" --output "$out/$batch/$workload"
    done
done
for workload in original loops; do
    python3 -B research/performance-analysis/compare.py "$out/first/$workload" "$out/repeat/$workload"
done
```
