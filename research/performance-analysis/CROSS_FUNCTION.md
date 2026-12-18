# Stage 4 · Following repeated work across functions

Full review follows the [Stage 3 operations](LOCAL.md) through direct Python and Rust helpers. The [automatic checks](AUTOMATIC.md) remain unchanged. These are source-based upper bounds. Measuring a speedup requires a representative workload.

## How to read a result

Run `nyx scan . --performance --all` on the two files in the [orders example](../../docs/features/advisory-scans.md#repeated-work-across-helpers). The result is one `perf.python.repeated_linear_search` in `missing`.

| Step | Evidence |
| --- | --- |
| `orders.py` | The comprehension can execute the call up to `len(orders)` times. |
| `has_customer(customers, o)` | Positional argument 0 binds the stable collection `customers` to `items`. |
| `helpers.py` | `key in items` can visit up to `len(customers)` elements. |
| Combined | The displayed path can visit up to `len(orders) × len(customers)` elements per execution of the loop. |

An empty input permits zero searches. Early matches can reduce the number of elements inspected. The model never multiplies by the number of callers. Changing the helper to a set lookup removes the linear scan, including on a warm scan where the caller is unchanged.

[JSON and SARIF](../../docs/output.md#automatic-performance-suggestions) retain the same evidence. The finding belongs to the driver’s call site. A trace lists that call, any forwarding calls, then the operation. The loop and operation have separate spans. Local findings keep their original locations. A helper line shift updates evidence while preserving the caller’s triage identity. Two collections reaching the same operation through one call have separate identities.

## How the join works

1. During [fact extraction](../../src/performance/mod.rs), full review stores optional version 3 data for eligible functions. The [local classifier](../../src/performance/local/helper.rs) validates exportable operations and records which arguments are stable. It reuses the parsed tree, control flow, SSA and binding information. The scan keeps compact references to operations and positional arguments.
2. The [call graph](../../src/callgraph.rs) preserves source locations and ordinals on resolved, ambiguous and missing calls. [Resolution](../../src/performance/project/resolution.rs) uses both when available. An exact syntax binding can recover a direct call that has no standalone CFG site, such as a call inside a Python guard. Such a frame has a span and no invented ordinal. Check module paths, receiver, definition uniqueness and arity. An unrelated function with the same name in another file cannot supply evidence on its own.
3. [Propagation](../../src/performance/project/propagation.rs) starts in the existing callee-first order and waits for refined imports. It maps formal parameters to stable caller inputs at each hop, accounting for implicit receivers. Recursive components, unresolved dependencies and ambiguous dispatch stay unknown. No costs are summed across alternative targets. A repeated call belongs to its own loop and cannot be forwarded as a single operation.
4. [Reporting](../../src/performance/project/report.rs) retains one concrete path per driving loop, operation and bound input. A bound applies to that path. [Ordering](../../src/performance/order.rs) groups findings by driver and ranks input products first, before LOW limits apply. Only slots occupied by structural performance findings are reordered. The existing suppression, severity, confidence, triage and baseline machinery still applies.
5. Both scan paths join after call resolution and pass 2. The project result lives outside individual file replay units. The [project cache](../../src/performance/project.rs) checks participating Python and Rust source hashes against the live files and fact digests before lookup. It fingerprints sorted paths and digests, settings, model version, canonical function identities, facts and resolved targets. Ordering the file walk or graph differently cannot change the key. A missing input, stale digest or incomplete proof cannot supply an old explanation.

## Scope and limits

- Supported bindings include same-file names, Python module and relative imports, Rust module paths and `use` aliases, and direct calls on `self`. Dynamic dispatch, keyword or spread arguments, and forwarding through unknown effects can prevent a match. A generator, coroutine or decorated helper may defer or replace the work. Nyx skips those paths.
- The collection must stay stable across the repeating region. A different collection per row, mutation, rebinding, possible caching or an unaccounted call can invalidate the proof. These checks trade coverage for a concrete explanation.
- The join accepts up to 262,144 definitions and 131,072 retained calls. It checks up to 32 positional arguments, retains up to 16 effects per function and 8 frames per trace, and limits stored summaries to 65,536 path steps. Overlong paths become unknown. An exhausted project analysis budget discards the partial analysis. Output stops at 4,096 results or 16 MiB of encoded diagnostics, whichever comes first.
- The next groups of operations and languages belong to [Stage 5](IMPLEMENTATION.md#5--expand-coverage-in-independently-releasable-groups). Profile import and measured ranking follow in Stage 6.

## Verification

The [CLI cases](../../tests/performance_project_cli.rs) compare complete findings across unindexed, cold, rebuilt, prebuilt and warm indexes. The edit tests compare ordinary replay with fresh scans, then require nonzero file reuse and zero verification mismatches with `NYX_INCREMENTAL_VERIFY=1`. They cover changed, renamed, removed, replaced and newly resolvable helpers, import selection, aliasing, multiple inputs and output limits.

The [source-site tests](../../tests/performance_project_facts.rs) check spans and ordinals. The [project cache tests](../../src/performance/project/tests.rs) prevent a second insert to prove reuse after reordering, then exercise missing hashes, incomplete facts, a same-length edit, stale summaries and deletion.

Run the focused cross-function suites and a larger synthetic replay check from the repository root.

```sh
cargo test --offline --locked --test performance_project_facts --test performance_project_cli
cargo test --offline --locked --lib -- performance::project::
python3 -B research/performance-analysis/project_replay.py --binary target/debug/nyx
```

[Project replay](project_replay.py) generates 96 Python packages. Every package has identically named functions and a relative import. The unindexed, rebuilt and warm reports agreed on 96 findings and linked each call to its own package. Changing only the helper in every other package to a set lookup left 48 findings. The warm report again matched a fresh scan exactly.

The broader focused runs cover both scan paths, local and automatic rules, call resolution, index verification, settings, filters, triage, health, formats and other advisory domains.

| Build | Library tests | Integration tests | Failures |
| --- | ---: | ---: | ---: |
| Default | 485 | 142 | 0 |
| Static only | 475 | 141 | 0 |

Targeted formatting checks passed. Clippy reported the existing static-only large enum variant warning for `GsOp` in [incremental.rs](../../src/commands/incremental.rs#L70).

The [automatic qualification sample](qualify.py) returned 58 of 65 Python positives and 56 of 65 Rust positives on both builds, with zero false positives and zero duplicates in full review. This synthetic sample covers the existing automatic rules. Evaluating the new paths on real projects and measuring scan overhead remain part of [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).
