# Nyx function performance analysis

**Decision** — Run high-confidence source checks by default. Keep `--performance` for the full review. Add `--no-performance` to turn performance analysis off.

Stages 0 through 4 cover the original baseline, automatic checks, function facts and repeated work within and across functions. Stage 5 covers [memory checks](MEMORY.md), [per-item database and network reads](IO.md), [async execution](ASYNC.md) and [overlapping recursion](RECURSION.md) in Python and Rust. [Stage 5E](ECMASCRIPT.md) extends these checks to JavaScript and TypeScript. [Stage 5F](GO.md) adds Go. [Stage 5G](JAVA.md) adds Java. [Stage 5H](PHP.md) adds PHP. [Stage 5I](RUBY.md) adds Ruby. [Stage 5J](C.md) adds the C preview. [Stage 5K](CPP.md) adds the C++ preview. [Stage 6](CPU_PROFILES.md) adds measured CPU ranking. [Stage 7](RELEASE.md) qualifies the default, validates the release and documents migration.

## What a developer should get

Show the function that repeats the work, the operation that costs time or memory, and the call path between them. Recommend a change the developer can test. Keep structural evidence and measurements distinct.

For example, [`rule_catalog()`](../../src/advisory/mod.rs) previously iterated over `RULES` and called `rule_setting(id)`, which searched the same table. For `n` unique IDs, one complete enumeration takes `n × (n + 1) / 2` ID comparisons. Stage 1 stores the review domain in each row and reads it directly. This is a useful detection fixture. Its fixed size and unknown runtime impact make it a poor candidate for a prominent default warning.

The first production target is the same pattern on input-sized collections. A loop over orders calls a helper that scans customers for each order. Show both locations, explain the worst case as orders × customers, and suggest building an index once if duplicate-key behavior and memory use allow it.

## Scan contract

| Invocation | Source analysis | Saved evidence |
| --- | --- | --- |
| `nyx scan .` | Direct, resolved Python blocking sleeps with positive literal delays, subject to project settings | None automatically imported |
| `nyx scan . --performance` | All supported performance rules, including review candidates | Saved Cargo reports and local sampled CPU profiles |
| `nyx scan . --no-performance` | Skip performance checks. Explicit database review can still use shared function facts | Skip performance imports |

- Use one resolved mode across CLI, dashboard and index builds. Under `[advisory]`, omission or `performance = "auto"` selects the default. Preserve `true` as full and `false` as off. Leave `[performance]` for scanner resource settings. Preserve these choices on unrelated rule or profile edits.
- Explicit CLI choices override configuration. Reject simultaneous positive and negative flags. `--all-domains` selects full review unless paired with `--no-performance`. `--all` changes visibility only. Show the effective mode and applicable checks in `--explain-engine` and the rule catalog.
- Respect disabled rules, suppressions, triage, severity and confidence filters. AST-only scans run compatible local checks. Full, CFG and taint modes may reuse the existing graphs. Never turn on symbolic execution or run the target to obtain performance evidence.
- Keep database, infrastructure and API review independent. The Django, Python, Rust, JavaScript, TypeScript, Go, Java, PHP, Ruby, C and C++ `query_in_loop` rules belong to `--database`. Explicit rule metadata should carry domain, eligible modes and maturity so a prefix cannot accidentally change coverage.

## Delivery stages

Each stage has a testable exit condition. A rule can ship under full review before it qualifies for automatic scans.

### 0 · Record the baseline

Completed in the [Stage 0 report](BASELINE.md). The default and static-only builds each passed 29 targeted tests.

Freeze examples for the existing Python, Rust and Cargo checks. Capture normal and full-review outputs, exit codes, dashboard scores, timing, peak memory and index size. Include a mixed file with a LOW performance advisory and a LOW non-performance finding, plus a repository containing saved build reports.

**Exit** — Regression fixtures reproduce today's opt-in behavior and identify every intended change. Extend [advisory tests](../../tests/advisory_scan.rs) to compare complete normalized findings, including evidence, without relying on a fixed list of language prefixes.

### 1 · Make automatic checks safe to ship

See the [Stage 1 implementation and measurements](AUTOMATIC.md).

Implement the [CLI](../../src/cli.rs), [config defaults and cache keys](../../src/utils/config.rs), [config writer](../../src/commands/config.rs), rule metadata and dashboard settings. Start with direct, resolved Python blocking sleep in async code and known Rust buffer clones used only to read length. Qualify each independently. Leave indirect or ambiguous variants in full review until validated.

Automatic advisories get a separate console section and dashboard count. Keep them out of the shared [LOW limits](../../src/commands/scan/findings.rs), verification, existing CI gates, security baselines and [health grade](../../src/server/health.rs). Honor the overall output cap by prioritizing existing results. Machine-readable output uses an optional JSON `performance_advisories` array and SARIF `runs[0].properties.performanceAdvisories`. Full review retains normal findings and SARIF results, including existing explicit `--fail-on LOW` behavior. This keeps the [GitHub Action](../../action-scripts/run.sh) count stable on ordinary scans.

**Exit** — Test omitted, explicit and legacy config values, save/reload, CLI conflicts, profiles, suppressed results, reports, dashboard and mixed LOW budgets. Ordinary scans preserve existing findings and exit codes. Full includes every eligible automatic finding exactly once before output limits. Off skips the work. Ship the first qualified automatic rules here.

### 2 · Derive compact function facts

See the [Stage 2 model, limits and validation](FUNCTION_FACTS.md).

Create a performance analysis module keyed by canonical function identity and source span. Use it to distinguish repeated instances of a rule in one file for triage. Preserve the existing rule IDs and honor previously saved file-level fingerprints. Extract reachable loops, collection identity, argument dependencies, mutations, allocations, scans, blocking calls and known I/O. Record whether work is conditional, repeated, bounded or unknown. Reuse [loop analysis](../../src/symex/loops.rs), SSA, constant propagation and alias facts. Model language-specific iterator and comprehension semantics explicitly.

Keep separate summaries for CPU work, allocation volume, and I/O calls. Express growth in terms of specific inputs. Combine sequential work by addition, alternative paths by their worst feasible bound, and repeated work by a supported iteration bound. Preserve independent input sizes. When a bound is missing, show the repeated operation without assigning a complexity class or estimating time.

Extract facts during the existing lowering in both [fused scans](../../src/ast/scan.rs) and [indexed summary extraction](../../src/ast/summaries.rs). Collect before the symbolic execution body export limit. Store compact, versioned facts with file summaries and preserve them through merges in both feature builds. Skip irrelevant bodies early.

**Exit** — No second parse or lowering. Fixtures cover zero and one iteration, early exits, dead branches, aliases, callbacks, large functions and unknown bounds. A solver unroll limit never becomes a loop count.

### 3 · Deliver local repeated-work detection

See the [Stage 3 rules, operation counts and verification](LOCAL.md). All six checks remain in full review.

Start with Python and Rust. Detect repeated linear searches over unchanged collections, then expensive invariant computations and repeated allocations. Use type and operation evidence to distinguish a list scan from a hash lookup. Require evidence about mutation and side effects before suggesting reuse. Account for empty loops, exceptions, ordering and ownership.

**Exit** — Paired examples cover each finding and its corrected version, small bounded tables, changing inputs, cached lookups and intentional side effects. Demonstrate how the operation count grows with input size. Do not infer quadratic behavior from nesting alone.

### 4 · Follow costs across functions and files

See the [Stage 4 implementation, examples and verification](CROSS_FUNCTION.md). Cross-function findings remain in full review.

Preserve [call-site span and ordinal](../../src/summary/mod.rs) through [call resolution](../../src/callgraph.rs). Propagate effects from callees to callers using the existing callee-first order. Map arguments back to caller collections and retain one concrete path per cause. Bound recursive groups, dispatch alternatives, trace length and memory. Label unresolved effects as unknown. Avoid adding mutually exclusive targets together.

Group results by the function that drives repetition. Prioritize strong evidence of input-dependent repeated work over small fixed bounds. Show the specific loop and the expensive operation together, even if they live in different files. Do not use the number of static callers as a multiplier for execution frequency.

Join facts after resolution in both [filesystem](../../src/commands/scan/filesystem.rs) and [indexed](../../src/commands/scan/indexed.rs) scans. Reuse the [project analysis cache](../../src/advisory/mod.rs) with deterministic fingerprints for relevant inputs, resolutions, settings and model versions. Reject stale or incomplete snapshots. Cover new, deleted and renamed helpers, changed imports, a previously unresolved call becoming resolvable, and edits that leave caller bytes unchanged.

**Exit** — The orders example produces one finding with a caller → helper → scan trace across files. A helper-only fix clears it on the next warm scan. Unindexed, rebuilt, prebuilt, cold and warm runs agree on complete evidence with zero incremental verification mismatches.

### 5 · Expand coverage in independently releasable groups

Python and Rust now have [memory checks and examples](MEMORY.md), [database and network checks with measured query counts](IO.md), [blocking helpers and sequential waits](ASYNC.md) and [recursion checks with measured call counts](RECURSION.md). [JavaScript and TypeScript](ECMASCRIPT.md) use the same evidence for array costs, per-item reads, async execution and recursion. [Go](GO.md) adds slice and string operations, per-item reads, goroutine launches, overlapping recursion and package-aware call paths. [Java](JAVA.md) adds collection and array work, string rebuilding, task submission, repeated reads, recursion and method traces. [PHP](PHP.md) adds strict array searches, reductions and copies, array rebuilding, stream reads, PDO lookups, recursion and namespace-aware helper traces. [Ruby](RUBY.md) adds iterator blocks, guarded array searches, reductions, copies, growth, thread launches, file and HTTP reads, Active Record lookups, recursion and relative imports. The [C preview](C.md) adds byte search and length estimates, scratch buffers, growing strings, thread starts, stdio, libcurl, SQLite, integer recursion and linkage-aware helper traces. The [C++ preview](CPP.md) covers standard algorithms, container copies, string rebuilding, thread launches, file opens, libcurl, SQLite, integer recursion and calls to free functions.

| Group | Target | Important counterexample |
| --- | --- | --- |
| Memory | Repeated copies, growing concatenations, buffer recreation | Escaping buffers or required ownership transfer |
| Database and network | Per-item queries or requests hidden in helpers | Lazy query construction, batching, caching |
| Async | Blocking helpers and potentially independent sequential waits | Ordering, shared state, rate limits, backpressure |
| Recursion | Repeated traversal of overlapping subproblems | Disjoint recursion, memoization, bounded depth |

Reuse existing checks and deduplicate by cause. Keep database-specific checks under database review. Each language needs its own operation models, examples and published coverage. Reachable entry points provide context. They cannot establish request frequency.

**Exit** — Publish precision, recall and exclusions per rule and language. Keep speculative concurrency and recursion advice in full review.

### 6 · Add measured hotspot ranking

[Measured CPU profiles](CPU_PROFILES.md) use a versioned source inventory and local sampled Speedscope captures. The [CLI and dashboard](../../docs/features/advisory-scans.md#measured-cpu-profiles) rank functions by exclusive CPU time, show inclusive call paths and link visible structural findings. JSON and SARIF retain the aggregates separately from findings. Current source and capture digests are checked on every scan.

**Exit** — Weighted samples cover recursion, duplicate and synthetic names, unresolved leaves, partial call paths, changed inputs, interrupted scans and dashboard restarts. The [fixed-work example](cpu_example.py) compares independent runs of two implementations and reports variation. The caller establishes CPU sampling and workload equivalence. No invocation counts, latency, wait time or allocation volume are inferred.

### 7 · Validate, promote and document

Show source locations, the reason work repeats, confidence, a suggested change and any matching measurements across CLI, JSON, SARIF and dashboard. Keep finding identities stable when measurements or ranks change. Publish mode examples, migration notes, supported rules, limitations and an end-to-end before/after case. Use the same promotion checks from stage 1 onward.

See [release results](RELEASE.md) and the independent samples for [Python](field/python.md) and [Rust](field/rust.md). Only the Python rule reached the minimum sample size.

**Promotion criteria**

- At least 95% reviewed precision per automatic rule and language on a held-out sample of at least 50 findings across several projects. Publish counts, recall and sample limits. Keep under-sampled rules in full review.
- Zero unintended changes to existing findings, gates and health scores in the regression suite. Require index parity in default and static-only builds.
- Target at most 5% median scan-time overhead and 5% peak memory growth for automatic mode versus off. Measure the [existing scan scenarios](../../.github/scripts/performance_scans.py) plus Python and Rust workloads, including incremental edits. Repeat noisy runs, report each scenario separately and check the disabled path against the original baseline.
- Benchmark the affected application separately from Nyx overhead. Validate behavior on representative inputs before reporting any gain.

**Rollback** — Demote a failing rule to full review through rule metadata, preserving its ID and suppression history. Use `--no-performance` for a single scan or set `performance = false` under `[advisory]` in `nyx.local` for the project.
