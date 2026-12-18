# Stage 5D · Overlapping recursive subproblems

[Full performance review](../../docs/features/advisory-scans.md#overlapping-recursive-calls) can show two routes to the same recursive arguments. Both rules are LOW quality findings with medium confidence. They require full, CFG or taint analysis. Automatic, off and database-only review leave them out.

## What the evidence establishes

In the [stair example](recursion_example.py), each call for more than one stair evaluates `count_paths(n - 1)` and `count_paths(n - 2)`. For five stairs the call tree contains these paths.

| First step | Second step | Shared call |
| --- | --- | --- |
| Subtract 1 | Subtract 2 | `count_paths(2)` |
| Subtract 2 | Subtract 1 | `count_paths(2)` |

The same overlap occurs for any input where both child calls continue. The [evidence](../../docs/output.md#automatic-performance-suggestions) records the steps `[1]` and `[2]`, paths `[0, 1]` and `[1, 0]`, and the shared argument `n - 3`. When the first two calls already have identical arguments, the witness uses just one step per path.

This also works with more than one parameter. For `choose(n, k)`, the branches `choose(n - 1, k - 1)` and `choose(n - 1, k)` can both reach `choose(n - 2, k - 1)` inside the triangle bounded by `k == 0` and `k == n`. For a rectangular grid with both axes guarded at zero, descending first in either coordinate leads to the same diagonal neighbor. Calls to `visit(n - 1, 2 * position)` and `visit(n - 1, 2 * position + 1)` descend to distinct positions. Decreasing the first argument alone cannot prove overlap.

## How Nyx checks a function

1. [Function facts](FUNCTION_FACTS.md) retain exact spans for calls nested in arithmetic. Some Rust bodies have no standalone call edge for these expressions. Version 7 lets the extractor consider those bodies in full review. The [local review](../../src/performance/local.rs) uses current, complete, loop-free summaries.
2. [Call checks](../../src/performance/local/recursion.rs) identify direct calls to the same function. Every positional argument must preserve its corresponding parameter or decrease it by a fixed positive integer. Each call must decrease at least one coordinate.
3. [Body checks](../../src/performance/local/recursion/body.rs) require the recursive calls to run together. The accepted path uses eager scalar expressions and can store intermediate results in distinct locals. Other arms must supply simple base results. This excludes short circuits, cache lookups, mutations, I/O and opaque helper calls.
4. [Boundary checks](../../src/performance/local/recursion/guards.rs) recognize lower stopping conditions, small sets of consecutive base values, and the two boundaries of Pascal's recurrence. Unrecognized predicates and explicit upper cutoffs prevent a finding. A recursive branch can stop before the second step on a small input.
5. One finding points to the first recursive call. SARIF links sibling sites as related locations. The [triage identity](../../src/performance/site.rs) includes each call so changing a sibling can invalidate a prior decision. The evidence contains no fabricated loop, linear call stack, execution count or elapsed-time estimate.

## Coverage and limits

| Rule | Examples covered | Important exclusions |
| --- | --- | --- |
| `perf.python.overlapping_recursion` | Plain module functions with unannotated or supported integer arguments, early returns, conditional expressions, literal membership, scalar match cases | Decorators including caches, rebinding, async functions, generators, explicit memo tables, dynamic dispatch |
| `perf.rust.overlapping_recursion` | Direct integer functions, tail expressions, return guards, literal and range match arms, immutable local results | Attributed functions and match arms, shadowed integer types, raw identifier rebinding, macros, mutable state, custom operators with unresolved types |

The rule accepts up to eight parameters and eight recursive calls, decrements from 1 to 32, and a 64-bit set for small nonnegative base values. The existing extraction limits also apply. It skips mutual recursion, recursion through helpers, branches over disjoint slices or trees, argument permutations and data-dependent transforms. Dynamic typing, external rebinding, overflow and the distribution of actual inputs can affect behavior. No complexity class or runtime gain follows from the structural witness alone.

For two immediately identical calls, reuse a local result when evaluating once preserves semantics. For shared descendants, consider a cache scoped to one computation or calculate from the base cases. Check memory limits, the lifetime of cached values and possible effects of changing evaluation order.

## Controlled measurement

The [executable example](recursion_example.py) scans the unmodified Python functions and checks that only the original receives a performance finding. It then executes its own functions with a fresh three-entry LRU cache for each input. For this evaluation order the cache retains the previous two results as the current result is inserted. A profiler counts entries to the function body, so a cache hit does not increment that count. The example independently checks the returned number of paths using binomial coefficients.

| Stairs | Paths returned by both | Original body entries | Cached body entries |
| ---: | ---: | ---: | ---: |
| 0 | 1 | 1 | 1 |
| 1 | 1 | 1 | 1 |
| 2 | 2 | 3 | 3 |
| 3 | 3 | 5 | 🟢 4 |
| 5 | 8 | 15 | 🟢 6 |
| 10 | 89 | 177 | 🟢 11 |
| 15 | 987 | 1,973 | 🟢 16 |
| 20 | 10,946 | 21,891 | 🟢 21 |
| 25 | 121,393 | 242,785 | 🟢 26 |

The counts omit lookup overhead. The example does not measure peak memory or wall time. An unbounded process-wide cache has a different lifetime from this cold-cache example.

## Qualification

The [paired sample](recursion_qualification.py) checks every recursive call span against the source and independently sums each path's decrements. It exercises default, off, database-only, performance and combined review. It compares complete reports from prebuilt, rebuilt, warm and unindexed scans. It edits one Python and one Rust recurrence and checks which sites remain. Incremental verification must show actual cache reuse with zero mismatches before and after the edits.

| Rule | Hits | Correct exclusions | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| `perf.python.overlapping_recursion` | 10/10 | 10/10 | 100% | 100% |
| `perf.rust.overlapping_recursion` | 10/10 | 10/10 | 100% | 100% |

These are synthetic development cases. Independent real-project precision remains open for [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document). The [regression tests](../../tests/performance_recursion.rs) also cover shadowing, matched branches, control flow, triage, suppression, severity, SARIF and indexed edits.

The focused suites passed 735 tests with default features and 724 with `--no-default-features`. Both builds matched all 40 labels with zero invalid witnesses, duplicate sites, mode leaks or incremental verification mismatches. The static-only Clippy run retained the existing enum size warning in [incremental.rs](../../src/commands/incremental.rs#L70).

Run from the repository root. Add `--no-default-features` to the Cargo command to check the static-only build.

```sh
cargo test --locked --test performance_recursion --test performance_cli
python3 -B research/performance-analysis/recursion_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/recursion_example.py --binary target/debug/nyx
```
