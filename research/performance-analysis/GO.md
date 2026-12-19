# Stage 5F · Go

[Full review](../../docs/features/advisory-scans.md#go) covers eight Go checks. The ninth, a per-item database lookup, runs under `--database`. All nine produce LOW findings in full, CFG or taint analysis. The [automatic rules](AUTOMATIC.md) are unchanged.

## From the caller to a lookup

```go
// report.go
package report

func missing(rows, keys []int) []int {
    var out []int
    for _, row := range rows {
        if !contains(keys, row) {
            out = append(out, row)
        }
    }
    return out
}
```

```go
// lookup.go
package report

import "slices"

func contains(keys []int, row int) bool {
    return slices.Contains(keys, row)
}
```

Nyx points to the call in `missing` and traces the work to `slices.Contains` in `contains`. Each unsuccessful probe visits every key. With no matches, the total is `len(rows) × len(keys)` comparisons. A membership map can remove the repeated scans at the cost of additional memory. Iterating over the original rows preserves duplicates and ordering.

## Evidence and limits

- [Parameter extraction](../../src/cfg/params.rs) preserves each position in a grouped declaration. [Go bindings](../../src/performance/go/bindings.rs) distinguish scalar limits, array bounds, range items, slices and strings. A variadic parameter is a slice within the body. [Function facts](FUNCTION_FACTS.md) use model version 9.
- The [Go walk](../../src/performance/go/walk.rs) uses the existing control flow and function summaries. It checks writes in nested scopes and rejects unsafe reuse through changing aliases, subslices and escaped slices. Supported drivers include range loops and zero-based unit steps with a strict upper bound. Small fixed drivers of up to eight iterations and unsupported bounds are skipped.
- [File-local names](../../src/performance/project/resolution/go.rs) distinguish imports, declarations and shadowing. [Package resolution](../../src/performance/project/resolution/go/packages.rs) requires a unique top-level function in the same directory and package or an exported function in a matching project import. Scan from the module root to resolve paths under the root `go.mod`. Without a module file, simple relative imports can resolve inside the scan. Production callers cannot resolve helpers defined only in test files.
- The scanner reads source without running Go or fetching modules. Cross-package links skip nested modules, vendored sources and ambiguous names. An imported package whose declared name differs from its directory, an unrelated method of the same name, build tags or workspace replacements can prevent a link. The analysis does not select platform-specific files like a Go build. External mutation, shared backing arrays and calls through interfaces can exceed the model.
- [Read evidence](../../src/performance/go/reads.rs) follows arguments used in paths, URLs and SQL predicates. [Sequential reads](../../src/performance/go/reads/independent.rs) require a simple driver with discarded results or fresh ordered accumulation. A qualifying HTTP request carries this evidence on the same finding. Check external ordering requirements, endpoint capacity and cancellation before introducing concurrency. A goroutine bound counts launches, with no estimate of peak concurrency.
- [Direct recursion](../../src/performance/local/recursion/go.rs) requires a package function and compatible integer inputs. Two paths must reach the same arguments. The [output](../../docs/output.md#automatic-performance-suggestions) includes branch locations and decrements.

## Measured membership work

The [example](go_example.py) checks the original nested search and an indexed version with Nyx. It then runs those fixed examples with counters enabled. Both implementations produced identical ordered results, including duplicate rows, repeated keys, early matches and empty inputs. The table uses equally sized inputs with no matches.

| Rows and keys each | Original comparisons | Indexed map writes | Indexed lookups |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 1 | 1 | 1 | 1 |
| 16 | 256 | 16 | 🟢 16 |
| 64 | 4,096 | 64 | 🟢 64 |
| 256 | 65,536 | 256 | 🟢 256 |
| 1,024 | 1,048,576 | 1,024 | 🟢 1,024 |

The counters exclude hashing, map allocation and memory usage. A map operation and an integer comparison have different costs. Use representative workloads to measure elapsed time.

## Coverage and qualification

Each rule below uses the `perf.go.` prefix. Precision and recall apply only to ten labeled examples and ten controls per rule in the [paired sample](go_qualification.py). Broader real-project validation is part of [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).

| Rule | Supported examples | Exclusions | Precision | Recall |
| --- | --- | --- | ---: | ---: |
| `repeated_linear_search` | `slices.Contains`, `slices.Index`, byte searches and explicit membership probes | Changed inputs, index-dependent probes, custom comparisons | 100% | 100% |
| `invariant_computation` | Slice minimum or maximum and repeated compilation of a literal regular expression | Changing slices, dynamic patterns, escaped compiled expressions | 100% | 100% |
| `repeated_allocation` | `slices.Clone` or `bytes.Clone` used for a length or element read | Transferred ownership, writes, capacity or address observations | 100% | 100% |
| `growing_concatenation` | Private string rebuilt from a fixed literal or a string item | Overwritten accumulators, intermediate snapshots, other loop work | 100% | 100% |
| `unbounded_goroutines` | One direct launch per slice item with no visible limit | Coordination in the loop, guarded launches, explicit batching | 100% | 100% |
| `sequential_read` | Per-item `os.ReadFile` and `os.Stat` | Pacing, shared output, intervening work | 100% | 100% |
| `http_request_in_loop` | `net/http.Get` or a typed client GET with an item-dependent URL | Fixed URLs, deferred calls, shadowed methods, visible cache guards | 100% | 100% |
| `query_in_loop` | Consumed `database/sql` queries with positional SELECT predicate binds | Unconsumed results, pagination binds, transaction receivers, locks | 100% | 100% |
| `overlapping_recursion` | Direct integer recurrences with overlapping subproblems | Memoization, exclusive branches, indirect dispatch | 100% | 100% |

The [shared CLI checks](source_qualification.py) compare default, off, full performance, database-only, combined and AST-only modes. They verify operation locations, work bounds, helper traces and recursion paths. Each finding must have a unique site identity and matching evidence in JSON and SARIF. Complete reports must match for unindexed, prebuilt, rebuilt and warm scans before and after a helper-only edit. Incremental verification must reuse cached work with zero mismatches.

Additional [loop](../../tests/performance_go.rs), [package](../../tests/performance_go_project.rs), [I/O](../../tests/performance_go_reads.rs) and [recursion](../../tests/performance_go_recursion.rs) regressions cover aliases, overwritten fields, mutation through composite literals, nondecimal bounds, shadowing, module-only changes and ambiguous callees.

The focused suites passed 785 tests with default features and 774 with `--no-default-features`, including 22 Go integration tests in each build. Both builds found the 90 labeled sites and skipped all 90 controls. There were no duplicate sites, invalid witnesses, findings in disabled modes or incremental verification mismatches. The static-only build retained the existing Clippy enum-size warning in [incremental.rs](../../src/commands/incremental.rs#L70).

Two adversarial reviews approved the scoped changes after fixes. The regression tests cover writes through aliases and composite literals, range assignments, variadic inputs, guarded launches, octal bounds and SQL pagination. The two-file example above also exercises a filter that appends to a fresh local slice. A package-level output or reassigned slice cannot establish that same independence.

A separate smoke test scanned 82 non-test source files from ten packages in the installed Go 1.26.3 standard library with `--performance --mode cfg`. Nyx reported no Go performance findings. The sample has no independent labels and does not contribute to the precision or recall scores.

Run from the repository root. Add `--no-default-features` to the Cargo command for the static-only build. Only the counter example requires a local Go toolchain, version 1.21 or later.

```sh
cargo test --locked --test performance_go --test performance_go_project --test performance_go_reads --test performance_go_recursion
python3 -B research/performance-analysis/go_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/go_example.py --binary target/debug/nyx
```
