# Stage 5E · JavaScript and TypeScript

[Full review](../../docs/features/advisory-scans.md#javascript-and-typescript) covers repeated array work, HTTP reads, Node.js file operations and overlapping recursion. PostgreSQL lookup checks belong to `--database`. These are LOW findings in full, CFG or taint analysis. The [automatic rules](AUTOMATIC.md) remain unchanged.

## From a loop to its helper

```ts
// report.ts
import { contains as known } from "./lookup.js"

export function missing(rows: number[], keys: readonly number[]) {
    return rows.filter(row => !known(keys, row))
}
```

```ts
// lookup.ts
export function contains(keys: readonly number[], row: number) {
    return keys.includes(row)
}
```

The driver is `missing`. Its filter can call `known` once per row, and each call can visit every element of `keys`. Nyx reports `rows.length × keys.length` as an upper bound on element visits. The [trace](../../docs/output.md#automatic-performance-suggestions) starts in `report.ts` and ends at the array search in `lookup.ts`.

For simple membership checks, build one Set outside the filter if the memory tradeoff is acceptable. Keep the order and duplicates of the rows. A caller that needs a position must preserve the first matching index, missing results, holes and the difference between `indexOf` and Set membership for `NaN`.

## Source evidence

- The [extractor](../../src/performance/extract.rs) shares the parsed file, function identity, control flow, SSA and alias information with the other performance checks. The [JavaScript and TypeScript walk](../../src/performance/ecma/walk.rs) records explicit loops and supported eager array callbacks. A separate pass checks for writes inside closures and unmodeled loops. The [function facts](FUNCTION_FACTS.md) use model version 8.
- A [file-local binding index](../../src/performance/project/resolution/ecma.rs) resolves declarations, simple aliases and imports. [Module resolution](../../src/performance/project/resolution/modules.rs) follows relative named, default and namespace ES module imports within a language. It requires one matching source file and one export. A TypeScript import of a generated `.js` name can resolve to its `.ts` or `.tsx` source. Adding a competing source can invalidate the trace.
- [Array evidence](../../src/performance/ecma/bindings.rs) comes from TypeScript array annotations, simple JSDoc parameters or a dominating `Array.isArray` check. A string with an `includes` method is insufficient. Unknown iterable lengths have no numeric bound. Very small fixed drivers are skipped.
- [Read checks](../../src/performance/ecma/reads.rs) track which parameter or loop item supplies a URL, path or consumed SQL bind. Receiving a Promise from an ordinary function can carry that evidence through a wrapper. [Sequential-wait checks](../../src/performance/ecma/reads/independent.rs) also require a simple awaited path with no visible ordering dependency. HTTP findings carry this evidence on the same finding. [Blocking witnesses](../../src/performance/async_work/guards.rs) consider literal arguments, simple conditional expressions and short-circuit guards.
- [Recursion checks](../../src/performance/local/recursion/ecma.rs) bind each recursive call to the same module-level function or constant arrow. A [pair of paths](RECURSION.md) must reach the same arguments. Unannotated numbers use structural evidence. Explicit numeric annotations must be compatible with the recurrence.

## Coverage and exclusions

Use the suffixes below with `perf.javascript.` or `perf.typescript.`. The supported file extensions are `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts`.

| Rule suffix | Modeled operations | Examples excluded |
| --- | --- | --- |
| `repeated_linear_search` | One-argument `includes` and `indexOf` on an unchanged input array | Strings, Set lookups, offsets, changing or unproven arrays |
| `invariant_computation` | Numeric `reduce((s, n) => s + n, 0)` | Memoized results, custom reducers, changing inputs |
| `repeated_allocation` | Full slice and spread copies used only to read length or an element | Escaping copies, partial slices, writes to the copy |
| `growing_concatenation` | Fresh private array rebuilt with a fixed number of appended elements | Snapshots, arbitrary chunks, aliases, other loop statements |
| `http_request_in_loop` | Consumed fetch calls with a changing URL, including supported Undici and node-fetch imports | Explicit writes, changing headers alone, recognized Request objects, batched drivers |
| `query_in_loop` | Consumed `pg` Pool or Client lookup with a numbered bind in the WHERE clause | SQL functions, parentheses, locking clauses, array batches, shifted or missing binds |
| `sequential_await` | Per-item `readFile`, `stat`, `lstat`, `readdir`, `readlink` or `realpath` through Node promises | Shared FileHandle arguments, pacing, shared output, intervening calls |
| `blocking_in_async` | Synchronous Node file operations invoked from async code, including synchronous helpers | Shadowed APIs, replaced methods, deferred calls and false guards |
| `overlapping_recursion` | Direct repeated subproblems with positive integer decrements | Memo tables, exclusive branches, explicit upper cutoffs, incompatible annotations |

The checks use a subset of JavaScript semantics. Custom prototypes, getters, proxies, dynamic module loading, runtime aliases and external mutations can change behavior. Package resolution, project-specific path mappings, mixed-language helper traces and arbitrary CommonJS project exports are outside this model. Supported Node APIs can use static CommonJS imports. Check endpoint behavior, result order, cancellation, storage capacity and rate limits before changing how reads are issued.

## Measured array work

The [executable example](ecma_example.py) scans both variants and runs only its own fixed fixtures in Node.js. For equally sized inputs with no matches it counts indexed array reads and Set lookups. Both languages returned the same rows. The example also checks duplicates, signed zero and `NaN`.

| Rows and keys each | Original array reads | Array reads to build the Set | Set lookups |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 1 | 1 | 1 | 1 |
| 16 | 256 | 🟢 16 | 16 |
| 64 | 4,096 | 🟢 64 | 64 |
| 256 | 65,536 | 🟢 256 | 256 |
| 1,024 | 1,048,576 | 🟢 1,024 | 1,024 |

A lookup and an array read have different costs. These counts omit allocation, hashing and memory usage. Measure elapsed time separately for the application's input distribution.

## Qualification

The [paired sample](ecma_qualification.py) has ten labeled sites and ten controls per rule per language. Precision and recall below apply only to this synthetic sample. The JavaScript and TypeScript fixtures exercise the same operations with their respective declaration styles. [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document) covers independent real-project validation.

| Rule suffix | JavaScript precision | JavaScript recall | TypeScript precision | TypeScript recall |
| --- | ---: | ---: | ---: | ---: |
| `overlapping_recursion` | 100% | 100% | 100% | 100% |
| `repeated_linear_search` | 100% | 100% | 100% | 100% |
| `invariant_computation` | 100% | 100% | 100% | 100% |
| `repeated_allocation` | 100% | 100% | 100% | 100% |
| `growing_concatenation` | 100% | 100% | 100% | 100% |
| `sequential_await` | 100% | 100% | 100% | 100% |
| `http_request_in_loop` | 100% | 100% | 100% | 100% |
| `blocking_in_async` | 100% | 100% | 100% | 100% |
| `query_in_loop` | 100% | 100% | 100% | 100% |

The qualification run checks default, off, full performance, database-only, combined and AST-only modes. It compares complete reports across unindexed, prebuilt, rebuilt and warm scans, then changes only the two lookup helpers. Both caller findings must disappear. Incremental verification requires cache reuse and zero mismatches before and after the edits.

The [array](../../tests/performance_ecma.rs), [module](../../tests/performance_ecma_project.rs), [read](../../tests/performance_ecma_reads.rs) and [recursion](../../tests/performance_ecma_recursion.rs) regressions additionally cover JSX and TSX, binding changes, cache guards, method replacements, Promise forwarding, control flow and rule settings.

The focused suites passed 761 tests with default features and 750 with `--no-default-features`. Both builds matched all 180 labeled positives and 180 controls, with zero duplicates, invalid witnesses, mode leaks or incremental verification mismatches. The earlier qualification reports and example counts matched Stage 5D. The static-only build retained the existing Clippy enum-size warning in [incremental.rs](../../src/commands/incremental.rs#L70).

Run from the repository root with a Node.js version that executes `.mts` files. Add `--no-default-features` to the Cargo command for the static-only build.

```sh
cargo test --locked --test performance_ecma --test performance_ecma_project --test performance_ecma_reads --test performance_ecma_recursion
python3 -B research/performance-analysis/ecma_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/ecma_example.py --binary target/debug/nyx
```
