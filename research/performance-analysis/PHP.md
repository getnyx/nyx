# Stage 5H · PHP

[Full performance review](../../docs/features/advisory-scans.md#php) adds seven PHP checks. A separate PDO check belongs to `--database`. All eight produce LOW findings in full, CFG or taint mode. The [automatic checks](AUTOMATIC.md) stay unchanged.

## Follow a lookup into another file

```php
<?php
// Report.php
namespace Reports;
use function Lookup\contains;

function missing(array $rows, array $keys): array {
    $out = [];
    foreach ($rows as $row) {
        if (!contains($keys, $row)) {
            $out[] = $row;
        }
    }
    return $out;
}
```

```php
<?php
// Lookup.php
namespace Lookup;

function contains(array $keys, $row): bool {
    return \in_array($row, $keys, true);
}
```

Run `nyx scan . --performance --all` with both files in scope. The [trace](../../docs/output.md#automatic-performance-suggestions) starts at the call in `missing` and ends at the strict search in `contains`. The loop can visit up to `count($rows) × count($keys)` elements when all rows miss. A helper-only change that removes the scan clears the report on the next warm scan.

For integer and string inputs, build an index on first use with a key such as `(is_int($value) ? 'i' : 's') . $value`. Iterate over the original rows to keep order and duplicates. PHP array keys can otherwise conflate `1` and `"1"`. Keep first-match keys when replacing `array_search`, including the difference between `0` and `false`.

## Evidence and limits

- The [PHP walk](../../src/performance/php/walk.rs) uses the parsed function, control flow, SSA and shared cost model. It follows typed array inputs in `foreach` and zero-based, unit-step `for` loops bounded by `count` or an integer. It skips small fixed bounds up to eight iterations. Array length, element visits, copies, read counts and query executions describe separate resources.
- [Bindings](../../src/performance/php/bindings.rs) follow single dominating assignments. A write, a reference, a variable variable, an unknown call that receives the input or an unsupported parameter can invalidate the proof. PHP variables belong to the function, so a loop variable reused by a later loop can prevent a finding. [Guards](../../src/performance/php/guards.rs) reject recognized one-time work, cache hits and exit-only paths.
- The [operation checks](../../src/performance/php/patterns.rs) distinguish a strict search from a keyed lookup. They require an actual copy for a read. Assigning one array to another can share storage. A growing-array bound requires an empty local array and fixed-width positional additions. Appending two values at a time produces up to `2 × count($rows) × (count($rows) + 1) / 2` elements across rebuilds.
- [Project resolution](../../src/performance/project/resolution/php.rs) follows unambiguous functions and static methods, including namespace aliases, grouped imports and same-class `self::` calls. Braced namespaces now expose their declarations to shared CFG lowering. [Version 11](FUNCTION_FACTS.md) stores the active namespace even for cheap functions. Global built-ins require an unshadowed global spelling, an explicit global name or an import. Nyx skips bare namespaced fallback, late static binding, arbitrary receivers, argument unpacking and named arguments.
- A [declaration check](../../src/performance/project/resolution/php/classes.rs) during source hash verification can veto a static link if a second class has no method summaries. It uses a bounded token scan. Complex strings and embedded markup can obscure a declaration. A PHP file larger than 16 MiB disables static PHP method links for that project pass. Nyx does not execute autoloaders or simulate runtime class aliases.
- [Read evidence](../../src/performance/php/reads/api.rs) follows an item through path construction, a URL or a matched PDO WHERE parameter. SQL and URL literals stay out of evidence. Sequential file advice requires a [simple loop](../../src/performance/php/reads/independent.rs) and either a discarded result or an ordered local collection. A request count makes no claim about latency or how many requests can safely overlap.
- [Recursion evidence](../../src/performance/local/recursion/php.rs) requires a direct call target, integer arguments and return type, fixed decrements and compatible guards. The two displayed paths reach the same argument tuple when both continue.

## Coverage

Each ID starts with `perf.php.`. The [source qualification suite](php_qualification.py) has ten labeled examples and ten controls per rule. It also checks review modes, matching SARIF and JSON evidence, duplicate sites, rebuilt and prebuilt indexes, and a helper-only edit. These scores apply only to the synthetic regression suite.

| Rule | Supported examples | Exclusions | Precision | Recall |
| --- | --- | --- | ---: | ---: |
| `repeated_linear_search` | Strict `in_array`, `array_search`, explicit first-match loops | Loose equality, changing arrays, keyed lookup | 100% | 100% |
| `invariant_computation` | `array_sum`, `array_product`, single-array `min` and `max` | Varying inputs, multiple scalars, cached results | 100% | 100% |
| `repeated_allocation` | `array_reverse` or `array_keys` used for an immediate index or count | Escaping copies, filtered keys, `array_values` | 100% | 100% |
| `growing_concatenation` | `array_merge` and spread appends to a packed array | Key overwrites, direct appends, variable-width chunks | 100% | 100% |
| `sequential_read` | `file_get_contents` with a recognizable directory prefix | Unknown stream wrappers, pacing, shared outputs | 100% | 100% |
| `http_request_in_loop` | `file_get_contents` using a changing HTTP or HTTPS URL | Explicit contexts, fragments, constant URLs | 100% | 100% |
| `query_in_loop` | PDO prepared SELECT with positional or named values passed to `execute` | Separate setters, partial bindings, pagination-only parameters, locked reads | 100% | 100% |
| `overlapping_recursion` | Direct integer recurrences with a proven target | Memoization, virtual dispatch, disjoint branches | 100% | 100% |

## Review and real-source checks

Both builds passed the 27 PHP integration tests. The broader targeted suite passed 837 tests in the default build and 826 in the static build. Both produced 80 expected findings, rejected 80 controls and agreed on the qualification and operation-count reports. The generated sample SHA-256 was `28ed78956934552254bcdbf42241457701dd1d1938da6ed142564d0060ec184c`.

Two independent reviews approved the PHP changes after retesting their counterexamples. The regression tests include one-time keys and loop counters, early exits, cached helpers, hidden mutations, unknown calls that can replace arguments by reference, URL fragments, nullsafe waits and duplicate classes without methods.

A local CFG smoke test used 306 Composer 2.10.1 source files and 107 files from the installed PEAR distribution. Each scan requested both review domains. Unindexed, rebuilt and warm scans all returned zero PHP performance findings. The sample provides a consistency check only. For example, Composer's `RepositoryUtils::filterRequiredPackages` changes the array it searches, so it cannot justify an unchanged-input recommendation. Merges of variable-width chunks also fall outside the packed-array rule.

## Measured example

The [PHP experiment](php_example.py) checks a strict nested search against a type-prefixed membership index. It runs only fixed PHP source and verifies behavior on empty inputs, early matches, duplicates and mixed integer and string keys. For equal-sized, disjoint arrays the instrumented counts are as follows.

| Rows and keys each | Strict comparisons | Index writes | Index probes |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 1 | 1 | 1 | 1 |
| 16 | 256 | 16 | 🟢 16 |
| 64 | 4,096 | 64 | 🟢 64 |
| 256 | 65,536 | 256 | 🟢 256 |
| 1,024 | 1,048,576 | 1,024 | 🟢 1,024 |

Building keys and storing the index cost time and memory. Benchmark the application on representative inputs before claiming a speedup.

## Reproduce

Use PHP 8 or later for syntax checks and the fixed experiment. Add `--no-default-features` to the Cargo command for the static build.

```sh
cargo test --locked --test performance_php --test performance_php_project --test performance_php_reads --test performance_php_recursion
python3 -B research/performance-analysis/php_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/php_example.py --binary target/debug/nyx
```
