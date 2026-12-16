# Stage 5G · Java

[Full performance review](../../docs/features/advisory-scans.md#java) adds eight Java checks. The ninth check, a repeated JDBC lookup, belongs to `--database`. They emit LOW findings in full, CFG or taint mode. The [automatic checks](AUTOMATIC.md) remain unchanged.

## Follow a lookup into another file

```java
// Report.java
package example;

import java.util.ArrayList;
import java.util.List;

class Report {
    static List<Integer> missing(List<Integer> rows, List<Integer> keys) {
        var out = new ArrayList<Integer>();
        for (int row : rows) {
            if (!Lookup.contains(keys, row)) out.add(row);
        }
        return out;
    }
}
```

```java
// Lookup.java
package example;

import java.util.List;

class Lookup {
    static boolean contains(List<Integer> keys, int row) {
        return keys.contains(row);
    }
}
```

Run `nyx scan . --performance --all` with both files in scope. The finding identifies `Report.missing` and the call to `Lookup.contains`. The [trace](../../docs/output.md#automatic-performance-suggestions) ends at the list search. With ordinary linear membership and no matches, it can take `len(rows) × len(keys)` comparisons.

If equality and hashing agree, build one membership set on first use. Continue iterating over the original rows to preserve order and duplicates. A change to the helper alone can remove the finding on the next warm scan.

## What Nyx checks

- The [Java walk](../../src/performance/java/walk.rs) shares the function identity, CFG, SSA and cost model with other languages. It preserves calls inside conditions, arithmetic and chained expressions even when those calls have no separate instruction. It supports enhanced loops over typed input arrays and lists, and zero-based unit increments with a strict length or constant bound. Small fixed bounds up to eight iterations are skipped.
- [Bindings](../../src/performance/java/bindings.rs) track declaration identity, imports, aliases, writes and loop items. Array writes, collection mutations, pattern variables, casts, method references and unknown escapes can invalidate reuse. Analyses are bounded and skip unsupported shapes. A custom collection implementation or an external thread can change the cost or behavior.
- [Project resolution](../../src/performance/project/resolution/java.rs) uses declared packages, class names, imports, method visibility and dispatch. Java summaries retain the package even when the method is trivial. A duplicate definition invalidates the target. Same-class instance calls require a private or final method or a final class. Inherited methods, arbitrary value receivers, overloads, anonymous classes and incomplete import information can prevent a link. Nyx does not build a classpath or run the project.
- [Input tracking](../../src/performance/java/reads/api.rs) follows paths, request URIs and JDBC bind positions. The query must execute with consecutive setters on the same prepared statement. SQL text and request values stay out of the evidence. A [sequential read](../../src/performance/java/reads/independent.rs) requires a simple driver and a discarded result or a fresh collection. Check ordering, capacity and cancellation before overlapping reads.
- [Recursion evidence](../../src/performance/local/recursion/java.rs) requires fixed dispatch and compatible primitive integer arguments. It gives the branch spans and two paths to the same arguments. [Function facts](FUNCTION_FACTS.md) use model version 10.

## Coverage and exclusions

Each ID below starts with `perf.java.`. Precision and recall refer to the [synthetic sample](java_qualification.py), with ten labeled examples and ten controls per rule. Those scores do not establish production accuracy.

| Rule | Supported example | Examples excluded | Precision | Recall |
| --- | --- | --- | ---: | ---: |
| `repeated_linear_search` | List membership and positions, explicit first-match probes on primitive arrays | Sets, changing inputs, mixed primitive comparisons | 100% | 100% |
| `invariant_computation` | `Collections.min` and `max`, array stream sums, literal regex compilation | Changing data, custom comparators, dynamic patterns | 100% | 100% |
| `repeated_allocation` | Full array clones and copies, `toArray` and `new ArrayList<>(input)` used for reads | Partial copies, escaped snapshots, writes | 100% | 100% |
| `growing_concatenation` | Local empty string rebuilt from a literal or a string item | Observed intermediate strings, arbitrary expressions, builders | 100% | 100% |
| `unbounded_tasks` | A `CompletableFuture.runAsync` or `supplyAsync` submission per item | Explicit executors, immediate joins, visible coordination | 100% | 100% |
| `sequential_read` | `Files.readAllBytes`, `readString`, `readAllLines`, `size`, `getLastModifiedTime` | Pacing, shared output, intervening work, constant paths | 100% | 100% |
| `http_request_in_loop` | A synchronous `HttpClient.send` with a changing GET URI | POST, async send, varying headers alone, overwritten URIs | 100% | 100% |
| `query_in_loop` | `executeQuery()` on an item-bound JDBC prepared SELECT | Batch setup, locks, pagination-only binds, overwritten parameters | 100% | 100% |
| `overlapping_recursion` | Repeated subproblems in direct `int` and `long` recurrences | Overridable calls, memoization, disjoint branches, annotations | 100% | 100% |

A task bound counts submissions. Peak concurrency and elapsed time depend on the executor and workload. A string bound counts UTF-16 code units when a literal has a known width and otherwise counts rebuilds. Optimizations in the JVM can change actual allocation and time.

## Measured example

The [executable example](java_example.py) checks a direct list lookup and a version using a HashSet. Only the fixed experiment runs. The measured counters below use disjoint inputs with the same number of keys and rows. The experiment also checks duplicates, order, early matches and empty inputs.

| Rows and keys each | List comparisons | Set insertions | Set probes |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 1 | 1 | 1 | 1 |
| 16 | 256 | 16 | 🟢 16 |
| 64 | 4,096 | 64 | 🟢 64 |
| 256 | 65,536 | 256 | 🟢 256 |
| 1,024 | 1,048,576 | 1,024 | 🟢 1,024 |

Hashing, memory and list comparisons have different costs. Measure the application with representative inputs before claiming a speedup.

## Reproduce the checks

Run at the repository root. Add `--no-default-features` to the Cargo command for the static build. The executable example needs JDK 11 or later.

```sh
cargo test --locked --test performance_java --test performance_java_project --test performance_java_reads --test performance_java_recursion
python3 -B research/performance-analysis/java_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/java_example.py --binary target/debug/nyx
```

The [shared checks](source_qualification.py) exercise default, off, full performance, database-only, combined and AST-only modes. They compare unique identities and evidence in JSON and SARIF. Complete unindexed, prebuilt, rebuilt and warm reports must agree before and after editing only `Lookup.java`. Incremental verification requires cache reuse and zero mismatches. The [read cases](java_read_cases.py) are scanned as source only.

Additional [operation](../../tests/performance_java.rs), [helper](../../tests/performance_java_project.rs), [read](../../tests/performance_java_reads.rs) and [recursion](../../tests/performance_java_recursion.rs) tests exercise package edits, aliases, field shadowing, cache guards, JDBC parameter order and dispatch. Broader independent validation remains part of [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).

## Results

The focused suites passed 809 tests with default features and 798 with `--no-default-features`. Each build ran 23 Java integration tests. Both builds identified the 90 labeled examples, skipped the 90 controls and agreed on the measured example. The reports had no duplicate sites, invalid evidence, disabled-mode findings or incremental verification mismatches. The static build retained the existing Clippy enum-size warning in [incremental.rs](../../src/commands/incremental.rs#L70).

Two scoped adversarial reviews approved the changes after fixes. New controls cover mutation through pattern variables and captured aliases, mixed primitive comparisons, growing loop bounds, overwritten JDBC parameters and absolute path or URI resolution. A package-only edit can invalidate an existing trace, even if a competing class has only constant-return methods.

A separate smoke test scanned 142 files from the installed OpenJDK 25.0.1 sources in `java.util`, `java.util.regex` and `java.math`, excluding package descriptors and subpackages. With `--performance --mode cfg`, Nyx reported no Java performance findings. This unlabeled sample does not contribute to the regression scores.
