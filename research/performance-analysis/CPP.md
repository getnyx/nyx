# Stage 5K · C++ preview

[Full review](../../docs/features/advisory-scans.md#c-performance-preview) adds eight C++ checks. A ninth checks per-item SQLite lookups under `--database`. All nine produce LOW findings in full, CFG or taint mode. [Automatic review](AUTOMATIC.md) stays unchanged.

## Follow a lookup across files

```cpp
// report.cpp
#include <vector>

int contains(const std::vector<int>& keys, int ch);

int missing(const std::vector<int>& rows, const std::vector<int>& keys) {
    int count = 0;
    for (int row : rows)
        count += !contains(keys, row);
    return count;
}
```

```cpp
// lookup.cpp
#include <algorithm>
#include <vector>

int contains(const std::vector<int>& keys, int ch) {
    return std::find(keys.begin(), keys.end(), ch) != keys.end();
}
```

Run `nyx scan . --performance --all` with both files in scope. The [evidence](../../docs/output.md#automatic-performance-suggestions) links the call in `missing` to the search in `contains`. Each miss visits every key. Even when several wrappers reorder arguments, the bound uses the caller's inputs, here `rows.size() × keys.size()` element visits.

For membership alone, consider building an index on first use. Iterating over the original rows preserves duplicate rows. If the caller needs occurrence counts or the order of the matching keys, preserve that information in the index. Include construction, memory and typical hit positions in the comparison.

## What Nyx can establish

- The [shared C and C++ visitor](../../src/performance/c_family.rs) combines syntax and control flow. The [C++ range model](../../src/performance/cpp/patterns.rs) recognizes input vectors and strings in range loops, and zero-based `std::size_t` counters with unit steps and a strict size limit. A matched iterator pair must cover the same container. A nested equality loop requires an early match exit.
- [Bindings](../../src/performance/cpp/bindings.rs) distinguish copies, compatible const references and range variables. Unknown calls, mutations and casts can suppress reuse suggestions. [Guards](../../src/performance/cpp/conditions.rs) track simple limits through unchanged local definitions. Taking the nonempty branch alone does not cap the iteration count.
- [Helper resolution](../../src/performance/project/resolution/cpp.rs) supports direct free functions at global scope or in named namespaces. Cross-file calls need a visible compatible declaration and one unambiguous definition. Static linkage keeps a function in its own translation unit. [Version 14 facts](FUNCTION_FACTS.md) retain the signature, linkage and argument identities. Nyx checks files parsed as C++, including `.cpp`, `.cc`, `.cxx`, `.C` and `.hpp`. It assumes standard headers have their usual meanings. It skips unknown includes, including project headers, and does not run a preprocessor, resolve templates or reproduce general C++ overload resolution. A macro or unsupported declaration can suppress a whole file.
- [Copy and growth checks](../../src/performance/cpp/memory.rs) count elements or characters of a container copied for a size or emptiness test. A by-value string variable in a range loop counts one copy construction per item. These counts cannot establish heap allocation. Appending two characters with `out = out + "ab"` from an empty string gives successive result lengths of 2, 4, 6 and so on, for a total of `2 × n × (n + 1) / 2`. A variable-width chunk yields a count of rebuilds.
- [Thread checks](../../src/performance/cpp/resources.rs) require a fresh vector of threads, one launch per item and a separate join loop over the same vector. The count measures launch attempts. Actual starts, peak concurrency and worker cost require runtime measurements.
- [Read checks](../../src/performance/cpp/reads.rs) follow a per-item path, URL or bound key through a recognized sequence on one handle. File opens, transfers and query executions count separately. The evidence omits URLs, bound values and SQL text. Before batching, check ordering, duplicates and missing results.
- [Recursion checks](../../src/performance/local/recursion/c.rs) require a direct free function with built-in integer arguments and result, compatible stopping conditions and eager calls with fixed decrements. The evidence shows two paths to a shared argument tuple when both continue.

## Coverage

Each rule starts with `perf.cpp.`. The [qualification suite](cpp_qualification.py) contains ten positives and ten controls per rule. Clang checks C++17 syntax with local declarations for curl and SQLite. Nyx scans the sources without executing them. Scores apply only to these 180 synthetic cases.

| Rule | Supported examples | Exclusions | Precision | Recall |
| --- | --- | --- | ---: | ---: |
| `repeated_linear_search` | `std::find`, `std::count`, character searches and explicit early matches | Partial ranges, hash lookups, changing collections | 100% | 100% |
| `invariant_computation` | `std::accumulate` from zero, `std::min_element`, `std::max_element` | Custom comparators, per-item ranges, cached results | 100% | 100% |
| `repeated_allocation` | Whole-container or range string copies for a read | References, escapes, mutations | 100% | 100% |
| `growing_concatenation` | Rebuilding an initially empty `std::string` with `+` | In-place appends, moves, uncertain literal widths | 100% | 100% |
| `unbounded_threads` | `std::thread` via `emplace_back` or `push_back` | Immediate joins, detached threads, visible batching | 100% | 100% |
| `sequential_read` | Local `std::ifstream` construction or open | Shared streams, write modes, intervening effects | 100% | 100% |
| `http_request_in_loop` | Per-item libcurl GET restricted to HTTP or HTTPS | Unrestricted protocols, constant URLs, custom requests | 100% | 100% |
| `query_in_loop` | Prepared SQLite `SELECT` with one positional equality key | Other statements, incomplete handle sequences, pagination | 100% | 100% |
| `overlapping_recursion` | Direct integer recurrences with compatible base cases | Memoization, disjoint paths, unsupported conversions | 100% | 100% |

## Review and real-source checks

The [local tests](../../tests/performance_cpp.rs) exercise exact operation sites, control flow, moves, references, copies, string widths and index types. The [project tests](../../tests/performance_cpp_project.rs) cover renamed bindings, overloads, signatures, linkage and helper edits. Other suites check [per-item reads](../../tests/performance_cpp_reads.rs), [thread groups](../../tests/performance_cpp_threads.rs) and [recursion witnesses](../../tests/performance_cpp_recursion.rs).

Both builds passed all 34 C++ integration tests. Across all targeted suites, 1,016 tests passed in the default build and 1,014 in the static build. Each build found all 90 labeled positives and skipped all 90 controls. The qualification suite checked JSON and SARIF evidence, distinct site identities, domain separation, matching indexed and unindexed results and removal of a trace after a helper-only edit. The sample SHA-256 was `8f95e480ff3aff27acae03dd786f94dcce5b72ab403211dd6c53844358d2985a`.

Two independent reviewers approved the scoped preview after retesting. Counterexamples led to fixes for caps stored in local variables, short-circuited `and` and `or`, narrowing loop counters, move construction via casts, macro-generated overloads and standard functions selected through argument-dependent lookup. The C++17 tests exercise `std::swap` and `std::make_optional`. They do not cover C++20 format argument helpers.

An isolated CFG scan used 181 unmodified C++ files from locally installed sources, including 11 OpenEXR 3.4.7 examples and 100 core, 25 pthread and 45 other Emscripten 5.0.4 tests. Combined performance and database review returned zero C++ findings in each directory on unindexed, rebuilt and warm scans. A text check found an unrecognized literal include in 99 files, including all 11 OpenEXR examples. Emscripten's `test_fs_icase.cpp` uses `std::find` inside a directory traversal, but its list has six fixed entries. It falls outside the input-sized lookup model.

Both builds also scanned all 181 files together. Adding only the example caller above gave no trace. Adding the helper produced one search finding with identical evidence on warm and unindexed scans. Replacing the helper's search with a constant cleared it in both modes. This synthetic edit tested replay in a mixed project. The unmodified projects provide no estimate of real-world precision or recall.

## Measured example

The [offline C++17 example](cpp_example.py) checks the original search, an instrumented `std::find` and an index against expected results for empty inputs, duplicate values and negative keys. For disjoint inputs of equal size, the index makes one insert attempt per key and one lookup per row.

| Rows and keys each | Equality comparisons in the instrumented search | Index insert attempts and lookups |
| ---: | ---: | ---: |
| 0 | 0 | 0 |
| 1 | 1 | 🔴 2 |
| 16 | 256 | 🟢 32 |
| 64 | 4,096 | 🟢 128 |
| 256 | 65,536 | 🟢 512 |
| 1,024 | 1,048,576 | 🟢 2,048 |

These are counts of different operations. Each index call can involve hashing, comparisons and allocation. The compiler may also optimize an ordinary integer search differently from the instrumented version. Measure elapsed time and memory on representative workloads before adopting the change.

## Reproduce

Use Clang with C++17 support and standard thread headers. Add `--no-default-features` to both Cargo commands for the static build.

```sh
cargo test --locked --test performance_cpp --test performance_cpp_project --test performance_cpp_recursion --test performance_cpp_reads --test performance_cpp_threads
cargo build --locked --bin nyx
python3 -B research/performance-analysis/cpp_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/cpp_example.py --binary target/debug/nyx
```
