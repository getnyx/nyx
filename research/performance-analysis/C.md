# Stage 5J · C preview

[Full review](../../docs/features/advisory-scans.md#c-preview) covers eight C rules. A ninth checks SQLite under `--database`. They produce LOW findings in CFG, taint or full mode. [Automatic review](AUTOMATIC.md) stays unchanged.

## Follow a lookup across files

```c
// report.c
#include <stddef.h>

int contains(const char *keys, int ch);

size_t missing(const unsigned char *rows, size_t n, const char *keys) {
    size_t count = 0;
    for (size_t i = 0; i < n; ++i)
        count += !contains(keys, rows[i]);
    return count;
}
```

```c
// lookup.c
#include <string.h>

int contains(const char *keys, int ch) {
    return strchr(keys, ch) != NULL;
}
```

Run `nyx scan . --performance --all` with both files in scope. The [trace](../../docs/output.md#automatic-performance-suggestions) links the call in `missing` to the lookup in `contains`. Every miss can scan the whole string including its terminator, for up to `n × (strlen(keys) + 1)` byte positions. The caller supplies the names and the iteration count. A helper-only edit that removes the scan should clear the trace on the next warm run.

For membership alone, a table indexed by unsigned byte can avoid the repeated search. Include the terminating byte since `strchr(keys, 0)` succeeds. Stop at the first terminator and build the table on first use if the string is only valid when there are rows. If callers need the first or last match position, store positions and preserve the missing result.

## What Nyx can establish

- The [walker](../../src/performance/c/walk.rs) combines parsed source spans with the existing CFG and SSA. A [counted loop](../../src/performance/c/patterns.rs) must start at zero, test a strict upper bound and advance by one with a compatible integer type. Signed limits use `max(0, n)`. Small fixed loops of up to eight visits are excluded. A repeated condition such as `i < strlen(keys)` includes the last failed test. Even an empty string requires one test and one terminating byte.
- [Binding checks](../../src/performance/c/bindings.rs) inspect declarators, simple aliases, stores and address-taking. A write through another pointer can change the bytes visible through a const-qualified pointer. Unknown effects can therefore suppress a finding. [Shared guard checks](../../src/performance/c_family/guards.rs) use [C constants](../../src/performance/c/guards.rs) to skip recognized dead, cached and capped work. These checks can miss real opportunities when the code has unrelated side effects.
- [Call resolution](../../src/performance/project/resolution/c.rs) requires an unambiguous visible declaration with a matching signature. Internal linkage keeps a helper in its own translation unit. Cross-file links use explicit external declarations. [Version 13 facts](FUNCTION_FACTS.md) retain the signature fingerprint, linkage and the inputs needed to trace a call. The scanner checks `.c` files, skips unrecognized includes and does not expand headers, follow arbitrary build flags or model linker substitution. A local header, conditional definition or unsupported declarator can suppress analysis. Header identity assumes the recognized system and library names have their usual meanings.
- [Scratch storage](../../src/performance/c/scratch.rs) requires a local owner, an allocation failure check, a byte store and a single matching release. The bound counts requested bytes across iterations. [String appends](../../src/performance/c/resources.rs) count the previous destination length plus its terminator on every call. For an initially empty destination and three bytes per append that gives `n + 3 × n × (n − 1) / 2`. A varying chunk width gives a count of destination scans. Thread evidence counts creation attempts. Successful starts, peak concurrency and worker cost require runtime evidence.
- [Read checks](../../src/performance/c/reads/sequence.rs) require a per-item path, URL or bound key and a recognizable handle lifetime. An open, transfer or database step counts as one modeled call even if it fails. The evidence excludes SQL, URLs and bound values. A batch must preserve order, duplicate keys and missing records. Overlap file operations only when independent and within the storage budget.
- [Recursion checks](../../src/performance/local/recursion/c.rs) require a direct function with integer parameters, compatible stopping conditions and eager calls with fixed decrements. The witness shows two paths to a shared argument tuple when both continue. It gives no runtime estimate.

## Coverage

Each rule starts with `perf.c.`. The [qualification suite](c_qualification.py) contains ten positives and ten controls per rule. Clang checks the C11 syntax with local declarations for curl and SQLite. Nyx scans the generated sources without executing them. The scores apply only to these 180 synthetic cases.

| Rule | Supported examples | Exclusions | Precision | Recall |
| --- | --- | --- | ---: | ---: |
| `repeated_linear_search` | `strchr`, `strrchr`, `memchr`, early-match byte loops | Changing ranges, per-item strings, full reductions | 100% | 100% |
| `invariant_computation` | Stable `strlen` in the loop body or condition | Mutable inputs, cached lengths, unchecked aliases | 100% | 100% |
| `repeated_allocation` | Same-size `malloc` or `calloc(width, 1)` for local scratch data | Escapes, varying sizes, ambiguous releases | 100% | 100% |
| `growing_concatenation` | `strcat` into an initially empty destination | Reinitialization, uncertain ownership, unsupported literal escapes | 100% | 100% |
| `unbounded_threads` | Direct `pthread_create` into indexed slots | Per-item joins, pacing, visible pool sizes | 100% | 100% |
| `sequential_read` | Read-only `fopen` and guarded `fclose`, optionally with `fgetc` | Write modes, intervening effects, shared streams | 100% | 100% |
| `http_request_in_loop` | Per-item libcurl GET restricted to HTTP or HTTPS | Unrestricted protocols, constant URLs, custom requests | 100% | 100% |
| `query_in_loop` | Prepared SQLite `SELECT` with one positional equality key | Other statements, missing reset on reuse, pagination | 100% | 100% |
| `overlapping_recursion` | Direct integer recurrences with compatible base cases | Memoization, disjoint paths, unsupported conversions | 100% | 100% |

## Review and real-source checks

Both builds passed all 29 C integration tests. The targeted regression suites passed 982 tests in the default build and 980 in the static build. Both found the 90 labeled positives, rejected the 90 controls and agreed on all six measured examples. The qualification suite verified matching JSON and SARIF evidence, unique site identities, domain separation, unindexed and indexed parity, and removal of the helper finding after an edit. The sample SHA-256 was `03d2d79563a6a1afefc701769c25c850ab1dc1969f362dec26e71b9509d17126`.

The [local tests](../../tests/performance_c.rs) cover final condition tests, mutable aliases, sibling counters, hidden enumerators, external stores, Boolean constants and branches that limit work to one iteration. The [project tests](../../tests/performance_c_project.rs) exercise static and external definitions, ambiguous prototypes, reordered arguments, helper edits and deleted files. The [read tests](../../tests/performance_c_reads.rs) check handle identity, typed URLs, query steps and privacy. The other suites cover [scratch lifetimes](../../tests/performance_c_scratch.rs), [threads and appends](../../tests/performance_c_resources.rs) and [overlapping recursion](../../tests/performance_c_recursion.rs).

Two independent reviewers approved the scoped preview after retesting their counterexamples. The fixes include recognizing a `continue` inside a switch that bypasses all but one lookup, distinguishing an enum constant from an outer function parameter, rejecting non-string URL aliases and skipping likely thread-pool initialization. A later check confirmed that two adjacent loops can both use the name `i` without losing their separate bounds.

A CFG smoke test used isolated copies of 134 unmodified C files from locally installed sources. The sample contained 67 pthread tests from Emscripten 5.0.4, 11 files from BLAKE3 1.8.8, 14 from Tree-sitter 0.26.13 and 42 from Zstandard 1.6.0 via zstd-sys 2.2.0. Combined performance and database review completed with zero C findings on each directory in unindexed, rebuilt and warm scans. This establishes replay consistency only.

A known miss illustrates the cost of the header restriction. Emscripten's `test_pthread_join.c` includes two unrecognized platform headers and contains an overlapping `fib` recurrence. The original file produced no finding. The same function in isolation, or with only its preceding standard and POSIX headers, produced `perf.c.overlapping_recursion`. Header-aware validation is needed before broadening this preview.

## Measured example

The [offline C11 example](c_example.py) checks libc `strchr`, an instrumented scalar search and a byte table against the same expected results. Cases include empty inputs, duplicate keys, embedded zeros and high bytes. For equal-sized disjoint inputs, the table initializes 256 entries and writes every key and the terminator before probing once per row.

| Rows and keys each | Scalar comparisons | Table initialization, writes and probes |
| ---: | ---: | ---: |
| 0 | 0 | 🔴 257 |
| 1 | 2 | 🔴 259 |
| 16 | 272 | 🔴 289 |
| 64 | 4,160 | 🟢 385 |
| 256 | 65,792 | 🟢 769 |
| 1,024 | 1,049,600 | 🟢 2,305 |

The counts illustrate a setup cost for small inputs. A scalar comparison, a table write and a table read have different costs. Libc may examine several bytes at once, and the compiler can hoist or eliminate work. Measure the optimized application before choosing a change.

## Reproduce

Use Clang with C11 support and POSIX thread headers. Add `--no-default-features` to both Cargo commands for the static build.

```sh
cargo test --locked --test performance_c --test performance_c_project --test performance_c_recursion --test performance_c_reads --test performance_c_scratch --test performance_c_resources
cargo build --locked --bin nyx
python3 -B research/performance-analysis/c_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/c_example.py --binary target/debug/nyx
```
