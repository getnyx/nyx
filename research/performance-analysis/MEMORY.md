# Stage 5 · Memory checks for Python and Rust

Run `nyx scan . --performance --all` on the caller and its helpers. The [memory checks](../../docs/features/advisory-scans.md#growing-results-and-temporary-storage) run in full, CFG and taint modes. They stay in full performance review. Automatic mode retains its two existing checks.

## What changes a finding

| Rule | Evidence required | Reasons to skip |
| --- | --- | --- |
| `perf.python.growing_concatenation` | A local list, tuple, byte sequence or string is rebuilt from its previous contents and a new chunk. | Visible snapshots, resets, list extension, string `+=`, unproven chunk types, splats and debug or truncated prefix formatting |
| `perf.rust.growing_concatenation` | A standard local `String` is replaced with a `format!` result or a cloned prefix followed by addition. | Moving the original into `+`, appending in place, a modified prefix, custom methods or macros, uncertain index and formatting arguments |
| `perf.python.repeated_allocation` | A whole list copy or list materialization feeds proven reads, or a temporary bytearray or filled list has a stable size and stays private. | Partial slices, tuple identity slices, stores through a copy, unknown index objects, aliases, retained storage, deletion or later uses |
| `perf.rust.repeated_allocation` | A primitive slice or vector is copied for supported reads, or a scratch vector or string can reuse its storage. | Generic clones, a reference-only clone, unknown element size, escaping references, ownership transfers or a custom method |

The [use proofs](../../src/performance/local/allocation.rs) check temporary variables throughout the function, including deferred bodies. Copies and scratch allocations can propagate through [resolved helpers](CROSS_FUNCTION.md). Growth checks require a local seed and update. The [Python](../../src/performance/local/growth/python.rs) and [Rust](../../src/performance/local/growth/rust.rs) checks model their operators separately. They skip small fixed loops using the existing threshold of eight iterations.

A clone that already has a `perf.rust.redundant_buffer_clone` warning retains its method location and identity. [Project reporting](../../src/performance/project/report.rs) adds the first driving loop to that warning by matching the source file and exact method location. A separate driver can still explain a different repeated cause. The project join is repeated after loading cached findings. Local replay units retain their original evidence so a helper or caller edit cannot preserve a stale trace.

## Reading a bound

In the [paired example](memory_growth.py), each iteration of `values = values + [row]` copies the accumulated references and the new reference. Starting from an empty list, adding exactly one item per visit gives `n × (n + 1) / 2` copies in the concatenations for `n` visits. With a guard, this is an upper bound. The check compares output order, duplicates and values with `values.append(row)` for six input sizes, and checks the finding against the source with counting instrumentation removed.

| Rows | Element references copied by concatenation |
| ---: | ---: |
| 0 | 0 |
| 1 | 1 |
| 8 | 36 |
| 100 | 5,050 |
| 1,000 | 500,500 |
| 4,000 | 8,002,000 |

The replacement performs one append per item. Internal list growth and allocator behavior are outside this count. Variable-sized chunks get a count of possible rebuilds when a loop bound is available. A repeated fill of width `w` across `n` visits can initialize `n × w` elements. Reusing storage may still require initialization. No elapsed time, peak memory or speedup follows from these quantities alone.

## Qualification

The [labeled sample](memory_qualification.py) contains 12 positive and 12 negative examples per rule and two controls for existing Rust warnings. Both debug builds were evaluated with identical source. The same sample was used during development to diagnose misses. Its scores describe regression coverage. Release decisions require the separate held-out evaluation in [Stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).

| Language | Rule | Stage 4 positives found | Stage 5 positives found | False positives | Precision | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Python | Growing concatenation | 0/12 | 12/12 | 0/12 | 100% | 100% |
| Rust | Growing concatenation | 0/12 | 12/12 | 0/12 | 100% | 100% |
| Python | Repeated allocation | 5/12 | 12/12 | 0/12 | 100% | 100% |
| Rust | Repeated allocation | 7/12 | 12/12 | 0/12 | 100% | 100% |

The sample digest is `547b957984c6110b7ee2431ce2d161602abbf17d570a167c8efc5ab8d4f7495e`. Each label corresponds to one operation. The scorer counts extra reports against precision, checks the existing clone and capacity controls and fails on any miss, false positive, duplicate or full-only finding in automatic mode.

Additional regression cases cover helper edits, incremental verification, triage identity, mode selection, settings, suppression, output locations and operation counts. Independent review cases include source names rebound by `if let` or a comprehension, a list union type, deletion from scratch storage, starred expansion of a call, and debug f-string formatting.

```sh
cargo test --offline --locked --test performance_memory_copy \
  --test performance_memory_python --test performance_memory_rust \
  --test performance_memory_scratch --test performance_project_cli
python3 -B research/performance-analysis/memory_qualification.py --binary target/debug/nyx --check
python3 -B research/performance-analysis/memory_growth.py --binary target/debug/nyx
```

Repeat the Cargo command with `--no-default-features` and rerun both scripts for the static-only build.

The broader runs included 19 integration suites and the focused library checks from the preceding stages.

| Build | Library | Integration | Failures |
| --- | ---: | ---: | ---: |
| Default | 485 | 168 | 0 |
| Static only | 475 | 167 | 0 |

Both builds kept the [automatic sample](qualify.py) at 58 of 65 Python positives and 56 of 65 Rust positives with zero false positives. The [project replay](project_replay.py) returned 96 findings before editing half the helpers and 48 after. Warm and unindexed results matched. Targeted formatting and Clippy checks passed with the existing static-only large enum variant warning for `GsOp` in [incremental.rs](../../src/commands/incremental.rs#L70).
