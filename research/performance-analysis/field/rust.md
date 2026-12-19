# Rust buffer clone field review

Keep `perf.rust.redundant_buffer_clone` in full review. The [automatic candidate](rust.json) produced **11 findings in 11 functions across four projects**. Eight came from separate CLI functions in one file in `ThePerkinrex/pinst`. This falls short of the [50-finding minimum](../IMPLEMENTATION.md#7--validate-promote-and-document).

| Reviewed files | Positive sites | Controls | Correct / automatic | Precision | Recall |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 29 | 25 | 21 | 11 / 11 | 100% | 44% |

Full review reported each of the 11 sites once and added a borrowed `&String` in `NoahBPeterson/rustLox`. The 14 automatic misses included five calls within macros, four on inferred or returned values, two on fields, two with wildcard imports and one in a closure.

## Sample and labels

The [manifest](rust.csv) identifies one complete source file per public project. For 18 files, the numeric reference is a zero-based training row from [the Rust dataset](https://huggingface.co/datasets/Wholesomeisland/rust-the-stack-v2/tree/bd37fe60ef3a81eb8643f2185e1e6652b1b19c76). The dataset viewer's filter for `.clone().len()` returned a partial index. For the other 11 files, the reference is a GitHub commit found through a [Sourcegraph search](https://sourcegraph.com/search?q=context%3Aglobal%20lang%3Arust%20.clone%28%29.len%28%29%20-repo%3Amochilang%20archived%3Ayes%20count%3A2000). Selection favored inspectable local types and varied controls. Generated examples and duplicate copies were excluded. The cached Cargo registry produced no direct candidates.

Each signed line number records a source review made before running Nyx. A positive indicates a clone of an owned standard `String` or `Vec` of primitives or strings used only for length, including cases visible through a field, macro or initializer. Negative labels include the [Stage 1](../qualify.py) exclusions for references, shared ownership and unsupported element types. Some of those clones can still be expensive. The scorer inventories every literal `.clone().len()` occurrence in each selected file, checks line and byte column, and counts duplicate or unexpected automatic reports against precision.

This is a targeted sample. Related call sites in a project are correlated. The figures describe the selected calls only, with no estimate of project-wide recall, prevalence or runtime benefit. No third-party project was built or executed.

The [release replay](../release/rust.json) produced zero automatic findings and all 12 expected full-review sites exactly once. The source at line 45 of `Kuzirashi/sign-server` exposed a recursive import expansion in the first replay. A [regression test](../../../tests/performance_memory_copy.rs) covers both that import shape and a local trait with the same name as its module.

## Replay

Use Python 3.13 from the repository root to download the reviewed source bytes and check a full-only build offline.

```sh
python3 -IB research/performance-analysis/field/rust.py --fetch
python3 -IB research/performance-analysis/field/rust.py --binary target/release/nyx --full-only
```

The [driver](rust.py) verifies each file's SHA-256 after removing the dataset's optional metadata line. The cache defaults to `target/field-rust-cache`. A changed row or file fails verification. Each file is scanned separately as `case.rs` in a fresh project with `--mode ast --index off --all --no-verify`, once by default and once with `--performance`. The full-only check requires zero automatic reports and every previously reported full site exactly once.

The saved JSON records the debug binary and manifest digests from before demotion. For a future candidate binary, replace `--full-only` with `--check` to enforce the automatic sample and precision thresholds and full-review coverage. The original candidate failed that check. Use a fresh held-out sample for a new promotion decision.
