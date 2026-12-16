# Stage 0 · Performance review baseline

These results describe the opt-in scanner before automatic checks ship. Use the [implementation plan](IMPLEMENTATION.md) for the target behavior.

## Reporting contract

The [fixture](../../tests/fixtures/performance_review) contains one direct and one indirect blocking sleep, a redundant Rust buffer clone, an unrelated Rust `unwrap()` and a synthetic Cargo build comparison. The paired durations exercise report parsing. They are fictional build times.

| Scan | Reported findings | Exit with `--fail-on LOW` |
| --- | --- | --- |
| Default | None | 0 |
| `--performance` | Direct sleep, clone, Cargo comparison | 1 |

See the [captured JSON](baseline/reports.json). The temporary directory prefix and path-dependent hashes are removed from the capture. The [CLI regression test](../../tests/performance_cli.rs) compares the original hashes across scans of the same directory, checks the SARIF locations and Cargo details, and covers the following cases.

| Case | Observed behavior | Stage 1 requirement |
| --- | --- | --- |
| Default scan | No performance results | Show only qualified source advisories separately. Preserve the exit code, ordinary results and Action count. |
| Explicit `performance = true` or `false` | Full or off. CLI overrides expire after one scan. | Keep both meanings and use automatic checks when the setting is absent. |
| `--performance --all` | All five findings, including the indirect sleep | Keep the full set without duplicating automatic results. |
| `--all` alone | Only the unrelated `unwrap()` | Preserve its visibility. Never enable additional analyzers through an output flag. |
| `--performance --include-quality` | `unwrap()` takes the only LOW slot in the Rust file. Only the first sleep appears in Python. | Automatic advisories must have separate limits. Preserve explicit full-review limits. |
| `--performance --profile ci` | No LOW findings | Continue respecting the profile threshold. |
| Dashboard with 20 direct sleeps | Default 100/A, full 99/A, default again 100/A | Automatic advisories must leave the grade at 100/A. |

The [health regression](../../tests/performance_health.rs) runs the dashboard scoring function on actual indexed results, including unchanged rescans. [Advisory parity tests](../../tests/advisory_scan.rs) compare all serialized findings, retaining duplicate results, traces, labels and confidence. They normalize the order of findings across the two scan paths.

## Scanner cost

Medians from ten paired runs on macOS arm64 with the default release build and rustc 1.97.1. The source ID was `446199f5a759ea05`. The [summary](baseline/summary.json) records the binary digest. The [80 measurements](baseline/samples.csv) include the individual results for each mode and index state.

| Scan | Default time | Full time | Default peak RSS | Full peak RSS | Default index | Full index |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Unindexed | 176.89 ms | 179.89 ms | 36.16 MiB | 36.61 MiB | — | — |
| Empty index | 227.98 ms | 231.19 ms | 41.30 MiB | 44.48 MiB | 1,614 KiB | 1,628 KiB |
| Warm, unchanged | 41.22 ms | 43.00 ms | 21.48 MiB | 22.13 MiB | 1,614 KiB | 1,628 KiB |
| Warm, one file edited | 122.38 ms | 123.16 ms | 27.93 MiB | 28.80 MiB | 1,614 KiB | 1,628 KiB |

The largest observed overhead was 🔴 **+7.7% median peak RSS** for full review with an empty index. Watch this case when enabling individual rules. Wall-time ranges overlapped in every case. Full review reached the 20-result LOW limit on the scaled fixture. The default emitted zero results. These measurements compare different amounts of work on the same binary. The automatic mode will need its own comparison with the disabled path.

## Reproduce

Run from the repository root on macOS or Linux. Use a fresh output directory to retain the historical baseline.

```sh
cargo test --locked --test advisory_scan --test advisory_http_repetition --test performance_cli --test performance_health
cargo test --locked --no-default-features --test advisory_scan --test advisory_http_repetition --test performance_cli --test performance_health
cargo build --locked --release --bin nyx
python3 -B research/performance-analysis/measure.py --binary target/release/nyx --legacy --output target/performance-review
```

With `--legacy` and the original binary, the [runner](measure.py) alternates default and full review across ten pairs with isolated configuration and project directories. Each run uses 32 copies of each source file and one saved Cargo report. Scans use four Rayon threads, JSON output, normal reporting limits and `--no-verify`. Each mode starts without an index, creates a new index, rescans unchanged files, then removes both sleeps from one file. The runner checks the indexed file hash and compares all three indexed reports to the corresponding clean scans.

Wall time covers the CLI process through exit. Peak resident memory is per process from `wait4`. Index bytes include SQLite sidecars remaining after exit. This small workload includes process startup and output costs. Promotion decisions require the broader per-language and incremental workloads in the plan.
