# Stage 1 · Automatic performance checks

This page records the original two candidates. The [Python](field/python.md) and [Rust](field/rust.md) release reviews qualified only the direct Python sleep check for automatic mode. Rust clones remain available with `--performance`.

Nyx reports high-confidence source suggestions by default. [Full review](../../docs/features/advisory-scans.md#application-performance) keeps the existing reporting and CI behavior, including saved Cargo evidence. Use `--no-performance` for one scan or set `performance = false` under `[advisory]` to turn off performance review.

## What changed from Stage 0

| Case | Result on the [mixed fixture](../../tests/fixtures/performance_review) |
|---|---|
| Default | Two suggestions, zero ordinary findings, exit 0 with `--fail-on LOW` |
| `--no-performance` | Zero suggestions and zero ordinary findings |
| `--all` | Both suggestions and the unrelated Rust `unwrap()` |
| `--performance` | Direct sleep, clone and saved Cargo comparison as regular findings, exit 1 with `--fail-on LOW` |
| `--performance --all` | Both sleeps, clone, Cargo comparison and `unwrap()`, each once |
| `--profile ci` | No LOW results |

The [dashboard test](../../tests/performance_health.rs) scores 20 direct sleeps at 100/A in automatic mode, 99/A in full review and 100/A with checks off. The automatic queue has a separate count, filter and history. Older scans retain their stored findings. Historical scans with no mode metadata have no inferred mode.

The [catalog](../../src/advisory/mod.rs) assigns each rule a review domain and distinguishes automatic from full-only eligibility. Evidence still has to qualify at the call site. Both modes share rule IDs, locations and stable hashes. The direct sleep message now recommends an async delay. Automatic suggestions skip exposure ranking, ordinary LOW limits, dynamic verification, baselines and gates. See [output fields](../../docs/output.md#automatic-performance-suggestions).

**Triage in Stage 1** — The original fingerprints could group several occurrences of a rule in one file. [Stage 2](FUNCTION_FACTS.md) adds function and site identity while honoring existing decisions.

## Qualification

[Labelled scenarios](qualify.py) span eight synthetic projects, with 65 positive Python sites and 65 positive Rust sites. The 32 Python and 33 Rust negative sites include deliberate exclusions from automatic coverage. The source and expected results were fixed before the first scoring run. The driver strips labels before scanning, checks file, line and rule ID, and counts duplicate reports against precision.

| Rule | Correct / automatic | Precision | Correct / labelled positive | Recall |
|---|---:|---:|---:|---:|
| Python blocking sleep | 58 / 58 | 100% | 58 / 65 | 89.2% |
| Rust buffer clone | 56 / 56 | 100% | 56 / 65 | 86.2% |

The first debug run found 51 Python cases. Restricting mock handling to its lexical scope recovered seven calls in the same module. The remaining misses were in async generators. Rust missed six calls in macro arguments, two in closures and one in a match guard. Full review reported all automatic sites once. Its broader rules intentionally report some automatic exclusions.

The [release results](automatic/qualification.json) reproduce the revised debug run on the initial sample. These are synthetic regression results. The held-out real-project precision and overhead checks in the [implementation plan](IMPLEMENTATION.md) remain open. No application speedup was measured.

## Scanner cost

The release build ran the [Stage 0 workload](BASELINE.md#scanner-cost) on macOS arm64 in 64 rounds. Each round covered all three modes and four index states. The 768 timed scans include startup and JSON output. Automatic mode emitted 64 suggestions, or 63 after the edit. Full review reached the 20-result LOW cap. The reports from all three batches agreed. The [normalized output](automatic/reports.json) with performance disabled matched the original default. Only the direct sleep message changed in full review.

| Scenario | Off | Automatic | Full | Paired time change | Paired peak RSS change |
|---|---:|---:|---:|---:|---:|
| Unindexed | 210.75 ms | 212.91 ms | 212.93 ms | 🔴 +1.10% | 🔴 +0.97% |
| Empty index | 275.99 ms | 279.25 ms | 277.58 ms | 🔴 +0.88% | 🔴 +0.40% |
| Warm, unchanged | 48.47 ms | 49.18 ms | 48.30 ms | 🔴 +2.33% | 🔴 +0.79% |
| Warm, one edit | 144.82 ms | 145.25 ms | 145.21 ms | 🔴 +0.61% | 🔴 +0.70% |

Times are medians per mode. Changes are the median of each round's automatic measurement divided by its disabled measurement, minus one. The [comparison script](compare.py) also reports memory and index sizes. Paired index growth was 🔴 +0.25% in all three indexed scenarios.

**Timing variability** — Machine speed varied substantially during the [first 16 rounds](automatic/samples.csv), [second 16 rounds](automatic/repeat/samples.csv) and [final 32 rounds](automatic/extended/samples.csv). In the second batch, the unindexed disabled time ranged from 96 to 266 ms. Comparing separate medians in that batch alone gave 🔴 +5.97% unindexed and 🔴 +5.03% after an edit. The corresponding within-round medians were 🔴 +0.59% and 🔴 +0.42%. Across all rounds, both calculations stayed below the proposed 5% threshold on this workload.

Disabled times across all rounds were 🔴 17.6–21.1% higher than the earlier Stage 0 medians. That comparison spans separate sessions and binaries. The disabled unindexed median alone varied from 102.97 to 245.01 ms between batches with the same binary. A controlled, interleaved comparison of both revisions is still needed to assess disabled-path regression. Keep an identical copy of each binary before rebuilding for that comparison.

## Validation

The default build passed 275 focused unit tests and 43 integration tests. The static-only build passed 266 and 42. The [CLI tests](../../tests/performance_cli.rs) exercise the four analysis modes, index creation and reuse, prebuilt indexes, edits, profiles, CLI precedence, both output formats, inline suppression, triage, baseline writes and exit codes. They require a cache hit and zero verification mismatches in all three performance modes on unchanged and edited scans. Dashboard lint, build and 240 frontend tests passed.

Run these commands from the repository root. Repeat the two test commands with `--no-default-features` before the first target selector for the static build.

```sh
cargo test --locked --lib -- advisory::application:: advisory::rust_ advisory::cargo_ utils::config:: commands::config:: database::index::tests::scans:: server::health:: server::app::tests::automatic_performance server::app::tests::dashboard_scans_inherit server::models:: server::routes::overview:: server::routes::scans:: server::routes::findings:: fmt::tests:: output::json:: output::sarif:: baseline::tests:: --quiet
cargo test --locked --test performance_cli --test performance_health --test advisory_scan --test advisory_http_repetition --test cli_admin_output -- --quiet
cargo build --locked --release --bin nyx
python3 -B research/performance-analysis/qualify.py --check --binary target/release/nyx
for run in first repeat extended; do
    samples=16
    if [ "$run" = extended ]; then samples=32; fi
    python3 -B research/performance-analysis/measure.py --binary target/release/nyx \
        --samples "$samples" --output "target/automatic-review/$run"
done
python3 -B research/performance-analysis/compare.py target/automatic-review/{first,repeat,extended}
```
