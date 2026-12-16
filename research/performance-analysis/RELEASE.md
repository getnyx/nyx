# Stage 7 · Function performance release review

## What runs by default

A normal scan can flag a direct, resolved `time.sleep` with a positive literal delay in a Python coroutine. It suggests an async timer. Suggestions have a separate [console, JSON and SARIF channel](../../docs/output.md#automatic-performance-suggestions) and [dashboard queue](../../docs/serve.md#performance-checks). They respect filters and triage, leave the existing LOW budgets available and do not change exit thresholds, baselines or dashboard health.

| Command | What to expect |
| --- | --- |
| `nyx scan .` | Automatic review unless the project explicitly selects another mode |
| `nyx scan . --performance --all` | Full source review with all visible sites, saved Cargo evidence and sampled CPU rankings |
| `nyx scan . --no-performance` | Performance checks and imports disabled for this scan |

Existing `[advisory]` settings keep their meaning. `performance = true` selects full review, which can still fail `--fail-on LOW`. `false` selects off. Remove the key or use `"auto"` to adopt the new default. `--all-domains` includes full review. Use `--database` for database reads in loops. See the [configuration reference](../../docs/configuration.md#advisory-scans) and [rule coverage by language](../../docs/features/advisory-scans.md#full-review).

## Promotion decision

| Candidate | Correct / reported | Recall on labelled sites | Projects reporting | Decision |
| --- | ---: | ---: | ---: | --- |
| [Python blocking sleep](field/python.md) | 69 / 69 | 69 / 71 (97.2%) | 32 | Automatic |
| [Rust buffer clone for length](field/rust.md) | 11 / 11 | 11 / 25 (44%) | 4 | Full review only |

The [criteria](IMPLEMENTATION.md#7--validate-promote-and-document) require at least 50 reviewed reports per rule and language, from several projects, with at least 95% precision. Both cohorts are targeted samples of public source. They do not measure how often a project will benefit from a change. Related calls and packages can be correlated. For Python, 40 of the 69 reports came from application or library code. Both missed sites were in async generators. For Rust, eight reports came from a single file. Preserving the existing Rust rule ID keeps saved decisions available in full review.

The Python check skips uncertain bindings and can miss dynamically replaced imports. Explicit aliases, pattern captures, common mock scopes and definite exits have regression cases. Runtime mutations through reflection can evade source-only checks. Rust method resolution handles visible, same-file trait imports and re-exports up to 16 alias hops. Indirect Rust module paths need simple parent declarations. Redirected, inline or ambiguous modules can prevent a trace. See the individual language pages linked from the [implementation record](IMPLEMENTATION.md) for more limits.

## Following a finding

Full review can show how a loop reaches a helper, how much work the source permits, and a change to try. The CLI prints intermediate calls. JSON and SARIF retain structured traces and recursive branches. The dashboard links each source site and the function’s sampled CPU time by workload. A rank or timing change leaves the finding ID intact. Suppressed findings cannot displace visible CPU links. A historical finding opens in the scan that produced the measurement.

In the [fixed-work Python example](CPU_PROFILES.md#observed-result), converting a repeated list search to a set lookup preserved output order, duplicates and values. Mean sampled CPU across three runs fell from 949.088 ms to 315.107 ms (🟢 −66.80%). The change includes building the set. This result concerns a particular application workload. A static bound alone supplies no elapsed time, and function totals cannot attribute all CPU time to a single expression.

## Adversarial review

| Reproduction | Regression coverage |
| --- | --- |
| A pattern, alias, mock or early exit invalidates a sleep call | [Python binding tests](../../src/advisory/application.rs) |
| A local trait consumes a Rust value in a method named `clone` | [Rust receiver tests](../../src/advisory/rust_memory.rs) |
| Same-arity Java overloads share a decision or a Rust import reaches an unused file | [Java identities](../../tests/performance_java_project.rs) and [Rust module edits](../../tests/performance_rust_resolution.rs) |
| A Python receiver changes or a nested assignment memoizes recursion | [Method traces](../../tests/performance_project_cli.rs) and [recursion](../../tests/performance_recursion.rs) |
| Showing a suppressed site hides an active LOW result from CI | [CLI gate tests](../../tests/performance_cli.rs) |
| Duplicate source, changed ranks or hidden candidates misdirect CPU links | [CPU tests](../../tests/performance_cpu.rs) |
| A write fails after saving issues or a new file disappears during a retry | [Transaction tests](../../src/database/index/tests/files.rs) and [incremental recovery](../../tests/incremental_pass2_tests.rs) |
| A previous scan’s decision disappears on export after switching modes | [Dashboard history tests](../../src/server/app.rs) |

Independent reviewers approved automatic checks, project resolution, CLI and dashboard behavior. A separate index review covered interruptions while saving findings, cache units and file stamps. The revised scan reads file metadata before taking the SQLite writer lock. It commits each scan’s refreshed issue lists, file stamps and pass-two units together. An interrupted first pass keeps a temporary empty hash so a deleted file’s definitions can be removed during recovery. The final Rust review included 97 cases in AST and full analysis. It covered by-value receivers, local aliases and a regression in `sign-server` where `use anyhow::{anyhow, Result}` caused the resolver to expand an import into itself. The [new regression](../../tests/performance_memory_copy.rs) also checks a same-named local trait that does consume its receiver.

## Regression checks

| Build | Selected library tests | Integration tests across 59 targets | Qualification and example reports |
| --- | ---: | ---: | ---: |
| Default | 645 | 418 | 22 |
| Static-only | 641 | 417 | 22 |

All selected tests passed. The final transaction change also passed 238 focused checks in the default build and 237 in the static-only build, including 41 index parity cases per build. These counts overlap the earlier checks. `cli_admin_output` has one additional feature-gated test on the default build. After the last Rust fix both builds passed a further 33 targeted tests each and reproduced the memory and automatic qualification reports. The dashboard passed 250 tests, a production build, formatting and lint checks. The evidence panels were checked at desktop and 375-pixel widths. Static-only Clippy retained the [existing large-enum warning](../../src/commands/incremental.rs#L70). The checks ran on macOS arm64.

Excluding the binary digest, both builds agreed on all 22 reports. Twenty-one matched the previous stage. In the remaining synthetic sample the Rust rule moved to full review with 60 full sites unchanged. Automatic Python results stayed unchanged. Full review dropped the false positive inside `with patch("time.sleep", simulator)` at `sensor/recorder.py:56`.

The [mode reports](release/reports.json) use the [original fixture](../../tests/fixtures/performance_review) with `--fail-on LOW`. Off matches the [historical default](baseline/reports.json). Automatic adds one separate Python suggestion and still exits 0. Full retains the original three visible rule locations under the usual LOW budget and exits 1. The [CLI tests](../../tests/performance_cli.rs) check uncapped results, suppression, identity, severity, confidence and explicit overrides.

## Open source projects

The [replay](field/projects.py) uses [pinned Git revisions](field/projects.json) and two [pinned Python distributions](field/python-sources.csv). It reads regular source files, with no project builds, dependency installation or dynamic verification. Some large repositories use the selected directories below. Each project gets an isolated home and a temporary source tree. Database checks are outside this sample.

In each mode the runner compares the entire normalized JSON report between unindexed, rebuilt, warm and verified warm scans. It checks ordinary results against off, looks for duplicate site identities and requires every automatic site in full review. Both warm scans must reuse indexed work. The verification run independently recomputes reused results. The [results](release/projects.json) retain source digests, counts and cache statistics. Source files and pass-two units need not correspond one to one.

| Project | Included source | Files | Units reused per mode | Auto | Full |
| --- | --- | ---: | ---: | ---: | ---: |
| pallets/flask | All source | 83 | 81 | 0 | 1 |
| expressjs/express | All source | 141 | 140 | 0 | 0 |
| gin-gonic/gin | All source | 99 | 91 | 0 | 0 |
| django/django | `tests/asgi` | 3 | 3 | 0 | 0 |
| BurntSushi/ripgrep | All source | 101 | 97 | 0 | 0 |
| tokio-rs/axum | All source | 296 | 296 | 0 | 0 |
| outline/outline | `shared` | 295 | 295 | 0 | 0 |
| openmrs/openmrs-core | `api/src/main/java/org/openmrs/util` | 70 | 70 | 0 | 0 |
| redmine/redmine | `app/models` | 91 | 88 | 0 | 0 |
| joomla/joomla-cms | `libraries/src/Form` | 119 | 118 | 0 | 0 |
| curl/curl | `lib/curlx` | 38 | 38 | 0 | 0 |
| bitcoin/bitcoin | `src/util` | 79 | 79 | 0 | 0 |
| TikTokApi 6.5.2 | All source | 43 | 43 | 0 | 5 |
| arduino-mcp 0.1.2 | All source | 8 | 8 | 3 | 3 |
| **Total** | | **1,466** | **1,447** | **3** | **9** |

All three passes through the 14 projects, including the final index revision, produced the same counts, source digests, rule breakdown and reuse totals. All 168 scans per pass met the report checks with zero verification mismatches. Three automatic reports in `arduino-mcp` point to direct sleeps in `serial_monitor`. Full review retained all three and identified six other review sites or causes.

- Flask’s `_split_blueprint_path` uses an unbounded function cache. The set of blueprint names may be small and fixed in a running application. Check key growth before changing it.
- TikTokApi uses a computed sleep and two synchronous HTTP requests in async code. Both calls also omit timeouts. Blocking the event loop and having no timeout are separate findings at the same location.
- The Django ASGI tests include a sleep inside a synchronous view decorated with `sync_to_async`. Nesting that definition inside an async test did not trigger a blocking-sleep warning.

The package scans overlap with the Python qualification sample. Do not add them to the precision denominator. No findings in a scope means no supported pattern was reported. No application latency or throughput was measured in this exercise.

To reproduce the replay, make the [listed revisions](field/projects.json) available in local Git directories named after the manifest keys and populate the [Python source cache](field/python.md#reproduce).

```sh
python3 -IB research/performance-analysis/field/projects.py \
  --binary target/release/nyx --repos "$REPOS" --output target/field-replay
```

## Scanner overhead

**All 24 scenarios met the 5% automatic-mode targets.** Across 2,592 timed commands, the largest median within-round increases were 🔴 +3.54% time on a cold Rust scan and 🔴 +3.18% peak resident memory on a Python index build. The largest disk increase was 🔴 +7.21% on a Rust index build. Median index sizes were 1,222 KiB off and 1,308 KiB automatic. Rust still stores shared function facts for indexed analysis even though its buffer-copy check requires full review.

The [first measurement](release/pre-optimization/summary.json) used [two batches of 12 rounds](release/pre-optimization/samples.csv). The prebuilt Python scan exceeded the time target at 🔴 +6.16%. The scan rewrote issue lists in separate transactions. After grouping those writes with the unit cache and reusing statements, the same scenario measured 🔴 +1.08% in 24 new rounds. The first measurement is excluded from the release totals.

The mixed warm scan varied from 🟢 −15.4% to 🔴 +23.3% time in the first 24 rounds of the final build. Its median was 🔴 +5.12%. We repeated all six mixed scenarios for 48 more rounds using the same binaries and source digests. The additional warm scans measured 🔴 +2.47% and the combined 72 rounds measured 🔴 +2.65%. All 72 rounds count in each mixed row. Other workloads have 24 rounds each.

The [benchmark](release_cost.py) runs the [six CI scenarios](../../.github/scripts/performance_scans.py) on the [CI Express revision](../../.github/workflows/performance.yml#L177-L179) (`6340c1eaaedc0ddcae8be8df2cdb1d2e961cbf2f`), Python and Rust loop fixtures, and the original mixed fixture. Synthetic workloads use 32 copies per language. Each round measures off, automatic and a disabled reference in a balanced order. There are four Rayon workers, separate homes and indexes, no dynamic verification and no competing test or build jobs. Index builds use a project setting to select off. Subsequent scans use the CLI switch. The harness checks normalized output, expected sites, cache reuse and the hash of the edited file.

Use a clean Express checkout at that revision. Set `STAGE2_BINARY` to a copy of the executable matching the [Stage 2 digest](function-facts/original/summary.json) if available. For a new automatic versus off comparison, omit `--reference-off "$STAGE2_BINARY"` in both commands.

```sh
python3 -B research/performance-analysis/release_cost.py \
  --binary target/release/nyx --reference-off "$STAGE2_BINARY" \
  --corpus "$REPOS/express" --samples 24 --workloads python rust original express --output target/scan-costs
python3 -B research/performance-analysis/release_cost.py \
  --binary target/release/nyx --reference-off "$STAGE2_BINARY" \
  --samples 48 --workloads original --output target/scan-costs-repeat
```

The [sample data](release/samples.csv) numbers the extra mixed rounds 25–72. To pool the two runs, offset the repeat sample numbers by 24 and pass the concatenated rows for each workload to `summarize` in the benchmark script, reading each measurement as an integer. The [summary](release/summary.json) includes binary and input digests. Each percentage is the median of within-round changes. It can differ in sign from the change between the two displayed medians. Small differences can reflect run-to-run variation. RSS is the peak resident memory reported for the individual command by `wait4`. Index size includes SQLite sidecars remaining after the command.

| Workload | Scenario | Off ms | Auto ms | Time | Off MiB | Auto MiB | Peak RSS | Index bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Express | Unindexed | 2529.98 | 2528.66 | 🟢 −0.83% | 308.82 | 309.52 | 🔴 +0.47% | — |
| Express | Cold | 3146.77 | 3149.54 | 🟢 −0.43% | 285.49 | 284.28 | 🟢 −0.25% | 🟢 −0.02% |
| Express | Warm | 200.91 | 203.76 | 🔴 +1.51% | 170.46 | 170.47 | 🟢 −0.01% | 🟢 −0.02% |
| Express | One edit | 282.48 | 283.68 | 🟢 −0.78% | 180.03 | 179.69 | 🟢 −0.31% | 🟢 −0.02% |
| Express | Build | 1910.00 | 1882.54 | 🔴 +2.34% | 163.95 | 165.34 | 🔴 +1.53% | 🟢 −0.02% |
| Express | Prebuilt | 1837.08 | 1869.13 | 🔴 +2.38% | 277.70 | 278.05 | 🟢 −0.08% | 🟢 −0.03% |
| Python | Unindexed | 101.68 | 105.61 | 🔴 +1.76% | 37.58 | 38.59 | 🔴 +1.95% | — |
| Python | Cold | 160.07 | 164.20 | 🔴 +2.43% | 43.85 | 45.02 | 🔴 +3.00% | 🔴 +4.02% |
| Python | Warm | 31.62 | 31.19 | 🔴 +0.92% | 22.23 | 22.61 | 🔴 +2.00% | 🔴 +4.02% |
| Python | One edit | 93.68 | 93.86 | 🔴 +0.43% | 29.28 | 30.02 | 🔴 +2.73% | 🔴 +3.90% |
| Python | Build | 150.68 | 150.15 | 🟢 −3.60% | 36.12 | 37.16 | 🔴 +3.18% | 🔴 +4.89% |
| Python | Prebuilt | 113.75 | 114.14 | 🔴 +1.08% | 41.69 | 41.30 | 🔴 +1.05% | 🔴 +4.46% |
| Rust | Unindexed | 87.09 | 91.44 | 🔴 +2.58% | 42.52 | 42.35 | 🟢 −0.28% | — |
| Rust | Cold | 143.64 | 143.53 | 🔴 +3.54% | 46.27 | 47.11 | 🔴 +1.26% | 🔴 +6.18% |
| Rust | Warm | 31.11 | 30.50 | 🟢 −1.48% | 18.58 | 18.95 | 🔴 +1.43% | 🔴 +6.18% |
| Rust | One edit | 73.85 | 75.39 | 🔴 +1.03% | 27.79 | 28.44 | 🔴 +2.44% | 🔴 +6.19% |
| Rust | Build | 114.51 | 120.14 | 🔴 +3.11% | 41.47 | 41.28 | 🔴 +1.89% | 🔴 +7.21% |
| Rust | Prebuilt | 92.86 | 92.12 | 🟢 −0.28% | 45.17 | 45.64 | 🔴 +0.14% | 🔴 +6.49% |
| Mixed | Unindexed | 143.61 | 145.92 | 🔴 +1.25% | 42.05 | 42.76 | 🔴 +1.74% | — |
| Mixed | Cold | 227.68 | 229.80 | 🔴 +0.01% | 46.83 | 47.77 | 🔴 +1.88% | 🔴 +2.73% |
| Mixed | Warm | 35.93 | 37.35 | 🔴 +2.65% | 21.96 | 22.26 | 🔴 +1.45% | 🔴 +2.73% |
| Mixed | One edit | 101.40 | 102.56 | 🔴 +2.10% | 28.42 | 29.06 | 🔴 +2.15% | 🔴 +2.74% |
| Mixed | Build | 153.60 | 158.54 | 🔴 +1.43% | 39.05 | 39.79 | 🔴 +1.80% | 🔴 +4.31% |
| Mixed | Prebuilt | 162.76 | 163.27 | 🔴 +0.50% | 45.38 | 45.91 | 🔴 +0.99% | 🔴 +2.99% |

### Disabled path

The original Stage 0 executable was unavailable for paired measurements. The paired reference is the retained Stage 2 build with `--no-performance`. Both binaries ran in each round. This comparison measures changes since Stage 2 with checks disabled.

| Workload | Scenario | Stage 2 ms | Current ms | Time | Stage 2 MiB | Current MiB | Peak RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Express | Unindexed | 2558.77 | 2529.98 | 🟢 −0.01% | 309.77 | 308.82 | 🟢 −0.29% |
| Express | Cold | 3200.54 | 3146.77 | 🟢 −0.85% | 281.78 | 285.49 | 🔴 +0.98% |
| Express | Warm | 203.68 | 200.91 | 🟢 −1.07% | 172.09 | 170.46 | 🟢 −1.09% |
| Express | One edit | 286.61 | 282.48 | 🔴 +1.00% | 181.27 | 180.03 | 🟢 −0.72% |
| Express | Build | 1888.78 | 1910.00 | 🟢 −5.01% | 160.52 | 163.95 | 🔴 +1.06% |
| Express | Prebuilt | 1893.06 | 1837.08 | 🟢 −1.69% | 276.59 | 277.70 | 🔴 +0.35% |
| Python | Unindexed | 102.46 | 101.68 | 🔴 +0.42% | 37.88 | 37.58 | 🔴 +0.95% |
| Python | Cold | 170.70 | 160.07 | 🟢 −3.87% | 42.42 | 43.85 | 🔴 +1.34% |
| Python | Warm | 30.71 | 31.62 | 🔴 +0.93% | 21.84 | 22.23 | 🔴 +1.68% |
| Python | One edit | 94.59 | 93.68 | 🟢 −1.41% | 28.70 | 29.28 | 🔴 +1.85% |
| Python | Build | 143.49 | 150.68 | 🔴 +0.30% | 35.45 | 36.12 | 🔴 +0.57% |
| Python | Prebuilt | 114.45 | 113.75 | 🟢 −2.77% | 40.16 | 41.69 | 🔴 +2.82% |
| Rust | Unindexed | 89.37 | 87.09 | 🔴 +0.04% | 42.08 | 42.52 | 🔴 +0.15% |
| Rust | Cold | 143.56 | 143.64 | 🟢 −1.72% | 45.75 | 46.27 | 🔴 +0.96% |
| Rust | Warm | 29.93 | 31.11 | 🔴 +2.05% | 18.40 | 18.58 | 🔴 +1.11% |
| Rust | One edit | 74.83 | 73.85 | 🔴 +0.41% | 27.27 | 27.79 | 🔴 +1.72% |
| Rust | Build | 115.61 | 114.51 | 🟢 −1.50% | 41.16 | 41.47 | 🔴 +0.76% |
| Rust | Prebuilt | 96.15 | 92.86 | 🟢 −4.09% | 44.58 | 45.17 | 🔴 +1.29% |
| Mixed | Unindexed | 143.85 | 143.61 | 🟢 −0.08% | 41.52 | 42.05 | 🔴 +1.06% |
| Mixed | Cold | 228.93 | 227.68 | 🟢 −0.39% | 46.31 | 46.83 | 🔴 +1.23% |
| Mixed | Warm | 36.01 | 35.93 | 🔴 +0.87% | 21.65 | 21.96 | 🔴 +1.37% |
| Mixed | One edit | 101.84 | 101.40 | 🟢 −0.48% | 27.97 | 28.42 | 🔴 +1.67% |
| Mixed | Build | 156.34 | 153.60 | 🔴 +0.12% | 38.53 | 39.05 | 🔴 +1.56% |
| Mixed | Prebuilt | 165.95 | 162.76 | 🟢 −2.33% | 45.04 | 45.38 | 🔴 +0.43% |

### Historical comparison

The [original measurements](baseline/summary.json) and [current disabled run](release/quiet/summary.json) used the same [quiet harness](measure.py), mixed fixture and ten samples per mode. The runs happened at different times. These medians show the scale of the difference without isolating a cause. [Current samples](release/quiet/samples.csv) include automatic and full review.

| Mixed scenario | Stage 0 ms | Current ms | Stage 0 MiB | Current MiB |
| --- | ---: | ---: | ---: | ---: |
| Unindexed | 176.89 | 146.37 | 36.16 | 42.18 |
| Cold | 227.98 | 218.73 | 41.30 | 47.04 |
| Warm | 41.22 | 36.81 | 21.48 | 21.92 |
| One edit | 122.38 | 100.19 | 27.93 | 28.42 |

The disabled build used 🔴 6.02 MiB more peak memory unindexed and 🔴 5.74 MiB more on a cold scan than the historical default. Startup, workload and machine state can affect these measurements. For context, the same Stage 2 reference binary also recorded different peak memory in the [earlier quiet run](function-facts/original/summary.json) and this paired run. The largest paired increase in disabled peak memory across all scenarios was 🔴 +2.82% versus Stage 2.

```sh
python3 -B research/performance-analysis/measure.py \
  --binary target/release/nyx --workload original --samples 10 --output target/quiet-costs
```
