# Stage 6 · Measured CPU profiles

Use [full review](../../docs/features/advisory-scans.md#measured-cpu-profiles) to rank functions from a fixed workload. A function can appear without a rule match. A rule can appear without a sample. Measurements leave finding identity, severity, suppressions, triage, health, baseline comparisons and CI gates unchanged.

## Capture and replay

Run [`nyx cpu-profile`](../../docs/cli.md#nyx-cpu-profile) while the sources that produced the capture are still present. Save the printed manifest as `*.nyx-cpu.json` inside the scan root. The command reads existing local files. The operator provides the CPU measurement, identifies the exact workload and confirms the build corresponds to those sources. A time unit alone cannot distinguish CPU from elapsed time. Never rebind an old capture to a newer checkout.

Nyx accepts a subset of the [Speedscope file format](https://github.com/jlfwong/speedscope/blob/main/src/lib/file-format-spec.ts) with the [standard schema identifier](https://www.speedscope.app/file-format-schema.json). Each `*.speedscope.json` must contain one named sampled profile, a finite increasing range, a shared frame table, root-first stacks and one positive time weight per stack. Accepted units are seconds, milliseconds, microseconds and nanoseconds. Each weight rounds to the nearest nanosecond. Values that round to zero, invalid frame references and evented profiles are rejected. Totals come from weights. An empty stack contributes to unattributed CPU.

| Manifest field | Version 1 |
|---|---|
| `version`, `metric` | `1` and `cpu_time` |
| `workload`, `environment` | Fixed work and comparable settings. Environment is required on both sides of a comparison. |
| `sources` | Sorted map of project-relative supported source paths to lowercase BLAKE3 digests of their bytes |
| `profile`, `profile_blake3` | Relative capture path and BLAKE3 digest |
| `repeats` | Optional array of additional path and digest pairs using the same two field names |
| `before` | Optional embedded prior manifest without history. Its capture files must remain available. |

Use a plain `before.json` to store the earlier manifest without importing a second ranking. Keep the same scan root and file selection across capture and scan. All paths must be visible to the project walker. Manifest paths use UTF-8 and forward slashes. Symlink aliases, traversal and paths outside the project are excluded. The inventory covers scanned source extensions for the ten supported languages. It cannot establish equivalence of external dependencies, compiler flags, data or generated code outside that inventory.

On each scan the importer checks the complete source inventory and current capture bytes against both the manifest and the scan's input digests. A new, removed or edited source invalidates the current capture, as does a changed profile. An invalid earlier capture removes only the comparison. A dashboard detail record represents the scan at the time it ran. It stores [aggregates](../../docs/output.md#sampled-cpu), including bounded paths and source locations, without raw samples or arbitrary frame labels.

## Attribution

1. Pass 1 retains definition byte spans for full review, including trivial functions. The index invalidates a changed file’s previous stamp in the transaction replacing its definitions. A scan interrupted before pass 2 can then recover even if the file reverts to its original contents.
2. Resolve a frame against the exact root-relative path or an absolute path under that root. Require a one-based line inside the definition and a matching symbol. Accept the bare function name or a known container-qualified name with `::` or `.`. A one-based byte column can disambiguate adjacent definitions. Unknown source paths, synthetic names, ambiguous candidates and invalid positions stay unresolved. Minified, inlined or mangled names require symbolization upstream. JavaScript and TypeScript definitions sharing lines with dynamic method names or unsupported class field closures are conservatively excluded.
3. Pool weights across runs. Charge exclusive time only to the actual leaf. Keep an unknown leaf’s full weight in the denominator and in unattributed time. Count used frame-table entries that were missing or ambiguous once per capture. For recursion, credit each distinct function once per stack for inclusive time and retain the deepest occurrence’s context. An unknown intermediate frame breaks the path.
4. Order functions by exclusive time, then inclusive time, path, line, column and symbol. Keep 64 functions, three contexts of up to six locations per function, and up to 64 related sites. Apply the link limit after filters and suppressions. Each visible `sites` entry identifies a file, finding ID, rule and scan-local index. Saved dashboard details use that snapshot and show the workload’s function totals on the linked finding. Unknown or suppressed sites cannot create findings from a measurement.

Comparisons require distinct captures and identical nonempty workload and environment labels. Use arithmetic mean sampled CPU per run on each side. Report `100 × (after − before) / before`, rounded to four decimal places, and mean times rounded to nanoseconds. Repeated runs show observed minimum and maximum values. Single-run comparisons explicitly leave variation unknown. A range does not establish statistical significance. Measured decreases appear in green and increases in red. No sample counts are interpreted as invocation counts.

## Import bounds

| Scope | Maximum |
|---|---|
| Scan | 8 manifests, 16,384 source files, 256 MiB of importer reads, 262,144 definitions and 8 million source newlines in files with definitions |
| File | 2 MiB per manifest, 16 MiB per capture or source, subject to the scanner’s file-size setting |
| Per capture | 32,768 frames, 200,000 samples, 128 frames per stack and 2 million frame indices |
| Per side of a comparison | 12 runs, 500,000 samples, 4 million indices and 2⁵³ − 1 ns total |
| Current workload | 131,072 distinct function and call-path combinations |

## Fixed-work measurement

```bash
python3 -B research/performance-analysis/cpu_example.py --binary target/debug/nyx
```

The [example](cpu_example.py) uses a POSIX process CPU timer to sample a single Python thread. It checks row order, duplicates and values, then processes 6,000 batches of 4,000 integers per run against ten keys. The first implementation searches a list for each row. The second builds a set once per batch. It alternates the order of each pair over three runs per version in one process. The workload uses hashable integers. A set has different constraints and memory costs for other inputs.

Sampling includes profiler overhead. Python can defer signal delivery to a bytecode boundary. The last partial interval has no sampled stack and is excluded from the ranking and comparison. The example returns full process CPU separately. The result describes this workload on this machine.


### Observed result

Darwin arm64, CPython 3.13.5, requested CPU sampling interval of 1 ms. The table uses the repeat after the test and compiler jobs finished.

| Lookup | Sampled CPU per run | Mean | Samples | Mean change |
|---|---|---:|---:|---:|
| List | 952.409, 950.155, 944.699 ms | 949.088 ms | 612 | — |
| Set | 315.793, 318.655, 310.873 ms | 315.107 ms | 201 | 🟢 −66.80% |

Nyx ranked `missing` first in both versions and linked `perf.python.repeated_linear_search` only to the list implementation. The caller `batch` accounted for the remaining exclusive CPU time. Both captures had zero unattributed CPU. During an earlier run with other build jobs active, the same change measured 🟢 −65.89% (2,488.933 to 848.869 ms). Keep each comparison within its own environment.

## Standard library replay

```bash
python3 -B research/performance-analysis/cpu_difflib.py --binary target/debug/nyx
```

The [replay](cpu_difflib.py) profiles 75 calls to Python’s `difflib.SequenceMatcher.ratio()` with automatic junk detection disabled, scans a temporary copy of the installed module and sums the raw weights for leaves named `find_longest_match` independently. Each build used a separate capture on CPython 3.13.5. Differences between captures reflect sampling and scheduling.

| Nyx build | Samples | Top function | Exclusive CPU | Independent leaf total | Unattributed CPU |
|---|---:|---|---:|---:|---:|
| Static | 564 | `SequenceMatcher::find_longest_match` | 1308.000 ms | 1308.000 ms | 6.188 ms |
| Default | 260 | `SequenceMatcher::find_longest_match` | 1200.800 ms | 1200.800 ms | 45.871 ms |

Each capture produced identical reports with the index disabled, rebuilt and warm. The call path started at `ratio`, continued through `get_matching_blocks` and ended at `find_longest_match`. Adding one newline to the temporary source made the next warm result stale with an empty ranking.

## Regression coverage

[CLI fixtures](../../tests/performance_cpu.rs) check recursive weights, gaps, duplicate names, synthetic names, nested functions, computed properties, unknown files and invalid positions. They cover filtered results, warm source and profile edits, repeated captures, comparisons across time units, and malformed inputs. Database tests simulate interruption after changing or deleting definitions. Dashboard tests check persisted detail views, restart, tab visibility, stale reports and change colors.

| Build | Selected library tests | Integration tests across 58 targets | Existing qualification and example reports unchanged |
|---|---:|---:|---:|
| Static | 637 | 406 | 22 |
| Default | 639 | 407 | 22 |

All 248 frontend tests passed. Both builds reproduced the previous stage’s reports after excluding the binary digest. The static Clippy run retained the earlier large-enum warning on `GsOp`. Validation ran on macOS. Windows separator normalization was reviewed in source only.
