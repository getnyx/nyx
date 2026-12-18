# Output Formats

Nyx supports three output formats, selected with `--format` or `output.default_format` in config.

## Automatic performance suggestions

The console lists automatic checks under **Performance** and counts active suggestions separately.
They leave dynamic verification, baselines, `--fail-on`, CI gates, and the dashboard grade unchanged.
The JSON and SARIF fields below are omitted when there are no suggestions.

| Format | Location |
|---|---|
| JSON | `performance_advisories` contains finding objects with category `Performance` |
| SARIF | `runs[0].properties.performanceAdvisories` contains the rule ID, message, location and properties for each suggestion |

For example, `nyx scan . --format json | jq '.performance_advisories // []'` selects the automatic suggestions.
GitHub Code Scanning and the Nyx Action continue to count ordinary SARIF results.
With [full performance review](features/advisory-scans.md#application-performance),
performance checks appear once in `findings` or SARIF `results` as LOW Quality findings.
They count toward the existing output limits and can trigger `--fail-on LOW`.

[Repeated work](features/advisory-scans.md#repeated-work-in-a-function) findings include
`evidence.performance` in JSON and `properties.performance` in SARIF.
For a local operation, SARIF links the loop in `relatedLocations` and uses the
operation as the primary location. For [work in a helper](features/advisory-scans.md#repeated-work-across-helpers),
the primary location is normally the call inside the loop. An existing
`perf.rust.redundant_buffer_clone` warning keeps its original clone site
when Nyx adds a caller trace. SARIF links both the loop
and the final operation in `relatedLocations` and records the path in `codeFlows`.
The console prints a **Call path** with file, line and column when there are intermediate calls.

| Field | Meaning |
|---|---|
| `function`, `operation`, `suggestion` | Enclosing function, description and a change to evaluate |
| `loop_span`, `operation_span` | One-based line and byte column, zero-based byte offsets with an exclusive end. `loop_span` is omitted for recursion and for blocking outside a loop |
| `recursion` | Optional `parameters`, `branches`, `paths` and `shared_arguments` for overlapping recursive calls |
| `async_pattern` | Optional `blocking` for synchronous work in async code, `sequential_await` for awaited reads, `sequential_read` for synchronous reads, `goroutine_launch` for Go, `task_submission` for Java or `thread_launch` for Ruby, C and C++ |
| `conditional` | The loop or operation is guarded in the modeled flow |
| `iteration_bound` | Upper bound for iterations of this loop, when known |
| `work_bound`, `work_unit` | Upper bound and unit for this operation within the loop, when known |
| `bound_kind` | Structural priority, from highest to lowest, `input_product`, `input`, `unknown`, `fixed` |
| `trace` | For helper calls, ordered frames from the caller to the operation. Each includes a scan-relative `path`, `function`, `span` and an optional call `ordinal` |

A bound such as `len(orders) × len(customers)` counts potential element visits.
For [JavaScript and TypeScript](features/advisory-scans.md#javascript-and-typescript),
the same bound uses `orders.length × customers.length`. For an eager
array callback, `loop_span` identifies the array method call and
`operation_span` identifies the work repeated by that callback.
These bounds describe structural work. Nyx omits unknown numerical bounds.
With a trace, read `loop_span` in the first frame’s file and `operation_span`
in the last frame’s file.

For [overlapping recursion](features/advisory-scans.md#overlapping-recursive-calls),
`operation_span` identifies the first recursive call. Each entry in
`recursion.branches` has a `span` and a list of `decrements` in parameter
order. Zero preserves an argument. The two `paths` use zero-based indices
into those branches. For steps of 1 and 2, `[[0, 1], [1, 0]]` reaches
`shared_arguments` of `["n - 3"]` when both calls continue. SARIF links
the other calls in `relatedLocations`. There is no inferred execution count.

For [async helper calls](features/advisory-scans.md#async-helpers-and-sequential-waits),
the primary location can be the synchronous call in an async function.
SARIF links the blocking operation even when there is no loop. A sequential
wait bound counts file reads or HTTP requests. It cannot predict latency
or establish that concurrent execution is safe.

For [Go](features/advisory-scans.md#go), a `goroutine_launch` bound counts
launches. Peak concurrency and scheduling depend on execution.
`sequential_read` counts file reads or requests. An eligible HTTP read
carries this evidence on the request finding.

For [Java](features/advisory-scans.md#java), `task_submission` counts
calls that submit tasks. It cannot predict the number of concurrent workers.
`len(rows)` denotes the array length or the list size. Fixed-width Java
string appends count UTF-16 code units in rebuilt strings. Varying chunks
count rebuilds. `sequential_read` can also describe Java file or HTTP reads.

For [PHP](features/advisory-scans.md#php), `count($rows)` denotes array
length. Rebuilding a packed array one element at a time can copy up to
`count($rows) × (count($rows) + 1) / 2` elements. A `sequential_read`
bound counts file reads. Method names use `Class::method` in traces.

For [Ruby](features/advisory-scans.md#ruby), `items(rows)` counts values yielded
to the block or loop. `keys.length` refers to an array established by a type
check. `thread_launch` counts thread starts and `sequential_read` counts file
reads. A trace uses `Class.method` and points to the enclosing method even
when the operation occurs inside an iterator block.

For the [C preview](features/advisory-scans.md#c-preview), `strlen(keys) + 1`
counts byte positions through the terminator. A loop testing
`i < strlen(keys)` checks once more after the last iteration. Its bound
for that call is `(strlen(keys) + 1) × (strlen(keys) + 1)`. Signed limits
use `max(0, n)`. The `thread_launch` count covers POSIX thread creation
attempts and `sequential_read` counts file opens. Actual CPU instructions,
successful starts and bytes read can differ from these source counts.

For the [C++ preview](features/advisory-scans.md#c-performance-preview),
`rows.size() × keys.size()` counts potential element visits in a repeated
vector search. A range loop that copies each string counts copy
constructions. An append such as `out = out + "ab"` from an empty string
counts the total characters in the successive results. Variable-width
appends count rebuilds. `thread_launch` counts thread creation attempts
before the join loop and `sequential_read` counts file opens.

For [per-item reads](features/advisory-scans.md#per-item-requests-and-queries),
`HTTP requests` and `query executions` count modeled calls from one loop site.
If a wrapper calls the same query twice per item, the trace shows one path
and the bound includes both calls. For example, `len(rows) × 2` covers two
calls for each row. The evidence omits request values and SQL text.

For [growing results](features/advisory-scans.md#growing-results-and-temporary-storage),
`elements copied` counts the accumulated sequence elements copied into new
results. `rebuilds` counts operations when their individual widths vary.
For filled buffers, `elements initialized` counts the requested elements
across loop iterations. Peak memory requires separate measurement.

## Sampled CPU

[CPU profiles](features/advisory-scans.md#measured-cpu-profiles) appear under
**Sampled CPU** in the console, `cpu_profiles` in JSON and
`runs[0].properties.cpuProfiles` in SARIF. Empty sections are omitted.
Measurements leave finding IDs, counts, triage, health and CI gates unchanged.

| Field | Meaning |
|---|---|
| `manifest`, `capture_id`, `workload` | Manifest path, BLAKE3 digest of the manifest and user-supplied work label |
| `status`, `issue` | `ready` for a current capture. `stale`, `invalid`, `limit` and `unsupported` have no ranking. An optional issue can explain a missing comparison. |
| `runs`, `samples`, `total_ns` | Number of captures, sampled stacks and sum of their time weights |
| `unmatched_frames`, `ambiguous_frames`, `unattributed_ns` | Counts of unresolved and ambiguous frame entries used per capture, plus CPU time without a unique leaf |
| `hotspots`, `omitted_hotspots` | Up to 64 functions per workload in descending exclusive time, then inclusive time, with a count of additional functions |
| `comparison` | Before and after mean CPU nanoseconds per run, run counts, signed percentage change and uncertainty |

Each hotspot has a rank, function, path, line and column. Its
`exclusive_ns` and `inclusive_ns` pool all runs. Percentages use the entire
sampled time, including unmapped time. Recursive functions contribute once
per stack to inclusive time. Inclusive shares can overlap across functions.
Each of the top three `call_paths` records up to six locations and whether
the path was truncated. A gap breaks a path. `finding_ids` and `rule_ids`
list the visible performance findings and rules associated with a function.
Use `sites` for up to 64 exact links per function after filtering. Each entry has a zero-based scan `index`, `finding_id`,
`rule_id`, project-relative `path`, `line` and `col`. Identical code can have the
same `finding_id` in different files. Match both path and ID when comparing
reports. The index only applies within one scan and can change with filters.

```bash
nyx scan . --performance --no-verify --format json |
  jq '.cpu_profiles[]? | select(.status == "ready") | .hotspots[:5]'
```

## Console (default)

Human-readable, color-coded output to stdout. Status messages go to stderr.

File headings use paths relative to the scan root when possible. This finding appears when you run the quick start scan with `--include-quality`. [Quick start](quickstart.md#what-a-finding-looks-like)

```text
lib.rs
  ● [LOW] .unwrap() panics on None/Err
      2:11  rs.quality.unwrap  ·  Score 14  ·  Confidence High
```

### Severity indicators

| Tag | Color | Meaning |
|-----|-------|---------|
| `[HIGH]` | Red, bold | Critical, likely exploitable |
| `[MEDIUM]` | Orange, bold | Important, may be exploitable |
| `[LOW]` | Blue, bold | Informational: code quality or weak signal |

### Evidence fields

Taint and state findings carry structured evidence:

| Label | Meaning |
|-------|---------|
| Source | Where tainted data originated (function name + location) |
| Sink | Where the dangerous operation happens |
| Path guard | Type of validation predicate protecting the path |

### Dynamic verification

A failed harness derivation can appear as an inconclusive verdict.

```text
      Verification: inconclusive (could not derive a verification harness)
```

JSON includes the full verification result. [Dynamic verdict fields](#dynamic-verdict-object)

### Score

With attack-surface ranking enabled (the default), higher scores indicate higher review priority. The score combines severity with available evidence, including route exposure when known. [Detector overview](detectors.md)

### Rollup findings

High-frequency LOW Quality findings (e.g. `rs.quality.unwrap`) are grouped by `(file, rule)`:

```text
  ● [LOW] rs.quality.unwrap (38 occurrences)
      21:10  ·  Confidence High
      Examples: 21:10, 50:10, 79:10, 105:10, 134:10
      Run: nyx scan --show-instances rs.quality.unwrap
```

A rollup counts as one finding toward the LOW budgets. For a Quality rule, pass `--include-quality --show-instances <RULE>` to expand the group. The LOW budgets still apply. Use `--all` to disable both budgets and rollups.

### Scan summary

The final lines count displayed findings by severity and show how many findings the output filters hid.

```text
ledger: 3 issues  ·  1 high  ·  2 medium
Output filters  ·  195 hidden  ·  195 quality  ·  Show with --all
```

### Baseline comparison

With `--baseline`, the comparison counts each kind of change and lists changed findings by location. New findings and regressions appear in red, and resolutions appear in green. The text carries the same distinctions in plain output. JSON includes the full comparison under `verdict_diff`. SARIF sends the human-readable comparison to stderr.

```text
Baseline comparison  ·  1 new  ·  1 resolved  ·  4 unchanged
  src/import.rs:82  ·  rs.quality.unwrap  ·  + new (no verdict)
  src/ledger.rs  ·  rs.quality.unwrap  ·  - resolved (no verdict → removed)
```

---

## JSON

Machine-readable JSON object. The main keys are:

| Key | Type | Description |
|-----|------|-------------|
| `findings` | array | Finding objects |
| `performance_advisories` | array | Automatic performance suggestions, when present |
| `cpu_profiles` | array | [Sampled CPU](#sampled-cpu) reports from full review, when present |
| `chains` | array | Composed exploit chains, when emitted |
| `dynamic_verification` | object | Count of attached dynamic verdicts |
| `verdict_diff` | object | Baseline comparison, only when `--baseline` is used |

Selected fields from the same static scan:

```json
{
  "findings": [
    {
      "path": "/work/ledger/lib.rs",
      "line": 2,
      "col": 11,
      "severity": "Low",
      "id": "rs.quality.unwrap",
      "category": "Quality",
      "message": ".unwrap() panics on None/Err",
      "confidence": "High",
      "rank_score": 14.0,
      "rank_reason": [["severity", "10"], ["evidence", "1"], ["confidence", "3"]]
    }
  ],
  "chains": [],
  "dynamic_verification": {
    "total": 0,
    "confirmed": 0,
    "partially_confirmed": 0,
    "not_confirmed": 0,
    "inconclusive": 0,
    "unsupported": 0
  }
}
```

### Field descriptions

| Field | Type | Always present | Description |
|-------|------|----------------|-------------|
| `path` | string | yes | Reported file path. CLI scans can emit absolute paths |
| `line` | int | yes | 1-indexed line number |
| `col` | int | yes | 1-indexed column number |
| `severity` | string | yes | `"High"`, `"Medium"`, or `"Low"` |
| `id` | string | yes | Rule ID |
| `category` | string | yes | `"Security"`, `"Reliability"`, `"Quality"`, or `"Performance"` for automatic suggestions |
| `path_validated` | bool | no | True if guarded by validation predicate |
| `guard_kind` | string | no | Predicate type (e.g. `"NullCheck"`, `"ValidationCall"`) |
| `message` | string | no | Human-readable description of the finding |
| `labels` | array | no | Array of `[label, value]` pairs for console display |
| `confidence` | string | no | Confidence level: `"Low"`, `"Medium"`, or `"High"` |
| `evidence` | object | no | Structured evidence (source/sink spans, state, notes) |
| `rank_score` | float | no | Attack-surface score (omitted when ranking disabled) |
| `rank_reason` | array | no | Score breakdown (omitted when ranking disabled) |
| `rollup` | object | no | Rollup data when findings are grouped (see below) |
| `stable_hash` | integer | no | 64-bit baseline key derived from rule ID, reported path, location, and sink capabilities |
| `finding_id` | string | no | Identifier for a taint path or a performance check’s source site |
| `alternative_finding_ids` | array | no | Identifiers of related taint paths |
| `exposure` | object | no | Route that can reach the finding |
| `triage_state`, `triage_note` | string | no | Repository review state and note, when present |
| `chain_member_of` | int | no | Stable hash of the emitted chain this finding belongs to |

Fields marked "no" are omitted when empty/null/false to keep output compact.

### Confidence levels

| Level | Meaning |
|-------|---------|
| `High` | Strong evidence for the reported condition, such as a definite state violation |
| `Medium` | Moderate signal: resource leak, path-validated taint, CFG structural |
| `Low` | Weak or degraded evidence, such as a possible resource leak |

### Evidence object

`evidence` carries structured provenance data:

| Field | Type | Description |
|-------|------|-------------|
| `source` | object | Source span (path, line, col, kind, snippet) |
| `sink` | object | Sink span (path, line, col, kind, snippet) |
| `guards` | array | Validation guard spans |
| `sanitizers` | array | Sanitizer spans |
| `state` | object | State-machine evidence (machine, subject, from_state, to_state) |
| `source_kind` | string | Classification of the taint source when known |
| `flow_steps` | array | Recorded steps from the source to the sink |
| `engine_notes` | array | Analysis events such as widening, truncation, or parse timeout |
| `notes` | array | Free-form notes (e.g. `"source_kind:UserInput"`, `"path_validated"`) |
| `dynamic_verdict` | object | Dynamic verification result, when verification ran or was skipped for a typed reason |

All fields are omitted when empty/null.

### Dynamic verdict object

`evidence.dynamic_verdict` uses this shape:

| Field | Type | Description |
|-------|------|-------------|
| `finding_id` | string | Stable 16-character hex finding id |
| `status` | string | `Confirmed`, `PartiallyConfirmed`, `NotConfirmed`, `Inconclusive`, or `Unsupported` |
| `triggered_payload` | string | Payload label for `Confirmed` verdicts |
| `reason` | object/string | Typed reason for `Unsupported` |
| `inconclusive_reason` | object/string | Typed reason for `Inconclusive` |
| `detail` | string | Extra build, sandbox, or policy detail |
| `attempts` | array | Per-payload attempt summaries |
| `toolchain_match` | string | `exact` or `drift` |
| `differential` | object | Vulnerable versus benign control result, when both ran |
| `hardening_outcome` | object | Process-backend hardening result, when recorded |

The top-level `dynamic_verification` object counts verdict statuses across the emitted findings:

```json
{
  "total": 4,
  "confirmed": 2,
  "partially_confirmed": 0,
  "not_confirmed": 1,
  "inconclusive": 0,
  "unsupported": 1
}
```

### Rollup object

Findings grouped from multiple occurrences carry a `rollup` field:

```json
{
  "rollup": {
    "count": 38,
    "occurrences": [
      { "line": 21, "col": 10 },
      { "line": 50, "col": 10 },
      { "line": 79, "col": 10 }
    ]
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `count` | int | Total number of occurrences |
| `occurrences` | array | First N example locations (controlled by `rollup_examples`) |

---

## SARIF (Static Analysis Results Interchange Format)

SARIF 2.1.0 JSON, suitable for GitHub Code Scanning and other SARIF-compatible tools.

```bash
nyx scan . --format sarif > results.sarif
```

SARIF uses project-relative artifact URIs when possible. The output carries tool metadata (Nyx name and version), a rule entry per rule
ID with description and severity mapping, and one result per finding with
location, message, and properties. Result properties include `category` and
optionally `confidence`, `rollup.count`, and `nyx_dynamic_verdict`. A dynamic
verdict status, when present, is added as
`partialFingerprints.dynamic_verdict_status`. Rollup findings list example
locations in `relatedLocations`, and file paths referenced by findings are
emitted as artifacts.

### GitHub Code Scanning integration

Save this workflow as `.github/workflows/nyx.yml` in a repository with GitHub Code Scanning enabled. The Nyx action downloads the prebuilt release binary, runs the scan, and exposes the SARIF file for the upload step.

```yaml
name: Nyx
on: [push, pull_request]

permissions:
  actions: read
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Scan with Nyx
        id: nyx
        uses: getnyx/nyx@v0.9.0
        with:
          args: --no-verify
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.nyx.outputs.sarif-file }}
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Successful scan with no gate violations |
| `1` | An active finding met `--fail-on`, or the command failed (for example, an unreadable path or invalid config) |
| `2` | A baseline `--gate` policy was violated, or the CLI rejected the arguments |
| Other non-zero | Command failure |

Without `--fail-on` or `--gate`, Nyx always exits `0` on a successful scan regardless of findings count.

---

## Repository Triage

`nyx scan` and `nyx serve` share `.nyx/triage.json` in the scan root. Its
fingerprints are portable, so committed triage decisions survive different
checkout paths in local runs and CI.

Performance checks distinguish repeated calls in the same file. Automatic and full
review use the same fingerprint for a given site. When a diagnostic lacks a site
identifier, Nyx uses its line and column. A saved decision for one site takes
precedence over earlier file-wide decisions and suppressions.

When the file exists, CLI scans apply it automatically:

- `open` and `investigating` findings remain active.
- `false_positive`, `accepted_risk`, `suppressed`, and `fixed` findings are
  excluded from output and `--fail-on` checks by default.
- `--show-suppressed` includes terminal triage findings and emits
  `triage_state` plus `triage_note` when present. They remain excluded from `--fail-on`.

`nyx serve` reads and writes the same file when triage sync is enabled, so
browser triage and CI gating use the same decisions.

---

## Severity Levels

| Level | Description | Typical rules |
|-------|-------------|---------------|
| **High** | Critical vulnerabilities, likely exploitable | Command injection, unsafe deserialization, banned C functions, taint-confirmed flows with user input sources |
| **Medium** | Important issues, may be exploitable with additional context | SQL concatenation, XSS sinks, reflection, unguarded sinks, resource leaks |
| **Low** | Informational: code quality or weak signals | Weak crypto algorithms, insecure randomness, `unwrap()`/`panic!()`, type-safety escapes |

### Non-production severity downgrade

By default, findings in non-production files are downgraded by one tier:

- High → Medium
- Medium → Low
- Low → Low (unchanged)

A file counts as non-production when its path **relative to the scan root** has:

- a directory such as `tests/`, `test/`, `__tests__/`, `fixtures/`, `vendor/`, `build/`, `scripts/`, `docs/`, `examples/`, `benches/` or `benchmarks/`;
- a directory for code only an operator runs: `migrations/`, `upgrades/`, `seeders/`, `RELEASING/`, `bin/` (except Rust's `src/bin/`) or `cli/`; Go's `cmd/` is not one, since Go servers often keep their HTTP layer there;
- a framework console command: Django `management/commands/`, Laravel `Console/Commands/`, or a PHP file under `Command/` or `Commands/`;
- a demo or test-harness directory: `example/`, `demo/`, `demos/`, `playground/`, `playgrounds/`, `e2e/`, `cypress/`, `cypress-tests/` or `__mocks__/`;
- for Ruby and JS/TS files, a `spec/` directory (RSpec, Jasmine); for Ruby files, Cucumber's `features/step_definitions/` or `features/support/`;
- a test file name: `_test.go`, `_spec.rb`, `_test.rb`, `*.test.ts`, `*.spec.js`, `test_*.py`, `*_test.py`, `conftest.py`, `*Test.java`, `*Test.php`, and the other language conventions.

Directories above the scan root do not count, so scanning a checkout under `/opt/build/repo` or `~/test/app` keeps full severity.

The downgrade follows the file the flow was found in: a flow whose source is in a test file keeps the downgrade even when its reported location is the callee's sink in a production file.

Go auth findings (`go.auth.*`) are not reported in `_test.go` files: Go never builds them into a non-test binary, so no request can reach them. `--keep-nonprod-severity` reports them as well.

Use `--keep-nonprod-severity` to disable this behavior.

---

## Inline Suppressions

Suppress specific findings in source with `nyx:ignore` comments. Suppressed findings are excluded from output, severity counts, and `--fail-on` checks by default.

### Comment syntax

| Language | Comment styles |
|----------|---------------|
| Rust, C, C++, Java, Go, JS, TS | `// nyx:ignore ...` or `/* nyx:ignore ... */` |
| Python, Ruby | `# nyx:ignore ...` |
| PHP | `// nyx:ignore ...`, `# nyx:ignore ...`, or `/* nyx:ignore ... */` |
| Dockerfile, YAML (workflows, Kubernetes, Compose) | `# nyx:ignore ...` |
| Terraform | `# nyx:ignore ...`, `// nyx:ignore ...`, or `/* nyx:ignore ... */` |

Directives work in every file extension Nyx scans for the language (`.jsx`, `.tsx`, `.cc`, `.cxx`, `.hpp`, `.hh`, and so on). Rust lifetimes (`&'static str`) on the same line do not hide a directive.

Inline suppressions apply to every scan front end: `nyx scan` (indexed or not) and `nyx serve`, where suppressed findings show with the `suppressed` status.

### Directive forms

```rust
let a = first.unwrap(); // nyx:ignore rs.quality.unwrap
// nyx:ignore-next-line rs.quality.unwrap
let b = second.unwrap();
```

- `nyx:ignore <RULE_ID>` suppresses findings on the **same line** as the comment.
- `nyx:ignore-next-line <RULE_ID>` suppresses findings on the **next line**.
- For taint findings, the primary line is the **sink line** (the `line` field in output).

### Rule ID matching

Matching is case-sensitive and exact after canonicalization.

- Comma-separated: `nyx:ignore rule-a, rule-b`
- Wildcard suffix: `nyx:ignore rs.quality.*` matches any ID starting with `rs.quality.`
- Taint IDs are canonicalized: `nyx:ignore taint-unsanitised-flow` matches `taint-unsanitised-flow (source 5:1)` (parenthetical suffix stripped).

### Console behavior

Suppressed findings are hidden entirely by default. With `--show-suppressed` they appear with a `[SUPPRESSED]` tag, and the summary includes the suppressed/triaged count.

### JSON / SARIF behavior

Both formats omit inline-suppressed findings by default. With `--show-suppressed`, JSON includes the following metadata. SARIF includes the result without the inline suppression metadata.

```json
{
  "suppressed": true,
  "suppression": {
    "kind": "SameLine",
    "matched_pattern": "taint-unsanitised-flow",
    "directive_line": 42
  }
}
```

### Exit code

Suppressed findings do **not** trigger `--fail-on`. A scan with only suppressed findings exits `0`.

---

## Rule ID Format

| Prefix | Detector | Example |
|--------|----------|---------|
| `taint-*` | Taint analysis | `taint-unsanitised-flow (source 5:11)` |
| `cfg-*` | CFG structural | `cfg-unguarded-sink`, `cfg-auth-gap` |
| `state-*` | State model | `state-use-after-close`, `state-resource-leak` |
| `<lang>.*.*` | AST patterns | `rs.memory.transmute`, `js.code_exec.eval` |

See the [Rule Reference](rules.md) for a complete listing.
