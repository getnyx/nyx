# Adaptive summaries in Nyx

This experimental analysis is **enabled by default** in Fast, Balanced and Deep.
For a single scan, use `nyx scan --no-adaptive-summaries` to disable them
or `nyx scan --adaptive-summaries` to override a disabled configuration.
The configuration key is `adaptive_summaries` under `[analysis.engine]`.
See the [analysis guide](../../docs/advanced-analysis.md#adaptive-summaries).

## Which calls qualify?

A selector tests one to three formal parameters and returns a bare formal
on every path. Nyx records which settings of the guards can return each
input. A caller supplies the settings consistent with its actual arguments.
Only inputs with an intersecting set of settings can supply the return value.

Consider a JavaScript helper that returns `x` when its first two arguments
disagree, and `y` otherwise.

| Direct call | Possible settings | Possible returns |
| --- | --- | --- |
| `choose(false, true, x, y)` | 01 | `x` |
| `choose(p, p, x, y)` with one formal `p` | 00, 11 | `y` |
| `choose(p, q, x, y)` with independent formals | 00, 01, 10, 11 | `x`, `y` |

The [declaration checker](../../src/summary/selector_syntax.rs) and
[argument checker](../../src/cfg/literals/argument_shapes.rs) cover all
ten language frontends. The following are examples of supported forms.

| Frontend | Selector and caller constraints |
| --- | --- |
| JavaScript, TypeScript | Top-level function declarations, including exported declarations. Repeated occurrences of the same eligible SSA parameter can constrain the guards. |
| Python, Ruby, PHP | Top-level definitions with simple parameters. Python and Ruby keep unknown repeated guard arguments independent. PHP excludes reference parameters. |
| Java | Static methods on a top-level class, called by bare name from the same class. Guards have type `boolean`. |
| Rust, Go | Free functions with `bool` guards. The Go fixture uses `0 == 1` and `1 == 1` because Go's predeclared Boolean names can be shadowed. |
| C, C++ | Free functions with simple scalar guards. The C fixture uses `0` and `1`. C++ keeps unknown repeated guard arguments independent. |

C and Go rely on constants validated directly at the call site. Names
alone cannot establish a guard value in those languages. In the other
frontends, eligible local Boolean constants can also constrain the call.

The scanner checks two to eight positional parameters, one resolved
target and a complete return relation. It rejects unsupported signatures,
extra effects, repeated tests of the same guard along one path, and
fallthrough without a return. Refinement also requires at least two
distinct returned positions and agreement with the ordinary summary.
If any required check fails, the ordinary transfer remains in effect.
The result still depends on static name resolution and local SSA facts.
Dynamic rebinding or writes through unmodeled aliases can invalidate them.

## How the answer is built

1. [Summary extraction](../../src/taint/mod.rs) checks the original
   declaration before SSA optimization. For each returned formal, the
   [selector](../../src/summary/selector.rs) stores an eight-bit mask of
   guard valuations. Unused guard bits remain unconstrained. The exact
   masks travel in [SsaFuncSummary](../../src/summary/ssa_summary.rs).
2. The [caller plan](../../src/taint/ssa_transfer/adaptive.rs) gathers
   feasible masks from eligible calls. If the ordinary union already
   answers every question, no synthesis is needed. Otherwise repeated
   calls contribute their full frequency to fitting and share an answer
   for each distinct mask.
3. On demand, the [codebook](../../src/summary/selector_code.rs) searches
   for three upper masks plus the full mask. It weights mixed truth tables
   uniformly and questions by caller frequency. An upper mask can add
   possibilities. A publishing reader checks any extra positive against
   the exact support before accepting it.
4. [Call transfer](../../src/taint/ssa_transfer/flow/call_transfer.rs)
   applies the selected argument positions before ordinary inlining.
   A selected argument may carry no marker. The caller still computes
   origins and other effects from the current scan.

The [two-bit budget](METHODS.md#synthesis-for-a-bounded-number-of-messages)
covers only the code for one mixed mask. Exact relations, codebooks,
caller plans and the proof table cost additional memory.

### Iteration and publication

During [recursive batches](../../src/commands/scan/topo.rs), the
[iteration stage](../../src/summary/adaptive.rs) requires covers closed
under intersection, with the empty mask available separately. For the
resulting projection `c`, joining covered answers obeys
`c(c(a) | c(b)) = c(a | b)`. Summary-recording probes also use closed
covers and may refine calls only against a complete in-file SSA snapshot.
This prevents a partially built map from borrowing an earlier round's
selector.

When a closed cover adds a spurious answer, the worker requests a final
read for that file. After a complete batch converges, Nyx revisits the
requested files for diagnostics and merges their dependency reads.
Publication can use unrestricted covers and exact support. It cannot
write summaries back into the cycle. An unconverged batch keeps its
conservative answers. Failed publication retains the affected diagnostics
and prevents caching the batch.

### Reusing a Boolean answer

A process-local [proof table](../../src/taint/ssa_transfer/adaptive/proofs.rs)
holds 1,024 atomic entries in 8 KiB. A publishing reader checks the full
key of arity, ordered guard positions, returned formal and feasible mask.
For a positive answer it rechecks up to two supporting valuations against
current support. For a negative answer it rechecks the entire feasible
set. A miss triggers fresh projection. Iteration bypasses this table.
No cached answer replaces current call resolution, dependency tracking,
origin data or diagnostics.

## OWASP BenchmarkJava regression check

On BenchmarkJava 1.2beta (`2734ae4`), default-feature builds of `19cc93a9` and
`051ab053` produced byte-identical JSON. Both used the default engine
settings with verification and indexing disabled. Each labeled path counts
once, using the expected category and the [static capability mapping](../../tests/eval_corpus/tabulate.py).

| Build | True positives | False positives | False negatives | True negatives |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 979 | 92 | 436 | 1,233 |
| Adaptive | 979 | 92 | 436 | 1,233 |

The 2,740 labeled files contain 919 static methods. None has a primitive
`boolean` formal, so the new Java selector check accepts none of them.
This comparison checks for regressions. It cannot estimate the precision
benefit of specializing eligible calls. The [labeled cases](../../tests/eval_corpus/ground_truth/owasp_benchmark_v1.2.json)
exclude unrelated findings. The repository's finding-level report also
counts unmatched and duplicate findings and therefore has different totals.

Run each binary from the same directory using the same corpus path and
separate clean homes. Save the JSON from
`nyx scan --format json --no-verify --index off "$CORPUS"` as
`before.json` and `after.json`. Compare the labeled cases from the repository root.

```sh
python3 -B - before.json after.json <<'PY'
from collections import Counter
from pathlib import Path
import json
import sys

sys.path.insert(0, "tests/eval_corpus")
from tabulate import cap_of, path_matches

labels = json.loads(Path("tests/eval_corpus/ground_truth/owasp_benchmark_v1.2.json").read_text())

def score(filename):
    scan = json.loads(Path(filename).read_text())
    hits = {(f["path"], cap_of(f, static_lens=True)) for f in scan["findings"]
            if f.get("category") not in {"Quality", "Reliability"}}
    outcomes = {}
    for row in labels:
        hit = any(cap == row["cap"] and path_matches(row["path"], p) for p, cap in hits)
        outcomes[row["path"]] = ("T" if hit == row["vuln"] else "F") + ("P" if hit else "N")
    return outcomes

before, after = map(score, sys.argv[1:])
print(Counter(before.values()), Counter(after.values()))
print(sum(before[p] != after[p] for p in before), "changed cases")
PY
```

## Historical two-language pilot

[Baseline decisions](results.csv) · [Adaptive decisions](adaptive.csv) · [Pilot methods](METHODS.md)

The saved comparison predates the current ten-language implementation.
It used 256 generated helpers and 37 caller questions per language.
Fast, Balanced and Deep agreed with SMT disabled. Counts are per profile.

| Language | Questions | Baseline false positives | Adaptive false positives | False negatives in either run |
| --- | ---: | ---: | ---: | ---: |
| JavaScript | 9,472 | 2,348 | 🟢 0 | 0 |
| Python | 9,472 | 2,348 | 🟢 396 | 0 |
| **Total** | **18,944** | **4,696** | **🟢 396** | **0** |

The pilot recorded **4,300 fewer false positives (91.6%)**. Python
matched the constants-only reference. JavaScript matched the full Boolean
oracle. Each language had three baseline summary classes after sorting
points-to edges. A single class contained 254 mixed helpers. Caller `001`
distinguishes tables 1 and 3 in that class. The adaptive export retained
exact support, giving 256 distinct classes. A two-bit code alone could
not separate them.

These numbers describe a finite synthetic workload. They do not measure
application accuracy, memory savings or throughput. The two-language
matrix has no recursive programs. The [integration test](../../tests/adaptive_summaries.rs)
checks equivalent and near-neighbor selectors across all ten frontends.
Separate cases exercise recursive convergence, forced iteration limits
and indexed edits. The [pooling and contract experiments](EXPERIMENTS.md) run
independently of the scanner.

## Reproduction

Replay the saved rows from the repository root.

```sh
lab=research/summary-channels
python3 -B "$lab/compare.py" "$lab/results.csv" "$lab/adaptive.csv"
```

For a fresh comparison, the **research probe disables adaptive summaries
unless passed `--adaptive`**. This preserves its historical baseline.
Workers have separate analysis settings and source files. The parent
assigns class IDs in serial table order.

```sh
set -e
lab=research/summary-channels
out=$(mktemp -d)
test -f "$lab/Cargo.lock" || cp Cargo.lock "$lab/Cargo.lock"
cargo build --manifest-path "$lab/Cargo.toml" --target-dir target --bin probe
target/debug/probe --smoke --jobs 4 > "$out/baseline.csv"
target/debug/probe --smoke --adaptive --jobs 4 > "$out/adaptive.csv"
python3 -B "$lab/compare.py" "$out/baseline.csv" "$out/adaptive.csv"
```

The smoke run uses eight helpers per language and includes shorter
one- and two-guard trees. Omit `--smoke` from both invocations for the
full three-guard matrix. [compare.py](compare.py) checks the oracle,
reports summary collisions and fails on any newly incorrect decision.

```sh
cargo test --locked --lib summary::selector
cargo test --locked --lib taint::ssa_transfer::adaptive
cargo test --locked --test adaptive_summaries
cargo test --locked --no-default-features --test adaptive_summaries
```
