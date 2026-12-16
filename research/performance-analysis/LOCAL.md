# Stage 3 · Repeated work in one function

Run `nyx scan . --performance` to review Python and Rust loops. The [six new rules](../../docs/features/advisory-scans.md#repeated-work-in-a-function) report LOW Quality findings with medium confidence. They need full, CFG or taint mode. [Automatic review](AUTOMATIC.md) retains its two qualified rules.

## Reading a finding

```python
def missing(orders: list[int], customers: list[int]):
    for order in orders:
        if order not in customers:
            pass
```

Nyx points at `order not in customers` in `missing` and links to the loop on line 2. The upper bound is `len(orders) × len(customers)` element visits for one execution of that loop. Each search can finish early. A fixed literal key may justify saving just the first result. Varying keys may justify a set, a frequency table or a first-position index, depending on how the result is used.

[JSON and SARIF](../../docs/output.md#automatic-performance-suggestions) expose the same function, operation, source spans, conditional flag, available bounds, work unit and suggestion. Unknown bounds stay absent. The existing finding pipeline handles sorting, suppression, dashboard evidence, confidence and severity filters, output limits and exit codes. Performance triage includes the operation bytes even for a membership test with no call.

## Implementation

- [Summary reuse](../../src/performance/mod.rs) matches the canonical function key, span, model version and the first 64 bits of a BLAKE3 digest of the whole source file. This covers changes to imports outside the function. Version 2 adds the digest to the [compact representation](../../src/performance/storage.rs). An incompatible or missing summary falls back to the current lowering. The configuration cache key includes the model version.
- [Local review](../../src/performance/local.rs) follows the nearest enclosing loop whose back edge is reachable from the operation. It excludes incomplete bodies and loops with a known bound of at most eight. Eight is a provisional reporting threshold. It never supplies a missing bound. Fixed small arrays and short typed tuples are excluded where their size is visible.
- [Shared checks](../../src/performance/local/proof.rs) consult the recorded write set, possible Python parameter aliases, rebinding, shadowed names, opaque effects and recognizable cache guards. A bounded walk of the parsed function checks local bindings. No target code is executed. A blanket assumption of purity would make some recommendations unsafe.
- [Search](../../src/performance/local/search.rs) separates sequential probes from map and set lookups. Direct equality generators and loops with a matching break retain a scan location without charging twice for the iterator. An index must preserve first-match behavior, equality, order, duplicates, exceptions and borrowing where applicable.
- [Computation](../../src/performance/local/computation.rs) requires a supported reduction on plain numeric data or resolved literal Rust regex construction. A regex can have a call bound without an estimate of compilation work. Compute on first use so empty loops and skipped branches retain their behavior.
- [Allocation](../../src/performance/local/allocation.rs) checks the uses of a copy or scratch buffer, including captures and reads after the loop. It avoids reporting a reference clone as a buffer copy. The existing clone and literal capacity checks keep their original rule IDs.

These checks use declared types and recognizable source operations. Dynamic dispatch, arbitrary aliases, custom equality and indirect mutation can escape a local model. Conservative exclusions also miss useful work, including untyped search targets and loops that call unresolved helpers. [Stage 4](CROSS_FUNCTION.md) follows these operations through resolved helpers.

## Operation counts

Run `python3 -B research/performance-analysis/local_growth.py`. The [paired program](local_growth.py) checks the same outputs for empty inputs, hits, misses and duplicates. The table uses disjoint keys so every search misses. The revised program builds a set, computes the sum and allocates scratch storage on first use. Only the overwritten byte is read.

| Orders | Customers | List equality calls | Set hash calls, including construction | Sum elements read, before → after | Scratch bytes requested, before → after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 16 | 0 | 0 | 0 → 0 | 0 → 0 |
| 16 | 16 | 256 | 32 | 🟢 256 → 16 | 🟢 256 → 16 |
| 64 | 16 | 1,024 | 80 | 🟢 1,024 → 16 | 🟢 1,024 → 16 |
| 64 | 64 | 4,096 | 128 | 🟢 4,096 → 64 | 🟢 4,096 → 64 |
| 256 | 256 | 65,536 | 512 | 🟢 65,536 → 256 | 🟢 65,536 → 256 |

For nonempty orders, the list performs one comparison per order and customer pair. The set hashes each customer once on insertion and each order once on lookup for these inputs. The two operations have different costs. The set also requires memory. The last two columns count reduction inputs and requested scratch bytes only. These counters do not measure elapsed time, total application allocations or scanner overhead.

## Verification

The [search](../../tests/performance_local_search.rs), [computation](../../tests/performance_local_computation.rs) and [allocation](../../tests/performance_local_allocation.rs) suites exercise paired snippets, early exits, unknown trips, cache guards, side effects, ownership and type shadowing. The [CLI suite](../../tests/performance_local_cli.rs) compares complete reports across scan paths, checks SARIF locations, and verifies incremental replay after the search is replaced with an indexed lookup.

The 35 new tests include a mixed Python and Rust project with all six rules. In both languages the paired fixes remove the original diagnostics. Clean, rebuilt and warm reports agree on the mixed project. The edit test requires positive cache reuse and zero mismatches with `NYX_INCREMENTAL_VERIFY=1`.

Run the local regression suites with Cargo. Repeat with `--no-default-features` for static-only analysis.

```sh
cargo test --offline --locked \
  --test performance_local_search --test performance_local_computation \
  --test performance_local_allocation --test performance_local_cli
```

The broader regression run also covers function facts, symbolic costs, iterators, configuration, filtering, formats, triage, health, the rule catalog, index replay and other advisory domains.

| Build | Focused library tests | Integration tests | Failures |
| --- | ---: | ---: | ---: |
| Default | 405 | 124 | 0 |
| Static only | 394 | 123 | 0 |

Both builds passed targeted formatting and Clippy checks. The static-only build retains the existing large enum variant warning for `GsOp` in [incremental.rs](../../src/commands/incremental.rs#L70).

The original [automatic sample](qualify.py) returned identical results on both debug binaries. Python blocking sleep detected 58 of 65 positives and Rust buffer clones detected 56 of 65. Neither produced a false positive, duplicate in full review or automatic finding absent from full review on that sample. It does not establish precision for the new checks. Held-out review and release benchmarks remain part of [stage 7](IMPLEMENTATION.md#7--validate-promote-and-document).
