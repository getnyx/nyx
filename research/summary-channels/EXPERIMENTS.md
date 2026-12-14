# Color selectors and hidden contracts

Both experiments use red and grey labels in memory. They read no source files
and make no changes to scanner decisions. Run from the repository root with
Rust 1.89 or later. Each executable writes CSV to standard output.

```sh
set -e
out=$(mktemp -d)
for name in checked_pool contract_rank; do
    src="research/summary-channels/$name.rs"
    rustc --edition 2024 --test "$src" -o "$out/$name-test"
    "$out/$name-test"
    rustc --edition 2024 -O "$src" -o "$out/$name"
    "$out/$name"
done
```

## Which inputs can return red?

[Checked pooling](checked_pool.rs) asks 70 questions per selector. For
question *i*, only input *i* is red. A scalar evaluation answers one
question. The bitset baseline evaluates all 70 assignments in separate
lanes of one `u128` and agrees with all individual answers.

Pooling gives each input a different four-element subset of eight probes.
A structural check accepts only grey, input copies and choices on fresh
independent Booleans. These selectors return grey on the empty seed and
preserve unions of red inputs. The observed signature therefore equals
the union of the contributing signatures. Zero means no contributor,
and four bits identify a unique singleton. Every ambiguous signature
triggers all 70 individual probes.

| Selector fixture | Cases | Decoded | Fallback | Checked probes per case | Individual probes | Bitset passes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Grey | 1 | 1 | 0 | 🟢 8 | 70 | 1 |
| One contributor | 70 | 70 | 0 | 🟢 8 | 70 | 1 |
| Every distinct pair | 2,415 | 0 | 2,415 | 🔴 78 | 70 | 1 |
| All inputs | 1 | 0 | 1 | 🔴 78 | 70 | 1 |
| Color-dependent guard | 1 | 0 | 1 | 70 | 70 | 1 |

The last selector returns grey if either input 0 or 1 is red and copies
input 2 otherwise. Every pool containing input 2 also includes 0 or 1.
Unchecked pooling would miss input 2. The gate rejects the selector
before pooling. Individual results on rejected selectors describe only
single-red assignments. Counts measure evaluations and exclude setup,
gate, decoding and per-lane costs. They establish no runtime improvement.

## Which contract should be revealed next?

[Contract ranking](contract_rank.rs) hides five helpers. Each either copies
the input, always returns grey, or swaps red and grey. A helper has the
same contract at every call. Each of ten caller chains is queried once per
input color. A question is settled when all compatible assignments agree.

For each of the 243 assignments in turn, hide all contracts and reveal
one real contract per step. **Value** chooses the largest expected number
of newly settled questions under a uniform prior on remaining assignments.
It recomputes after each reveal. **Frequency** counts call sites and
**degree** counts distinct callers. All break ties alphabetically.
Only the reveal step reads the held assignment. The replay checks every
settled answer against it.

| Graph | Policy | First reveal | Initially open | Settled after one | Settled after two |
| --- | --- | --- | ---: | ---: | ---: |
| Uneven | Value | C | 4,617 | 🟢 648 | 🟢 1,458 |
| Uneven | Frequency | A | 4,617 | 405 | 1,161 |
| Uneven | Degree | B | 4,617 | 324 | 1,296 |
| Ring | Value | A | 4,860 | 648 | 🟢 1,728 |
| Ring | Frequency | A | 4,860 | 648 | 1,620 |
| Ring | Degree | A | 4,860 | 648 | 1,620 |

The uneven graph deliberately repeats A six times in one caller. Its
grey-input answer is already known. B has the most callers, while C
has a direct observation and affects several chains. After C, the value
policy asks about E if C always returns grey and B otherwise. The ring gives all
helpers identical initial counts. The CSV includes all five budgets.

These small constructed graphs assume equally likely contracts and equal
reveal costs. Exhaustive enumeration grows exponentially. Greedy one-step
value need not be optimal for longer budgets. The experiment ranks
requests for information and never substitutes an inferred contract.
