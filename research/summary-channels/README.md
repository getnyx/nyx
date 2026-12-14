# How much does Nyx lose when it summarizes a function?

*Historical pilot and research questions · December 2026*

Nyx now enables adaptive summaries by default across ten language frontends. The [implementation guide](IMPLEMENTATION.md) describes the supported fragment, configuration, proof reuse and current tests. The measurements below come from an earlier Python and JavaScript pilot.

**What information must a function pass to its callers?** The pilot looked for helpers that shared an exported summary even though a caller could distinguish their behavior. It then searched for a small representation that preserved as many distinctions as possible without ruling out a possible result in the modeled language.

In the finite experiment, the best two-bit representation for a finished result made fewer errors than the best intersection-closed representation for repeated merging. The [separation argument](METHODS.md#when-monotonicity-costs-exponentially-many-messages) concerns the number of messages needed to retain exact negative answers as the number of leaves grows.

[Mathematical argument, reproduction and limitations](METHODS.md) · [Raw decisions](results.csv) · [Source census](census.csv) · [Experiment code](probe.rs) · [Optimizer](analyze.py) · [Checked pooling and contract ranking](EXPERIMENTS.md)

## A small example you can check by eye

Two helpers take a switch and two colors.

```python
def left(flag, red, grey):
    if flag:
        return red
    return grey

def right(flag, red, grey):
    if flag:
        return grey
    return red
```

Both can return either input. A caller that always passes `True` needs to know which input the **true branch** returns. If the caller receives only “either input,” even a perfect decision procedure downstream has to give the same answer for both helpers. It must recover information from somewhere else.

Now allow three switches. A call can pass `p, p, p`. Even if the caller knows nothing about `p` except that it is a Boolean, only `000` and `111` can occur. A helper can return red on all six other settings and still be guaranteed to return grey here. Tracking each switch separately loses that fact. A relation as small as “all three are the same value” rescues it.

This example separates three questions that a final finding count conflates.

1. Did the frontend capture which value each branch returns?
2. Did the function boundary preserve the association between the switch and the value?
3. Can the caller express which combinations of arguments are possible?

## What the historical pilot established

I generated every way to label the eight leaves of a three-switch decision tree with one of two inputs. That gives 256 different helpers. Constants and repeated Boolean variables produce 37 distinct sets of possible switch settings. Each helper has 37 call sites, plus a direct marked and unmarked control. I ran the same construction through Nyx's Python and JavaScript frontends. The custom functions `paint` and `observe` just designate a marker and an observation point. No generated application was executed.

For each call, the question is whether **any** admissible assignment returns the marker. The oracle enumerates assignments. The prototype independently reads Nyx's scoped, unoptimized SSA for the caller and callee. It extracts the caller's possible settings and follows only compatible branches, stopping at the first marked return. The implementation deliberately rejects unexpected operations in the generated fragment.

| Method | False positives across both languages | False negatives |
| --- | ---: | ---: |
| Pilot baseline, Fast | 4,696 | 0 |
| Pilot baseline, Balanced | 4,696 | 0 |
| Pilot baseline, Deep without SMT | 4,696 | 0 |
| Prototype with constants and independent unknowns | 🟢 792 | 0 |
| Prototype with constants and equal SSA arguments | 🟢 0 | 0 |

There are 14,174 positive and 4,770 negative questions. All three profiles agreed on every question. The prototype is a restricted evaluator outside the scanner. The last two rows are an ablation of what information it reads. **Application accuracy remains unmeasured.** Both languages used the same generated decision trees and shared much of the analysis engine. These are exhaustive counts for one construction, with no independence assumption or statistical significance claim.

### A harder finding than the error count

I collected the actual first-pass `FuncSummary` and `SsaFuncSummary` of each helper at the same path and with the same name. For each language, the 254 helpers that sometimes return each input produced only two distinct serialized pairs. Their only remaining difference was the order of two may-alias edges. Sorting just that edge list collapsed all 254 into **one** description. The two constant helpers each occupied their own class.

| Information available to the caller, per language | Largest indistinguishable class | Minimum false positives if every possible marker must be reported | Extra fixed-width bits for exact answers |
| --- | ---: | ---: | ---: |
| Serialized pair, including edge order | 127 | 2,221 | 7 |
| Pair with alias edges treated as a set | 254 | 2,348 | 8 |
| All 37 answers available | 1 | 0 | 0 |

The lower bound is conditional on this interface. Nyx also has callee bodies, inlining and a symbolic engine. The scanner can bypass the bound by using those channels. Matching the bound on this experiment does not identify which individual code path caused every report. The order result also warns against treating distinct hashes as evidence of meaningful semantic distinctions.

### How representative is this?

The [archived counts](census.csv) describe the original pilot checkout. The [census](census.rs) lowers named bodies without running detectors. It includes test helpers under the selected source roots.

| Source | Named bodies | Direct Boolean test of a formal | Also at least two value returns | Over eight formals |
| --- | ---: | ---: | ---: | ---: |
| Rust under `src` | 15,373 | 95 | 49 | 72 |
| JS and TS under `frontend/src` | 502 | 42 | 37 | 0 |
| Python under `scripts` | 67 | 5 | 1 | 0 |

**Zero** of these 15,942 bodies had both three distinct tested Boolean formals and eight value-return terminators. Among 76,826 SSA calls, 268 reused a bare SSA operand in multiple argument positions. These counts do not establish that any particular call had a relevant callee or an incorrect finding. They argue for testing one-guard helpers and shared values first. They also argue against hard-coding a three-switch optimization.

## Where the pilot looked for lost distinctions

The original review followed the unindexed scan and reusable summaries. The table records the questions that motivated the pilot. Source links point to the corresponding files in the current tree.

| Boundary | Pilot observation | Experiment proposed |
| --- | --- | --- |
| Syntax to SSA | [Scoped lowering](../../src/ssa/lower.rs) introduces ordered formals. [Condition lowering](../../src/constraint/lower.rs) records structured Boolean tests and can also return `Unknown`. | Measure whether a distinguishing question survives lowering before spending solver time on it. |
| Branch to join | [Phi evaluation](../../src/taint/ssa_transfer/flow/instruction.rs) consults predecessor states. The [worklist](../../src/taint/ssa_transfer/worklist.rs) merges successor states, and [state joins](../../src/taint/ssa_transfer/state.rs) combine may facts and intersect must facts. | Record pairs of alternatives whose correlation is needed again after a join. Preserve a relation only across that interval. |
| Function to summary | [Extraction](../../src/taint/ssa_transfer/summary_extract.rs) runs baseline and per-parameter probes, capped at eight formals. It emits per-path transforms only with distinct predicate hashes. [Return-path merging](../../src/summary/ssa_summary.rs) has a separate cap of eight entries. | Distinguish failure to encode a predicate from overflowing a budget. The pilot uses only five formals and eight leaves. |
| Caller to callee | The [inline key](../../src/taint/ssa_transfer/calls/inline_analysis.rs) records positions and capability bits. The seed transports taint. An [inline return shape](../../src/taint/ssa_transfer/inline.rs) retains provenance. Callback bindings can bypass caching. | Supply a question about the caller's feasible argument tuples. Merely adding cache-key bits cannot make a transfer use them. |
| Returning to caller | [Call transfer](../../src/taint/ssa_transfer/flow/call_transfer.rs) can fall back to summaries when inline analysis has no returned taint. [Path filtering](../../src/taint/ssa_transfer/calls/resolved_summary.rs) pools predicate bits across tracked caller variables. | Define explicit outcomes for a proved absence, a possible flow and an unanswered question. Recheck how fallback handles each outcome. |
| Deep analysis | [Symbolic calls](../../src/symex/interproc.rs) use a separate, richer argument abstraction and exit merge policy. The [backwards implementation](../../src/taint/backwards.rs) documents that reverse predicate accumulation and standalone diagnostics are unfinished. | Check whether downstream consumers receive a distinguishing fact. Compare the [advanced guide](../../docs/advanced-analysis.md) with the implemented reverse walk. |
| Recursion and replay | [Recursive batches](../../src/commands/scan/topo.rs) compare evolving summaries. [Read tracking](../../src/summary/deps.rs) records positive and negative lookups. [Pass two](../../src/commands/incremental.rs) replays outputs and summary writes together. | Use a mergeable representation inside a cycle, then compile stable results for downstream readers. Track the answer and evidence each reader actually needs. |

The generated experiment holds marker recognition fixed and isolates the loss of information at the function boundary.

## Original design proposal

**Make the question a first-class part of the function interface.** The pilot started from reusable summaries and demand-driven components. The change is to choose the representation of each answer according to both what the reader can distinguish and what operations remain before the answer is final.

1. **Collect questions.** Start with pure, acyclic selectors. Extract constants, repeated formal identities and the requested output component. Normalize identities by first occurrence, so callers with different local names share questions. Only treat repeated reads as equal when their semantics justify it.
2. **Measure collisions.** For a finite input family, group helpers by their actual exported descriptions. Find the smallest caller that distinguishes two members. Repeat at successive boundaries, including the caller projection. This identifies where an improvement is possible.
3. **Choose how to answer.** A cold caller may need one projection of a callee body. Many distinct callers may justify a reusable relation, such as a reduced decision diagram. When memory is tight, compile a small set of conservative answers. Choose using measured construction cost, repeated read cost, retained bytes, and false positives at fixed recall.
4. **Separate iteration from publication.** Keep a representation with a valid join while solving a strongly connected component. Once stable, build a more precise export for a given storage budget using the richer retained facts or a fresh checked reconstruction. A lossy summary cannot recreate facts already discarded. Never feed the more flexible export back into the cycle as though it were a join.
5. **Make absence expensive to claim.** A positive needs a compatible witness. A negative requires coverage of all compatible alternatives. Missing models, opaque effects, exhausted budgets and incomplete recursion produce an unknown outcome. In a pilot, keep ordinary Nyx output unchanged and log the proposed answer beside it.

### What two bits buy

For a mixed helper, suppose Nyx can add only two bits to its edge-order-independent summary. That gives four reusable answers. Each answer is a conservative set of settings where the marker might be returned. The caller knows its own feasible settings. It reports a possibility when the two sets overlap.

I searched all **2,699,004** relevant four-answer families, including every family closed under intersections with the empty set available separately. All rows below are exact finite calculations per language. The codebook, selector representation, construction cost and shared decoder are outside the two-bit budget.

| Representation | False positives | Change from the original 2,348 |
| --- | ---: | ---: |
| Best two individually remembered leaves | 2,031 | 🟢 317 fewer |
| Best intersection-closed family | 1,910 | 🟢 438 fewer |
| Best unrestricted conservative family | 1,847 | 🟢 501 fewer |

The unrestricted winner can **withdraw** a possible leaf when the input grows. In a recursive computation that can invalidate the usual monotonicity argument. The closed winner passed all 65,536 pairwise join checks. Requiring closure cost 63 extra false positives in this example. [The proof](METHODS.md#when-monotonicity-costs-exponentially-many-messages) gives a family where preserving the same number of exact negative answers requires exponentially more distinct messages under monotonicity.

An exact eight-leaf mask fits in one byte. The practical test is whether the distinction persists for real interfaces whose exact representations are too large to keep.

## Follow-up experiments and open questions

### 1. Send many parameter probes at once

The [second pilot](pool.rs) borrows [nonadaptive group testing](https://arxiv.org/abs/1902.06002). Assign each of 70 logical inputs a different four-element subset of eight probes. In a synthetic string-copy function, replace each logical input by the concatenation of its four probe inputs. Then read which of the eight probe positions reach the return in Nyx's SSA summary.

Per language, the ordinary `param_to_return` field identified **8 of 70** singleton contributors exactly. The transformed version identified **70 of 70**. The coarse `propagating_params` field on its own identified zero exactly for this copy-through-local shape. These counts measure individual summary fields. Other engine paths could recover a missing association. The transformed programs do more work per probe.

In the original algebraic simulation of all 2,415 two-contributor pairs, the candidate set had 5, 15, 35 or 70 members. The [checked pooling experiment](EXPERIMENTS.md#which-inputs-can-return-red) now tests an explicit union-preservation condition, falls back to individual probes on ambiguity and compares against a bitset. It uses a separate synthetic color model.

### 2. Cache what would change an answer

A reader that needs a Boolean answer may be able to reuse it after the helper changes. For “yes,” record up to two independent supporting leaves. For “no,” cover every leaf the caller could select. I simulated all directed single-leaf flips in the finite grammar.

| Invalidation policy | Questions reopened out of 75,776 |
| --- | ---: |
| Any helper edit | 75,776 |
| Edit touches a feasible leaf | 🟢 23,040 |
| One witness for yes, full support for no | 🟢 11,127 |
| Up to two witnesses for yes, full support for no | 🟢 8,080 |
| Answers that actually changed | 8,080 |

These counts simulate individual, independent edits. The [current proof table](IMPLEMENTATION.md#reusing-a-boolean-answer) rechecks Boolean answers during publication. The first row is a hypothetical baseline. Nyx already tracks lookup results and body shapes. A count of alternative derivations is an important [database baseline](https://www.cs.umd.edu/projects/hermes/publications/abstracts/mvi.html). The research question is whether compact proofs can preserve **both** the answer and the evidence users see. A moved source span, changed resolution set or lost primary witness can require fresh output even when the Boolean stays true. Compare each replay against a cold scan with [Nyx's existing verification path](../../src/commands/incremental.rs).

### 3. Let equivalent programs design a better intermediate representation

The [ten-language integration test](../../tests/adaptive_summaries.rs) pairs a selector with an equivalent guard inversion and a variant that swaps only the returns. A further experiment could generate additional spellings of one pure computation in multiple languages. Include the same logic as a nested return, a join followed by a return, and an extracted helper. Pair each with a near neighbor that changes exactly one observable decision. A candidate representation must merge equivalent spellings **and** separate the neighbor. Seek the smallest additional SSA fact that satisfies both constraints. Require an independent semantic check for any proposed rewrite.

[Equivalence modulo taint](https://repositum.tuwien.at/handle/20.500.12708/231607) already tests analyzers with variants. [E-graphs with abstract interpretation](https://arxiv.org/abs/2205.14989) already combine equivalent expressions with analysis. The proposed experiment uses the disagreements to synthesize a missing field in a shared frontend contract. Freeze the field design before evaluating a third language and an unseen syntax family. Reject it if gains disappear on either.

### 4. Infer which missing assumption matters most

An unresolved helper may copy, discard or transform its input. The [controlled hide/reveal experiment](EXPERIMENTS.md#which-contract-should-be-revealed-next) ranks clarifications by the expected number of newly settled color questions. It compares this policy with call frequency and distinct caller count on two synthetic graphs.

[Reasoning about unknowns](https://www.cs.utexas.edu/~tdillig/cacm.pdf) is established work. The new bet is to use Nyx's record of absent lookups as the candidate set and measure the value of resolving each one across a project. Test by hiding known contracts in benign fixtures, then revealing them under a fixed budget. Compare to frequency and call-graph degree. An inferred contract alone should never authorize suppression.

## What would make this a paper

I would call the paper **The Cost of Monotonicity in Bounded Function Summaries**. The strongest contribution would combine a separation theorem, a method to find and quantify actual collisions, and an implementation that chooses when to use different representations. The pilot provides evidence for the first two. The implementation still needs evaluation on independent projects.

I would start with one-guard helpers in a shadow run. Record how often actual callers distinguish outcomes, how much time is spent constructing answers, and whether existing models can establish the required premises. Use separate projects for tuning and evaluation, and hold out an entire frontend. Report abstentions and cases with no recognized source or observation separately.

Compare against Nyx with adaptive summaries disabled, constant specialization, equality-aware specialization, bounded disjunction, decision diagrams, ordinary demand-driven memoization and a richer single representation at the same **total** memory budget. Include evidence comparison, cold and edit workloads, peak memory, latency distribution, recursion iterations, disagreements and the cost of rechecking negative proofs. Count independent helpers and projects alongside call sites.

**Stop conditions.** If the relevant collisions are rare, publish the diagnostic method and leave the engine alone. If a simple relation fits and wins, use it. If the dual representation cannot beat that baseline at equal memory and recall, retire the architectural claim. A single incorrect “proved absent” decision in the supported fragment blocks using that proof for suppression.

The literature reviewed here establishes substantial prior art. The priority of the separation argument and the proposed design remains open. A submission needs independent review and held-out results.
