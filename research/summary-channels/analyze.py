"""Replay the finite experiment, check oracle bits and synthesize two-bit codes."""
from collections import Counter, defaultdict
import csv
from itertools import combinations, product
from math import comb
from pathlib import Path
import sys

TOP = 255
TABLES = range(TOP + 1)
MIXED = range(1, TOP)


def contexts():
    # Independent of the Rust generator. Produce sets of 3-bit strings.
    queries = {}
    for template in product("01pqr", repeat=3):
        indices = set()
        for vals in product("01", repeat=3):
            mapping = dict(zip("pqr", vals))
            indices.add(int("".join(mapping.get(x, x) for x in template), 2))
        queries.setdefault(sum(1 << i for i in indices), "".join(template))
    return dict(sorted(queries.items()))


def row(table, qs):
    return sum(1 << i for i, q in enumerate(qs) if q & table)


def score(predicted, oracle):
    fp = sum((predicted[t] & ~oracle[t]).bit_count() for t in TABLES)
    fn = sum((oracle[t] & ~predicted[t]).bit_count() for t in TABLES)
    return fp, fn


def audit(records, qs):
    assert [int(r["table"]) for r in records] == list(TABLES)
    oracle = [row(t, qs) for t in TABLES]
    assert [int(r["oracle"]) for r in records] == oracle
    print("queries", len(qs), "cases", len(qs)*256,
          "positive", sum(x.bit_count() for x in oracle))
    for name in ("raw_class", "edge_sorted_class"):
        groups = defaultdict(list)
        for t, rec in enumerate(records):
            groups[int(rec[name])].append(t)
        upper = [0] * 256
        for group in groups.values():
            union = 0
            for t in group:
                union |= oracle[t]
            for t in group:
                upper[t] = union
        print(name, "sizes", sorted(map(len, groups.values())),
              "minimum FP with zero FN", score(upper, oracle)[0],
              "extra bits for exactness", (max(map(len, groups.values())) - 1).bit_length())
        if name == "edge_sorted_class":
            assert set(map(tuple, groups.values())) == {(0,), tuple(MIXED), (TOP,)}
    for name in ("fast", "balanced", "deep", "constants", "relational"):
        predicted = [int(rec[name]) for rec in records]
        assert all(p < 1 << len(qs) for p in predicted)
        print(name, "FP, FN", score(predicted, oracle))
        if name == "relational":
            assert predicted == oracle


def optimize(qs):
    # Each mixed table needs one of four upper masks. TOP is forced by the
    # eight tables missing one bit. A mask covers every nonzero subset of it.
    # Sort by benefit, then count *new* covered tables by inclusion-exclusion.
    d = [sum(not t & q for q in qs) for t in TABLES]
    n = [(1 << t.bit_count()) - 1 for t in TABLES]
    order = sorted(MIXED, key=lambda t: (-d[t], t))
    free = closed = (-1, ())
    count = 0
    for i, a in enumerate(order):
        for j in range(i+1, len(order)):
            b = order[j]
            ab = a & b
            first = d[a]*n[a] + d[b]*(n[b]-n[ab])
            for c in order[j+1:]:
                count += 1
                ac, bc = a & c, b & c
                gain = first + d[c]*(n[c]-n[ac]-n[bc]+n[ab & c])
                if gain > free[0]:
                    free = gain, (a, b, c, TOP)
                if gain > closed[0]:
                    family = (0, a, b, c)
                    if ab in family and ac in family and bc in family:
                        closed = gain, (a, b, c, TOP)
    assert count == comb(254, 3)
    return free, closed


def project(masks):
    # Zero already has its own base class. Masks are in priority order.
    return [0] + [next(m for m in masks if t & m == t) for t in range(1, 256)]


def check_projection(approx):
    assert all(t & approx[t] == t for t in TABLES)
    return next(((t, u) for t in TABLES for u in TABLES
                 if t & u == t and approx[t] & ~approx[u]), None)


def fp(approx, qs):
    # Independent brute-force replay of the synthesized decoder.
    err, misses = score([row(m, qs) for m in approx], [row(t, qs) for t in TABLES])
    assert misses == 0
    return err


def verify_joins(approx):
    # The abstract join of representatives is closure of their union.
    assert check_projection(approx) is None
    assert all(approx[approx[t]] == approx[t] for t in TABLES)
    assert all(approx[t | u] == approx[approx[t] | approx[u]]
               for t in TABLES for u in TABLES)


def synthesize(qs):
    base = fp(project([TOP]), qs)
    leaves = [1 << i for i in range(8)]
    fixed = min((fp(project([TOP ^ (a | b), TOP ^ a, TOP ^ b, TOP]), qs), a, b)
                for a, b in combinations(leaves, 2))
    print("Best two individual leaves, FP and bit masks", fixed)
    print("One extra bit, best FP", base - max(
        ((1 << m.bit_count()) - 1) * sum(not q & m for q in qs) for m in MIXED))
    # Fit on all callers, then separately on just independent selectors.
    independent = [q for q, s in qs.items() if all(s.count(c) < 2 for c in "pqr")]
    tied = [q for q in qs if q not in independent]
    assert (len(independent), len(tied)) == (27, 10)
    for fit in (list(qs), independent):
        for label, (gain, masks) in zip(("free", "closed"), optimize(fit)):
            approx = project(masks)
            assert gain == fp(project([TOP]), fit) - fp(approx, fit)
            if label == "closed":
                verify_joins(approx)
            print("fit", len(fit), label, "masks", [f"{x:02x}" for x in masks],
                  "FP all, independent, tied", [fp(approx, subset)
                                               for subset in (qs, independent, tied)],
                  "monotonicity counterexample", check_projection(approx))
    # Matrix slice from the separation proof. Keep every input in the
    # domain but score only the rows with exactly one unmarked leaf.
    best = [0, 0]
    for triple in combinations(MIXED, 3):
        preserved = sum(mask.bit_count() == 7 for mask in triple)
        best[0] = max(best[0], preserved)
        if preserved > best[1] and all(
            a & b in (0, *triple) for a, b in combinations(triple, 2)
        ):
            best[1] = preserved
    assert best == [3, 2]
    print("Single missing leaf, exact negatives out of 8, free and closed", best)


def invalidate(qs):
    """Replay every directed one-leaf edit. Count Boolean questions only."""
    totals = Counter()
    for t in TABLES:
        for q in qs:
            hits = t & q
            # Zero requires all leaves in q. A yes needs just one marked
            # leaf. Two independent witnesses survive any single deletion.
            first = hits & -hits
            rest = hits ^ first
            certificate = (first | (rest & -rest)) or q
            for i in range(8):
                edit = 1 << i
                changed = bool(hits) != bool((t ^ edit) & q)
                one = bool((first or q) & edit)
                two = not bool(certificate & ~edit) if hits else bool(q & edit)
                assert not changed or one
                assert changed == two
                totals["all"] += 1
                totals["support"] += bool(q & edit)
                totals["one"] += one
                totals["two"] += two
                totals["changed"] += changed
    print("Single-leaf edit invalidations", dict(totals))


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("results.csv")
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    queries = contexts()
    assert len(queries) == 37 and len(rows) == 512
    print("Caller masks by size", sorted(Counter(q.bit_count() for q in queries).items()))
    for lang in ("py", "js"):
        print(lang)
        audit([r for r in rows if r["language"] == lang], queries)
    synthesize(queries)
    invalidate(queries)
