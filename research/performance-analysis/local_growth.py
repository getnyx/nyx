"""Count work in paired Python examples. Run with python3 -B local_growth.py.

The only code executed is the small workload defined below. Counters measure
equality calls, hash calls, elements consumed by sum, and bytes requested.
"""
from dataclasses import dataclass


@dataclass
class Counts:
    comparisons: int = 0
    hashes: int = 0
    elements: int = 0
    bytes_requested: int = 0


def measure(rows, values, reuse):
    counts = Counts()

    class Key(int):
        def __eq__(self, other):
            counts.comparisons += 1
            return int.__eq__(self, other)

        def __hash__(self):
            counts.hashes += 1
            return int.__hash__(self)

    class Weights(list):
        def __iter__(self):
            for value in super().__iter__():
                counts.elements += 1
                yield value

    customers = list(map(Key, values))
    orders = list(map(Key, rows))
    weights = Weights(values)
    known = total = scratch = None
    result = []
    for order in orders:
        if known is None:
            known = set(customers) if reuse else customers
        if not reuse or total is None:
            total = sum(weights)
        if not reuse or scratch is None:
            scratch = bytearray(len(values))
            counts.bytes_requested += len(scratch)
        if scratch:
            # Overwrite the only byte read. No previous contents escape.
            scratch[0] = order % 256
        result.append((order not in known, total * int(order), scratch[0] if scratch else None))
    return result, counts


def paired(rows, values):
    before, original = measure(rows, values, False)
    after, optimized = measure(rows, values, True)
    assert before == after
    return original, optimized


if __name__ == "__main__":
    # Hits at different positions, duplicates, misses and empty inputs.
    paired([1, 3, 1, 4], [1, 1, 2, 3])
    paired([1], [])
    print("orders customers list_eq set_hash sum_reads_before after bytes_before after")
    for n, m in [(0, 16), (16, 16), (64, 16), (64, 64), (256, 256)]:
        # Disjoint small nonnegative integers give misses and distinct hashes.
        before, after = paired(range(m, m + n), range(m))
        assert before == Counts(n * m, 0, n * m, n * m)
        assert after == (Counts(0, n + m, m, m) if n else Counts())
        print(n, m, before.comparisons, after.hashes, before.elements, after.elements,
              before.bytes_requested, after.bytes_requested)
