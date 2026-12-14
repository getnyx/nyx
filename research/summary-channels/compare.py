"""Compare two probe CSVs with matching language/table pairs, including smoke runs."""

import argparse
from collections import defaultdict
import csv
from itertools import combinations
from pathlib import Path
import sys

from analyze import TABLES, contexts, row


METHODS = ("fast", "balanced", "deep", "constants", "relational")
COLUMNS = ["language", "table", "raw_class", "edge_sorted_class", *METHODS, "oracle"]


def load(path, queries):
    data = {}
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames != COLUMNS:
            raise ValueError(f"{path} has an invalid probe header")
        for rec in reader:
            where = f"{path}:{reader.line_num}"
            lang = rec.pop("language")
            if lang not in ("py", "js") or None in rec:
                raise ValueError(f"{where} invalid language or extra columns")
            if any(not v or not v.isascii() or not v.isdecimal() for v in rec.values()):
                raise ValueError(f"{where} expected unsigned decimal fields")
            values = {k: int(v) for k, v in rec.items()}
            table = values["table"]
            key = (lang, table)
            if key in data:
                raise ValueError(f"{where} duplicate {lang} table {table}")
            if table not in TABLES or not (
                values["edge_sorted_class"] <= values["raw_class"] <= table
            ):
                raise ValueError(f"{where} invalid table or summary class")
            for name in (*METHODS, "oracle"):
                if values[name] >> len(queries):
                    raise ValueError(f"{where} extra caller bits in {name}")
            expected = row(table, queries)
            if values["oracle"] != expected or values["relational"] != expected:
                raise ValueError(f"{where} oracle or relational answer disagrees with truth mask")
            data[key] = values
    if not data:
        raise ValueError(f"{path} contains no probe rows")

    # Class IDs are the first table in each class. A filtered CSV may omit
    # that representative. Sorting edges can merge raw classes, never split one.
    canonical = {}
    for (lang, table), rec in data.items():
        for field in ("raw_class", "edge_sorted_class"):
            representative = data.get((lang, rec[field]))
            if representative and representative[field] != rec[field]:
                raise ValueError(f"{path} inconsistent {field} for {lang} table {table}")
        raw = (lang, rec["raw_class"])
        if canonical.setdefault(raw, rec["edge_sorted_class"]) != rec["edge_sorted_class"]:
            raise ValueError(f"{path} inconsistent sorted class for {lang} table {table}")
    return data


def summaries(label, records, queries):
    groups = defaultdict(list)
    for rec in records:
        groups[rec["edge_sorted_class"]].append(rec["table"])
    collisions = [group for group in groups.values() if len(group) > 1]
    print(f"  {label:<10} sorted classes={len(groups)}  collision classes={len(collisions)}"
          f"  largest={max(map(len, groups.values()))}")
    if collisions:
        # All singleton callers exist. Minimize the number of differing
        # leaves, then select a single differing leaf as the caller.
        _, a, b = min(((a ^ b).bit_count(), a, b)
                      for group in collisions for a, b in combinations(group, 2))
        q = (a ^ b) & -(a ^ b)
        hit, miss = (a, b) if a & q else (b, a)
        print(f"    caller {queries[q]} distinguishes table {hit} (yes) and table {miss} (no)")


def change(before, after):
    if before == after:
        return str(before)
    return f"{'🟢' if after < before else '🔴'} {before} → {after}"


def compare(baseline, candidate, queries):
    if baseline.keys() != candidate.keys():
        lang, table = min(baseline.keys() ^ candidate.keys())
        raise ValueError(f"unmatched {lang} table {table}")
    callers = list(queries.values())
    failed = False
    for lang in sorted({lang for lang, _ in baseline}):
        keys = sorted(key for key in baseline if key[0] == lang)
        print(f"{lang}  {len(keys)} tables × {len(queries)} callers")
        summaries("baseline", [baseline[k] for k in keys], queries)
        summaries("candidate", [candidate[k] for k in keys], queries)
        for name in METHODS:
            fp = [0, 0]
            fn = [0, 0]
            regressions = {}
            for key in keys:
                truth = row(key[1], queries)
                before, after = baseline[key][name], candidate[key][name]
                for i, answer in enumerate((before, after)):
                    fp[i] += (answer & ~truth).bit_count()
                    fn[i] += (truth & ~answer).bit_count()
                # Check individual cells so an improvement elsewhere cannot
                # conceal a lost true positive or a newly reported negative.
                for kind, bits in (("FP", after & ~before & ~truth),
                                   ("FN", before & ~after & truth)):
                    if bits and kind not in regressions:
                        caller = callers[(bits & -bits).bit_length() - 1]
                        regressions[kind] = (key[1], caller)
            print(f"  {name:<10} FP {change(*fp)}  FN {change(*fn)}")
            for kind, (table, caller) in regressions.items():
                failed = True
                print(f"🔴 {lang} {name} new {kind} at table {table}, caller {caller}",
                      file=sys.stderr)
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    queries = contexts()
    try:
        return compare(load(args.baseline, queries), load(args.candidate, queries), queries)
    except (OSError, csv.Error, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
