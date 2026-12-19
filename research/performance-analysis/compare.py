"""Compare automatic and disabled scans from one or more measure.py batches."""

import argparse
import csv
import json
from pathlib import Path
from statistics import median


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batches", type=Path, nargs="+")
    args = parser.parse_args()
    pairs = {}
    expected = None
    for batch in args.batches:
        summary = json.loads((batch / "summary.json").read_text())
        reports = json.loads((batch / "reports.json").read_text())
        run = (summary["binary_sha256"], summary["copies"], summary.get("workload", "original"), reports)
        if expected is not None and run != expected:
            raise ValueError("Batches must use the same binary, workload and reports")
        expected = run
        with (batch / "samples.csv").open() as source:
            rows = list(csv.DictReader(source))
        for case in ("unindexed", "cold", "warm", "edit"):
            for number in range(1, summary["samples"] + 1):
                sample = [r for r in rows if r["case"] == case and int(r["sample"]) == number]
                modes = {r["mode"]: r for r in sample}
                if len(sample) != 3 or set(modes) != {"off", "default", "full"}:
                    raise ValueError(f"Incomplete sample {number} in {batch} ({case})")
                pairs.setdefault(case, []).append(modes)

    # Compare adjacent measurements within each round to limit drift when
    # the same machine runs at substantially different speeds over time.
    for case, rounds in pairs.items():
        print(f"{case} ({len(rounds)} rounds)")
        for key, unit, scale in [("elapsed_ns", "ms", 1e6),
                                 ("peak_rss_bytes", "MiB", 2**20),
                                 ("index_bytes", "KiB", 1024)]:
            if case == "unindexed" and key == "index_bytes":
                continue
            off, auto, full = [[int(r[m][key]) for r in rounds]
                               for m in ("off", "default", "full")]
            delta = median((b / a - 1) * 100 for a, b in zip(off, auto))
            times = [median(group) / scale for group in (off, auto, full)]
            print(f"  {unit}: off {times[0]:.2f}, auto {times[1]:.2f}, "
                  f"full {times[2]:.2f}, paired auto vs off {delta:+.2f}%")


if __name__ == "__main__":
    main()
