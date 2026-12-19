"""Check the documented copy counts and the corresponding Nyx findings.

The only executed workload is the pair of functions defined in this file.
The counters track logical element references, independent of allocator capacity.
"""

import argparse
import inspect
import json
from pathlib import Path
import subprocess
import tempfile

from measure import isolated_environment


def rebuild(rows: list[int]):
    values = []
    copied = 0
    for row in rows:
        values = values + [row]
        copied += len(values)
    return values, copied


def append(rows: list[int]):
    values = []
    for row in rows:
        values.append(row)
    return values


def check(binary):
    # Keep the counting instrumentation out of the scanned function. The
    # extra reference to values could otherwise represent a saved snapshot.
    source = inspect.getsource(rebuild).replace("    copied = 0\n", "")
    source = source.replace("        copied += len(values)\n", "").replace("return values, copied", "return values")
    with tempfile.TemporaryDirectory() as home:
        root = Path(home).resolve() / "sample"
        root.mkdir()
        (root / "collect.py").write_text(source + "\n" + inspect.getsource(append))
        report = json.loads(subprocess.check_output(
            [binary, "scan", root, "--performance", "--all", "--index", "off",
             "--no-verify", "--quiet", "--format", "json"],
            cwd=root, env=isolated_environment(root.parent),
        ))
    [finding] = report["findings"]
    work = finding["evidence"]["performance"]
    assert finding["id"] == "perf.python.growing_concatenation"
    assert work["function"] == "rebuild"
    assert work["work_bound"] == "len(rows) × (len(rows) + 1) / 2"
    assert work["work_unit"] == "elements copied"

    print("rows  references copied by concatenation")
    for n in (0, 1, 8, 100, 1000, 4000):
        rows = [i % 19 - 5 for i in range(n)]
        original, count = rebuild(rows)
        assert original == append(rows) == rows
        assert count == n * (n + 1) // 2
        print(f"{n:4}  {count:9}")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/nyx"))
    check(parser.parse_args().binary.resolve(strict=True))
