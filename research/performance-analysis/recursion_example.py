"""Count paths up n stairs using one- and two-step moves, with and without caching."""

import argparse
import functools
import inspect
import json
from math import comb
from pathlib import Path
import subprocess
import sys
import tempfile

from measure import MODES, isolated_environment


def count_paths(n: int) -> int:
    if n <= 1:
        return 1
    return count_paths(n - 1) + count_paths(n - 2)


@functools.lru_cache(maxsize=3)
def cached_paths(n: int) -> int:
    if n <= 1:
        return 1
    return cached_paths(n - 1) + cached_paths(n - 2)


def check(binary):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        root = home / "source"
        root.mkdir()
        (root / "stairs.py").write_text(
            "import functools\n\n" + inspect.getsource(count_paths) + "\n"
            + inspect.getsource(cached_paths)
        )
        for mode, flags in MODES.items():
            report = json.loads(subprocess.check_output(
                [binary, "scan", root, "--all", "--no-verify", "--index", "off",
                 "--format", "json", "--quiet", *flags],
                cwd=home, env=isolated_environment(home),
            ))
            findings = report["findings"] + report.get("performance_advisories", [])
            hits = [d for d in findings if d["id"].startswith("perf.")]
            if mode != "full":
                assert not hits, (mode, hits)
                continue
            assert len(hits) == 1, hits
            assert hits[0]["id"] == "perf.python.overlapping_recursion", hits
            work = hits[0]["evidence"]["performance"]
            assert work["function"] == "count_paths", work
            recursion = work["recursion"]
            assert recursion["parameters"] == ["n"], recursion
            assert [b["decrements"] for b in recursion["branches"]] == [[1], [2]], recursion
            assert recursion["paths"] == [[0, 1], [1, 0]], recursion
            assert recursion["shared_arguments"] == ["n - 3"], recursion


def measured(run, n):
    # Count entries to the Python body. Cache hits skip this frame.
    body = inspect.unwrap(run).__code__
    count = 0

    def observe(frame, event, arg):
        nonlocal count
        if event == "call" and frame.f_code is body:
            count += 1

    previous = sys.getprofile()
    sys.setprofile(observe)
    try:
        return run(n), count
    finally:
        sys.setprofile(previous)


def samples():
    results = []
    for n in (0, 1, 2, 3, 5, 10, 15, 20, 25):
        cached_paths.cache_clear()
        original, before = measured(count_paths, n)
        cached, after = measured(cached_paths, n)
        # With k double steps, choose their positions among n - k moves.
        paths = sum(comb(n - k, k) for k in range(n // 2 + 1))
        assert original == cached == paths
        # The original call tree has one leaf per path and two children per branch.
        assert before == 2 * paths - 1
        assert after == cached_paths.cache_info().misses == (n + 1 if n > 1 else 1)
        assert cached_paths.cache_info().currsize == min(after, 3)
        results.append(dict(stairs=n, paths=paths, original_bodies=before, cached_bodies=after))
    return results


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O for validation.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    check(parser.parse_args().binary.resolve(strict=True))
    print(json.dumps(samples(), indent=2))
