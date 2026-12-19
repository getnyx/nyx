"""Sample fixed Python membership workloads and compare their CPU profiles with Nyx.

Run python3 -B research/performance-analysis/cpu_example.py --binary target/debug/nyx
on a POSIX host. Times include sampler overhead. Python may defer signal delivery
until the next bytecode boundary, so stack attribution is approximate.
Hotspots pool all runs. The comparison uses mean sampled CPU time per run,
which excludes the interval after the last signal.
"""

import argparse
import json
from pathlib import Path
import platform
import runpy
import signal
import statistics
import subprocess
import tempfile
import time


LINEAR = """def missing(rows: list, keys: list):
    known = keys
    result = []
    for row in rows:
        if row not in known:
            result.append(row)
    return result


def batch(rows, keys, repeats):
    total = 0
    for _ in range(repeats):
        total += len(missing(rows, keys))
    return total
"""
SOURCES = {"list": LINEAR, "set": LINEAR.replace("known = keys", "known = set(keys)")}
RUNS = 3
BATCHES = 6000
INTERVAL_MS = 1
WORKLOAD = f"missing-v1, {BATCHES} batches, 4000 rows (17*i mod 20), keys 0..9"
ENVIRONMENT = (
    f"{platform.system()} {platform.machine()} {platform.python_implementation()} "
    f"{platform.python_version()}, single thread, ITIMER_PROF {INTERVAL_MS} ms"
)


def capture(source, output):
    # Only the fixed module just written into our private temporary directory runs.
    module = runpy.run_path(str(source))
    rows = [(17 * i) % 20 for i in range(4000)]
    keys = list(range(10))
    expected = [row for row in rows if row >= 10]
    for items, known, want in [
        ([], [1], []), ([1], [], [1]), ([3, 1, 3, 2], [1, 1], [3, 3, 2]),
        (rows, keys, expected),
    ]:
        if module["missing"](items, known) != want:
            raise ValueError("Membership changed row order, duplicates or values")

    result, metrics = sample_cpu(
        str(source), output, lambda: module["batch"](rows, keys, BATCHES)
    )
    if result != BATCHES * len(expected):
        raise ValueError("Unexpected batch result")
    return metrics


def sample_cpu(filename, output, work):
    """Record process CPU intervals for a single fixed, single-threaded workload."""
    frames = {}
    samples = []
    weights = []

    def sample(_signum, frame):
        nonlocal previous
        now = time.process_time_ns()
        if now <= previous:
            return
        stack = []
        while frame and frame.f_code.co_filename == filename:
            location = (frame.f_code.co_name, frame.f_lineno)
            stack.append(frames.setdefault(location, len(frames)))
            frame = frame.f_back
        samples.append(stack[::-1])
        weights.append(now - previous)
        previous = now

    # Use actual process CPU deltas. The final partial interval has no sampled stack.
    handler = signal.signal(signal.SIGPROF, sample)
    try:
        start = previous = time.process_time_ns()
        signal.setitimer(signal.ITIMER_PROF, INTERVAL_MS / 1000, INTERVAL_MS / 1000)
        result = work()
    finally:
        signal.setitimer(signal.ITIMER_PROF, 0)
        elapsed = time.process_time_ns() - start
        signal.signal(signal.SIGPROF, handler)
    if not samples:
        raise RuntimeError("No SIGPROF samples received")

    sampled = sum(weights)
    output.write_text(json.dumps({
        "$schema": "https://www.speedscope.app/file-format-schema.json",
        "shared": {"frames": [
            dict(name=name, file=Path(filename).name, line=line) for name, line in frames
        ]},
        "profiles": [{
            "type": "sampled", "name": output.name, "unit": "nanoseconds",
            "startValue": 0, "endValue": sampled, "samples": samples, "weights": weights,
        }],
    }))
    return result, dict(process_cpu_ns=elapsed, sampled_cpu_ns=sampled, samples=len(samples))


def summarize(name, runs, profile):
    if (profile["status"] != "ready" or profile["runs"] != RUNS
            or profile["total_ns"] != sum(r["sampled_cpu_ns"] for r in runs)
            or profile["samples"] != sum(r["samples"] for r in runs)):
        raise ValueError(profile)
    fields = ("function", "exclusive_ns", "inclusive_ns", "rule_ids")
    hotspots = [{key: h[key] for key in fields} for h in profile["hotspots"]]
    missing, = [h for h in hotspots if h["function"] == "missing"]
    linked = "perf.python.repeated_linear_search" in missing["rule_ids"]
    if not missing["exclusive_ns"] or linked != (name == "list"):
        raise ValueError(profile)
    return dict(
        runs=runs,
        process_cpu_stdev_ns=round(statistics.stdev(r["process_cpu_ns"] for r in runs)),
        hotspots=hotspots,
        unattributed_ns=profile["unattributed_ns"],
    )


def experiment(binary, home):
    root = home / "project"
    root.mkdir()
    source = root / "membership.py"
    env = dict(HOME=str(home), XDG_CONFIG_HOME=str(home / "config"),
               XDG_DATA_HOME=str(home / "data"), NO_COLOR="1")

    def nyx(*args):
        return subprocess.check_output([binary, *args], cwd=home, env=env)

    runs = {name: [] for name in SOURCES}
    paths = {name: [] for name in SOURCES}
    for i in range(RUNS):
        for name in (SOURCES if i % 2 == 0 else reversed(SOURCES)):
            source.write_text(SOURCES[name])
            path = root / f"{name}-{i + 1}.speedscope.json"
            runs[name].append(capture(source, path))
            paths[name].append(path.name)

    report = dict(workload=WORKLOAD, environment=ENVIRONMENT)
    current = root / "run.nyx-cpu.json"
    baseline = root / "before.json"
    for name, code in SOURCES.items():
        # Bind each group of captures to the exact source used for that variant.
        source.write_text(code)
        first, *rest = paths[name]
        args = ["cpu-profile", first, "--root", root, "--workload", WORKLOAD,
                "--environment", ENVIRONMENT]
        for path in rest:
            args.extend(["--repeat", path])
        if name == "set":
            args.extend(["--before", baseline.name])
        manifest = nyx(*args)
        current.write_bytes(manifest)
        if name == "list":
            baseline.write_bytes(manifest)
        result = json.loads(nyx("scan", root, "--performance", "--mode", "cfg",
                                "--no-verify", "--all", "--quiet", "--format", "json",
                                "--index", "auto"))
        profile, = result["cpu_profiles"]
        report[name] = summarize(name, runs[name], profile)
        if name == "set":
            report["comparison"] = profile["comparison"]

    comparison = report["comparison"]
    before = statistics.mean(r["sampled_cpu_ns"] for r in runs["list"])
    after = statistics.mean(r["sampled_cpu_ns"] for r in runs["set"])
    if (comparison["before_ns"] != round(before) or comparison["after_ns"] != round(after)
            or abs(comparison["change_percent"] - (after - before) / before * 100) > 0.000051
            or not comparison["uncertainty"]):
        raise ValueError(comparison)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    binary = parser.parse_args().binary.resolve(strict=True)
    if not hasattr(signal, "ITIMER_PROF"):
        raise SystemExit("This example requires a POSIX process CPU timer.")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(experiment(binary, Path(tmp).resolve()), indent=2))
