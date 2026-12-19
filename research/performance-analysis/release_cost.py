"""Pair release scans with performance disabled, automatic and optionally a reference.

Use --legacy for the original opt-in scanner or --reference-off for a later
reference. Supply the Express checkout from .github/workflows/performance.yml.
For a quick local check use --workloads python rust --copies 2 --samples 1.
"""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import stat
from statistics import median
import subprocess
import sys
import tempfile
import time
from contextlib import closing

import measure


WORKLOADS = ("express", "python", "rust", "original")
CASES = ("unindexed", "cold", "warm", "edit", "build", "prebuilt")
LOG = "nyx_scanner::commands::scan[{reused}]=info"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(project):
    files = {str(p.relative_to(project)): sha256(p)
             for p in sorted(project.rglob("*")) if p.is_file()}
    return hashlib.sha256(json.dumps(files).encode()).hexdigest()


def prepare_project(project, workload, args):
    if workload == "express":
        shutil.copytree(args.corpus, project, ignore=shutil.ignore_patterns(".git"))
        source = project / "lib/utils.js"
        source.chmod(source.stat().st_mode | stat.S_IWUSR)
        old = b"exports.normalizeType = function(type){\n"
        new = old + b"  type = type.trim();\n"
        if source.read_bytes().count(old) != 1:
            raise ValueError("Expected the pinned Express normalizeType implementation")
    else:
        project.mkdir()
        suffixes = {"python": (".py",), "rust": (".rs",), "original": (".py", ".rs")}
        for path in sorted(measure.FIXTURE.iterdir()):
            if path.suffix in suffixes[workload]:
                for i in range(args.copies):
                    dest = project / f"{path.stem}_{i}{path.suffix}"
                    measure.copy_source(path, dest, "original" if workload == "original" else "loops")
            elif workload == "original":
                shutil.copyfile(path, project / path.name)
        if workload == "rust":
            source = project / "payload_0.rs"
            old, new = b".clone().len()", b".len()"
        else:
            source = project / "worker_0.py"
            old, new = b"time.sleep(1)", b"pass"
    original = source.read_bytes()
    edited = original.replace(old, new)
    if edited == original:
        raise ValueError(f"Expected one changed file in {workload}")
    return source, original, edited


def prepare_state(binary, project, home, *, build_off=False):
    home.mkdir()
    env = dict(measure.isolated_environment(home), XDG_CACHE_HOME=str(home / "cache"),
               RUST_LOG="error")
    # Exclude config creation from the measured commands. Index build has
    # no --no-performance switch, so apply its equivalent only to this home.
    config = Path(subprocess.check_output([binary, "config", "path"], cwd=project,
                                          env=env, text=True).strip()).resolve()
    if not config.is_relative_to(home):
        raise ValueError(f"Config outside isolated home: {config}")
    override = config / "nyx.local" if build_off else None
    if override:
        override.write_text("[advisory]\nperformance = false\n")
    return env, override


def timed(command, project, env):
    # wait4 gives this process's own peak, independent of previous children.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        start = time.perf_counter_ns()
        with subprocess.Popen(command, cwd=project, env=env, stdout=output, stderr=errors) as child:
            _, status, usage = os.wait4(child.pid, 0)
            elapsed = time.perf_counter_ns() - start
            child.returncode = os.waitstatus_to_exitcode(status)
        errors.seek(0)
        log = errors.read().decode(errors="replace")
        if child.returncode:
            sys.stderr.write(log)
            raise subprocess.CalledProcessError(child.returncode, command)
        output.seek(0)
        rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        return output.read(), log, elapsed, rss


def cache_stats(case, log):
    if case in ("unindexed", "build"):
        return None, None
    counts = dict(re.findall(r"\b(reused|analysed)\s*[:=]\s*(\d+)\b", log))
    if counts.keys() != {"reused", "analysed"}:
        raise ValueError(f"{case} missing pass 2 counts: {log}")
    reused, analysed = int(counts["reused"]), int(counts["analysed"])
    if case in ("warm", "edit") and not reused:
        raise ValueError(f"{case} had no cache hits")
    if (case == "cold" and reused) or (case != "warm" and not analysed):
        raise ValueError(f"Unexpected {case} pass 2 counts: {counts}")
    return reused, analysed


def check_index(home, project, source, case, hashes):
    databases = list(home.rglob(f"{project.name}.sqlite"))
    if case == "unindexed":
        if databases:
            raise ValueError("Unindexed scan created an index")
        return 0, None
    database, = databases
    size = sum(p.stat().st_size for p in database.parent.glob(database.name + "*"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        files = dict(db.execute("SELECT path, hash FROM files"))
    path = str(source)
    if not files.get(path):
        raise ValueError(f"Missing indexed source {path}")
    edited = case == "edit"
    if hashes.setdefault(edited, files) != files:
        raise ValueError(f"{case} indexed different file hashes")
    if edited:
        original = hashes[False]
        changed = {p for p in files.keys() | original.keys() if files.get(p) != original.get(p)}
        if changed != {path}:
            raise ValueError("Index did not record exactly the one-file edit")
    return size, files[path].hex()


def normalize(report):
    # Preserve duplicates, evidence and stable hashes. The project path is
    # identical across every mode and sample of the same workload.
    if not isinstance(report["findings"], list):
        raise ValueError("Missing findings list")
    for key in ("chains", "findings", "performance_advisories"):
        if key in report:
            report[key].sort(key=lambda item: json.dumps(item, sort_keys=True))
    return report


def check_report(report, mode, case, expected, sites):
    suggestions = report.get("performance_advisories", [])
    edited = case == "edit"
    actual = sorted((item["path"], item["line"], item["id"]) for item in suggestions)
    wanted = sites[edited] if mode == "auto" else []
    if actual != wanted:
        raise ValueError(f"{mode}/{case} expected {len(wanted)} matching sites, got {len(actual)}"
                         f" (missing {set(wanted) - set(actual)}, unexpected {set(actual) - set(wanted)})")
    if case == "unindexed":
        expected.setdefault((mode, False), report)
    if expected[mode, edited] != report:
        raise ValueError(f"{mode}/{case} differs from a clean scan")
    ordinary = {k: v for k, v in report.items() if k != "performance_advisories"}
    if expected.setdefault(("ordinary", edited), ordinary) != ordinary:
        raise ValueError(f"Ordinary report changed in {mode}/{case}")
    return len(report["findings"]), len(suggestions)


def orders(modes):
    # Each order and its reverse form a pair. Three pairs cover all six
    # possible orders, balancing every position and immediate predecessor.
    if len(modes) == 2:
        return [modes, modes[::-1]]
    return [order for i in range(3)
            for order in (modes[i:] + modes[:i], (modes[i:] + modes[:i])[::-1])]


def benchmark(args, workload, binaries, root, metadata):
    project = root / ("express" if workload == "express" else "app")
    source, original, edited = prepare_project(project, workload, args)
    metadata.update(source_sha256=inventory(project), edit_path=str(source.relative_to(project)),
                    edited_file_sha256=hashlib.sha256(edited).hexdigest())
    sites = {False: []}
    if workload != "express":
        # Rust buffer clones are available only in full review.
        sites[False] = sorted((str(path), 9, "perf.python.blocking_sleep")
                              for path in project.glob("*.py"))
    sites[True] = [site for site in sites[False] if site[0] != str(source)]
    expected, hashes = {}, {}
    # One untimed clean edit per mode is sufficient since every repetition
    # uses the same absolute paths and the exact same bytes.
    source.write_bytes(edited)
    for mode, (binary, setting) in binaries.items():
        env, _ = prepare_state(binary, project, root / mode)
        expected[mode, True] = normalize(measure.scan(binary, project, env, setting, "off")[0])
    source.write_bytes(original)
    schedule = orders(list(binaries))
    for i in range(args.samples):
        order = schedule[i % len(schedule)]
        print(f"{workload} {i + 1}/{args.samples}  {' '.join(order)}", file=sys.stderr, flush=True)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            states = {}
            for case in CASES:
                if case == "edit":
                    source.write_bytes(edited)
                if case == "build":
                    source.write_bytes(original)
                for position, mode in enumerate(order, 1):
                    binary, setting = binaries[mode]
                    if case in ("unindexed", "build"):
                        home = Path(tmp) / f"{case}-{mode}"
                        off = case == "build" and setting == "off"
                        states[mode] = prepare_state(binary, project, home, build_off=off)
                    env, override = states[mode]
                    if case == "build":
                        command = [binary, "index", "build", project]
                    else:
                        index = "off" if case == "unindexed" else "auto"
                        command = [binary, "scan", project, "--mode", "full", "--no-verify",
                                   "--index", index, "--format", "json", *measure.MODES[setting]]
                        env = dict(env, RUST_LOG=LOG)
                    output, log, elapsed, rss = timed(command, project, env)
                    if case == "build" and override:
                        override.unlink()  # Time prebuilt scans with the CLI switch alone.
                    reused, analysed = cache_stats(case, log)
                    size, digest = check_index(Path(env["HOME"]), project, source, case, hashes)
                    findings = suggestions = None
                    if case != "build":
                        report = normalize(json.loads(output))
                        findings, suggestions = check_report(report, mode, case, expected, sites)
                    yield dict(workload=workload, sample=i + 1, position=position, mode=mode, case=case,
                               elapsed_ns=elapsed, peak_rss_bytes=rss, index_bytes=size,
                               reused=reused, analysed=analysed, indexed_hash=digest,
                               findings=findings, suggestions=suggestions)
    if inventory(project) != metadata["source_sha256"]:
        raise ValueError("Workload changed during measurement")


def summarize(rows, modes):
    result = {}
    for case in CASES:
        samples = {m: [r for r in rows if r["case"] == case and r["mode"] == m] for m in modes}
        metrics = ["elapsed_ns", "peak_rss_bytes"]
        if case != "unindexed":
            metrics.append("index_bytes")
        result[case] = {"medians": {
            m: {k: median(r[k] for r in group) for k in metrics} for m, group in samples.items()
        }}
        for new, base in [("auto", "off"), ("off", "reference")]:
            if base in modes:
                result[case][f"{new}_vs_{base}_paired_pct"] = {
                    k: median((r[k] / b[k] - 1) * 100 for r, b in zip(samples[new], samples[base]))
                    for k in metrics
                }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="current release binary")
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument("--legacy", type=Path, help="opt-in reference binary, default flags")
    reference.add_argument("--reference-off", type=Path, help="reference binary with --no-performance")
    parser.add_argument("--corpus", type=Path, help="pinned Express checkout")
    parser.add_argument("--workloads", nargs="+", choices=WORKLOADS, default=WORKLOADS)
    parser.add_argument("--output", type=Path, required=True, help="fresh results directory")
    parser.add_argument("--samples", type=int, default=12, help="paired rounds, ideally multiples of six")
    parser.add_argument("--copies", type=int, default=32, help="copies per fixture language")
    args = parser.parse_args()
    if sys.platform not in ("darwin", "linux"):
        parser.error("Peak RSS accounting supports macOS and Linux")
    if args.samples < 1 or args.copies < 2:
        parser.error("Use at least one sample and two copies for incremental cache reuse")
    if "express" in args.workloads and not args.corpus:
        parser.error("--corpus is required for express")
    if len(set(args.workloads)) != len(args.workloads):
        parser.error("Select each workload only once")
    binary = args.binary.resolve(strict=True)
    binaries = {"off": (binary, "off"), "auto": (binary, "default")}
    if args.legacy or args.reference_off:
        path = (args.legacy or args.reference_off).resolve(strict=True)
        binaries["reference"] = (path, "default" if args.legacy else "off")
    digests = {path: sha256(path) for path, _ in binaries.values()}
    summary = dict(platform=platform.system(), architecture=platform.machine(),
                   samples=args.samples, copies=args.copies, rayon_threads=4, workloads={},
                   binaries={m: dict(sha256=digests[p], setting=s) for m, (p, s) in binaries.items()})
    args.output.mkdir(parents=True, exist_ok=True)
    if any(args.output.iterdir()):
        parser.error("Use an empty output directory")
    with (args.output / "samples.csv").open("x", newline="") as output:
        writer = None
        for workload in args.workloads:
            metadata = summary["workloads"][workload] = {}
            rows = []
            with tempfile.TemporaryDirectory() as tmp:
                for row in benchmark(args, workload, binaries, Path(tmp).resolve(), metadata):
                    if writer is None:
                        writer = csv.DictWriter(output, fieldnames=list(row), lineterminator="\n")
                        writer.writeheader()
                    writer.writerow(row)
                    rows.append(row)
                output.flush()
            metadata["cases"] = summarize(rows, binaries)
    if any(sha256(path) != digest for path, digest in digests.items()):
        raise ValueError("Scanner changed during measurement")
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
