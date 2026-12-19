"""Measure the local Nyx CLI against a fixed Python, Rust and Cargo workload."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import closing


FIXTURE = Path(__file__).resolve().parents[2] / "tests/fixtures/performance_review"
MODES = {"off": ["--no-performance"], "default": [], "full": ["--performance"]}
LOOPS = {
    ".py": """

def missing(orders: list, customers: list):
    known = customers
    return [order for order in orders if order not in known]


def indexed(orders: list, by_id: dict):
    for order in orders:
        if order in by_id:
            return by_id.get(order)
    return None
""",
    ".rs": """
pub fn missing(orders: &[usize], customers: &[usize]) -> usize {
    orders.iter().filter(|order| !customers.contains(*order)).count()
}

pub fn indexed(orders: &[usize], by_id: &std::collections::HashMap<usize, usize>) -> Option<usize> {
    for order in orders {
        if let Some(id) = by_id.get(order) {
            return Some(*id);
        }
    }
    None
}
""",
}


def copy_source(path, dest, workload):
    shutil.copyfile(path, dest)
    if workload == "loops":
        with dest.open("a") as out:
            out.write(LOOPS[path.suffix])


def isolated_environment(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("NYX_")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / "config"),
               XDG_DATA_HOME=str(home / "data"), NO_COLOR="1", RAYON_NUM_THREADS="4")
    return env


def capture_reports(binary, modes, workload="original"):
    """Preserve the real CI exit status and JSON for an unscaled fixture."""
    reports = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        env = isolated_environment(root)
        project = root / "app"
        shutil.copytree(FIXTURE, project)
        if workload == "loops":
            for path in FIXTURE.iterdir():
                if path.suffix in LOOPS:
                    copy_source(path, project / path.name, workload)
        for mode in modes:
            flags = MODES[mode]
            args = [binary, "scan", project, "--index", "off", "--no-verify",
                    "--quiet", "--format", "json", "--fail-on", "LOW", *flags]
            run = subprocess.run(args, cwd=project, env=env, stdout=subprocess.PIPE)
            if run.returncode not in (0, 1):
                raise subprocess.CalledProcessError(run.returncode, args)
            report = json.loads(run.stdout.replace(os.fsencode(project) + b"/", b""))
            # The hash includes the absolute temporary root. The Rust CLI test
            # compares it across runs with a shared root.
            for item in report["findings"] + report.get("performance_advisories", []):
                del item["stable_hash"]
            reports[mode] = {"exit": run.returncode, "report": report}
    return reports


def scan(binary, project, env, mode, index):
    args = [binary, "scan", project, "--no-verify", "--quiet", "--format", "json",
            "--index", index, *MODES[mode]]
    # wait4 accounts for this child alone. Cumulative child usage would retain
    # the largest process across every subsequent sample.
    with tempfile.TemporaryFile() as output:
        start = time.perf_counter_ns()
        with subprocess.Popen(args, cwd=project, env=env, stdout=output) as child:
            _, status, usage = os.wait4(child.pid, 0)
            elapsed = time.perf_counter_ns() - start
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, args)
        output.seek(0)
        report = json.load(output)
    rss = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
    return report, elapsed, rss


def index_stats(home, edited, indexed):
    databases = list(home.rglob("app.sqlite"))
    if not indexed:
        if databases:
            raise ValueError("Unindexed scan created a project index")
        return 0, None
    database, = databases
    size = sum(f.stat().st_size for f in database.parent.glob("app.sqlite*"))
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("SELECT hash FROM files WHERE path = ?", (str(edited),)).fetchone()
        if not row or not row[0]:
            raise ValueError("Missing indexed source")
    return size, row[0]


def measure(binary, root, mode, copies, workload="original"):
    project = root / "app"
    home = root / "home"
    project.mkdir()
    home.mkdir()
    env = isolated_environment(home)
    for path in sorted(FIXTURE.iterdir()):
        if path.suffix in (".py", ".rs"):
            for i in range(copies):
                copy_source(path, project / f"{path.stem}_{i}{path.suffix}", workload)
        else:
            shutil.copyfile(path, project / path.name)
    # Exclude first-run configuration creation from the measured processes.
    subprocess.run([binary, "config", "path"], cwd=project, env=env,
                   stdout=subprocess.DEVNULL, check=True)

    edited = project / "worker_0.py"
    for case in ("unindexed", "cold", "warm", "edit"):
        if case == "edit":
            edited.write_text(edited.read_text().replace("time.sleep(1)", "pass"))
        index = "off" if case == "unindexed" else "auto"
        report, elapsed, rss = scan(binary, project, env, mode, index)
        size, digest = index_stats(home, edited, index == "auto")
        if case == "unindexed":
            reference = report
        elif case == "edit":
            if digest == previous:
                raise ValueError("The index did not record the one-file edit")
            # Compare all output, including any changes to which LOWs are shown.
            if report != scan(binary, project, env, mode, "off")[0]:
                raise ValueError("Edited output differs from a clean scan")
        elif report != reference:
            raise ValueError(f"{case} output differs from a clean scan")
        previous = digest
        yield dict(mode=mode, case=case, elapsed_ns=elapsed, peak_rss_bytes=rss,
                   index_bytes=size, findings=len(report["findings"]),
                   suggestions=len(report.get("performance_advisories", [])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--copies", type=int, default=32)
    parser.add_argument("--workload", choices=["original", "loops"], default="original")
    parser.add_argument("--legacy", action="store_true",
                        help="Skip --no-performance for the original opt-in binary")
    args = parser.parse_args()
    if sys.platform not in ("darwin", "linux"):
        parser.error("Peak RSS accounting supports macOS and Linux")
    if args.samples < 1 or args.copies < 1:
        parser.error("Require at least one sample and one copy")
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    selected = ["default", "full"] if args.legacy else list(MODES)
    reports = capture_reports(binary, selected, args.workload)
    samples = []
    for number in range(args.samples):
        modes = selected.copy()
        if number % 2:
            modes.reverse()
        for mode in modes:
            with tempfile.TemporaryDirectory() as tmp:
                for row in measure(binary, Path(tmp).resolve(), mode, args.copies, args.workload):
                    samples.append(dict(sample=number + 1, **row))
    if digest != hashlib.sha256(binary.read_bytes()).hexdigest():
        raise ValueError("Scanner changed during measurement")
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "reports.json").write_text(json.dumps(reports, indent=2) + "\n")
    with (args.output / "samples.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(samples[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(samples)
    summary = dict(platform=platform.system(), architecture=platform.machine(),
                   binary_sha256=digest, samples=args.samples, copies=args.copies,
                   workload=args.workload, medians={})
    for mode, case in dict.fromkeys((s["mode"], s["case"]) for s in samples):
        subset = [s for s in samples if (s["mode"], s["case"]) == (mode, case)]
        summary["medians"][f"{mode}/{case}"] = {
            field: statistics.median(s[field] for s in subset)
            for field in ("elapsed_ns", "peak_rss_bytes", "index_bytes", "findings", "suggestions")
        }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
