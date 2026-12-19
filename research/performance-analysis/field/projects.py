"""Replay pinned open source trees and compare performance reports offline.

Provide local Git repositories under --repos, named as in projects.json.
Only regular source files are materialized. No project code is run.
"""
import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
SOURCES = {".py", ".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go",
           ".java", ".php", ".rb", ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx"}
MODES = {"off": ["--no-performance"], "auto": [], "full": ["--performance"]}


def extract(data, root, drop=0):
    paths = []
    with tarfile.open(fileobj=BytesIO(data)) as archive:
        for member in archive:
            if not member.isfile():
                continue
            path = Path(*Path(member.name).parts[drop:])
            if path.is_absolute() or ".." in path.parts or path.suffix.lower() not in SOURCES:
                continue
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(archive.extractfile(member).read())
            paths.append(path)
    if not paths:
        raise ValueError("No source files")
    digest = sha256()
    for path in sorted(paths):
        digest.update(path.as_posix().encode() + b"\0")
        digest.update(sha256((root / path).read_bytes()).digest())
    return len(paths), digest.hexdigest()


def materialize(args, name, spec, root):
    if "repo" in spec:
        data = subprocess.check_output([
            "git", "-C", args.repos / name, "archive", "--format=tar", spec["revision"],
            "--", spec["scope"] or ".",
        ])
        return extract(data, root)
    data = (args.packages / spec["sha256"]).read_bytes()
    if sha256(data).hexdigest() != spec["sha256"]:
        raise ValueError("Changed package " + name)
    return extract(data, root, drop=1)


def scan(binary, home, root, index, mode, verify=False):
    env = dict(PATH=os.environ["PATH"], HOME=str(home), NO_COLOR="1", RAYON_NUM_THREADS="4",
               XDG_CONFIG_HOME=str(home / "config"), XDG_DATA_HOME=str(home / "data"),
               RUST_LOG="nyx_scanner::commands::scan[{reused}]=info")
    if verify:
        env["NYX_INCREMENTAL_VERIFY"] = "1"
    run = subprocess.run([binary, "scan", ".", "--no-verify", "--all",
                          "--format", "json", "--index", index, *MODES[mode]],
                         env=env, cwd=root, capture_output=True, timeout=360)
    if run.returncode:
        raise RuntimeError(f"scan failed {run.returncode}: {run.stderr[-500:]!r}")
    result = json.loads(run.stdout)
    for field in ("findings", "chains", "performance_advisories"):
        if field in result:
            result[field].sort(key=lambda d: json.dumps(d, sort_keys=True))
    stats = re.findall(rb"reused\s*[:=]\s*(\d+).*?verify_mismatches\s*[:=]\s*(\d+)", run.stderr)
    reused, mismatches = map(int, stats[-1]) if stats else (0, 0)
    if index == "auto" and (not stats or not reused or mismatches):
        raise ValueError(f"Verification failed {stats}, {run.stderr[-350:]!r}")
    return result, reused


def key(d):
    return d["path"], d["id"], d["line"], d["col"], d.get("finding_id")


def perf(result):
    return [d for d in result["findings"] if d["id"].startswith("perf.")]


def review(args, name, spec):
    with tempfile.TemporaryDirectory(prefix="nyx-performance-") as tmp:
        home = Path(tmp).resolve()
        root = home / "src"
        count, digest = materialize(args, name, spec, root)
        expected = {}
        for mode in MODES:
            expected[mode], _ = scan(args.binary, home, root, "off", mode)
        auto = dict(expected["auto"])
        suggestions = auto.pop("performance_advisories", [])
        if auto != expected["off"] or perf(auto) or expected["full"].get("performance_advisories"):
            raise ValueError("Changes outside the automatic reporting channel")
        full = perf(expected["full"])
        if Counter(map(key, suggestions)) - Counter(map(key, full)):
            raise ValueError("Full review lost automatic sites")
        ids = [(d["path"], d["finding_id"]) for d in full if d.get("finding_id")]
        if len(ids) != len(set(ids)):
            raise ValueError("Site identity collision")
        for d in full:
            print(name, Path(d["path"]).relative_to(root) if Path(d["path"]).is_absolute() else d["path"], d["line"], d["id"], d["message"], file=sys.stderr)
        # Check warm replay before verification. Verification replaces cached
        # results and could otherwise hide a stale site.
        warm = {}
        verified = {}
        for mode in ("auto", "full", "off"):
            for index, verify in [("rebuild", False), ("auto", False), ("auto", True)]:
                actual, reused = scan(args.binary, home, root, index, mode, verify)
                if actual != expected[mode]:
                    changed = sorted(k for k in actual.keys() | expected[mode].keys()
                                     if actual.get(k) != expected[mode].get(k))
                    raise ValueError(f"{mode}/{index} verify={verify} differed in {changed}, "
                                     f"performance changed={perf(actual) != perf(expected[mode])}")
                if verify:
                    verified[mode] = reused
                elif index == "auto":
                    warm[mode] = reused
        return dict(files=count, source_sha256=digest, automatic=len(suggestions),
                    full=len(full), warm_reuse=warm, verified_reuse=verified,
                    rules=dict(sorted(Counter(d["id"] for d in full).items())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--repos", type=Path, required=True)
    parser.add_argument("--packages", type=Path, default=Path("target/field-python-archives"))
    parser.add_argument("--only", nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    projects = json.loads((HERE / "projects.json").read_text())
    with (HERE / "python-sources.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            if row["project"] in {"arduino-mcp", "TikTokApi"}:
                projects[row["project"]] = row
    args.output.mkdir(parents=True, exist_ok=True)
    digest = sha256(args.binary.read_bytes()).hexdigest()
    failed = []
    for name in args.only or projects:
        spec = projects[name]
        print(name, file=sys.stderr, flush=True)
        try:
            row = review(args, name, spec)
            if sha256(args.binary.read_bytes()).hexdigest() != digest:
                raise ValueError("Binary changed")
            row["binary_sha256"] = digest
            (args.output / (name + ".json")).write_text(json.dumps(row, indent=2) + "\n")
        except Exception as error:
            print(f"{name} failed: {error}", file=sys.stderr, flush=True)
            failed.append(name)
    if failed:
        raise SystemExit("Failed projects: " + ", ".join(failed))


if __name__ == "__main__":
    main()
