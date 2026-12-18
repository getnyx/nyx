"""Replay the reviewed Rust source files without building or running their projects."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import quote
from urllib.request import urlopen

MANIFEST = Path(__file__).with_suffix(".csv")
CANDIDATE = Path(__file__).with_suffix(".json")
RULE = "perf.rust.redundant_buffer_clone"
ROWS = ("https://datasets-server.huggingface.co/rows?dataset=Wholesomeisland/rust-the-stack-v2"
        "&config=default&split=train&length=1&offset=")


def fetch(case):
    ref = case["revision_or_row"]
    if re.fullmatch("[0-9a-f]{40}", ref):
        url = f"https://raw.githubusercontent.com/{case['repo']}/{ref}/{quote(case['path'])}"
        with urlopen(url, timeout=60) as response:
            return response.read(2_000_000)
    with urlopen(ROWS + str(int(ref)), timeout=60) as response:
        row = json.loads(response.read(2_000_000))["rows"][0]["row"]
    if (row["max_stars_repo_name"], row["max_stars_repo_path"]) != (case["repo"], case["path"]):
        raise ValueError(f"Dataset row {ref} has changed")
    content = row["content"]
    # The dataset may prepend one metadata line, separate from the Rust file.
    if content.startswith(("<reponame>", "<filename>", "<gh_stars>")):
        content = content.partition("\n")[2]
    return content.encode()


def source(case, cache, download=False):
    if not re.fullmatch("[a-f0-9]{64}", case["sha256"]):
        raise ValueError("Invalid file checksum")
    path = cache / case["sha256"]
    data = fetch(case) if download and not path.exists() else path.read_bytes()
    if hashlib.sha256(data).hexdigest() != case["sha256"]:
        raise ValueError(f"Checksum mismatch for {case['repo']}/{case['path']}")
    if not path.exists():
        path.write_bytes(data)
    return data


def scan(binary, home, project, full):
    env = {k: v for k, v in os.environ.items() if not k.startswith("NYX_")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / "config"),
               XDG_DATA_HOME=str(home / "data"), RAYON_NUM_THREADS="2")
    args = [binary, "scan", project, "--index", "off", "--mode", "ast", "--no-verify",
            "--all", "--quiet", "--format", "json"]
    if full:
        args.append("--performance")
    report = json.loads(subprocess.check_output(args, cwd=project, env=env))
    ordinary, automatic = report["findings"], report.get("performance_advisories", [])
    if any(d["id"] == RULE for d in (automatic if full else ordinary)):
        raise ValueError("Wrong reporting channel for " + RULE)
    return [(d["path"], d["line"], d["col"]) for d in (ordinary if full else automatic)
            if d["id"] == RULE]


def evaluate(binary, home, cases, sources):
    expected, automatic, full = Counter(), Counter(), Counter()
    negatives = 0
    for i, (case, data) in enumerate(zip(cases, sources, strict=True)):
        project = home / f"case{i}"
        project.mkdir()
        (project / "case.rs").write_bytes(data)
        repo = case["repo"]
        labels = case["sites"].split()
        matches = [(n, m.start() + 2) for n, line in enumerate(data.split(b"\n"), 1)
                   for m in re.finditer(rb"\.clone\(\)\.len\(\)", line)]
        for label, (line, col) in zip(labels, matches, strict=True):
            if label not in (f"+{line}", f"-{line}"):
                raise ValueError(f"Review labels changed at {repo}:{line}")
            if label.startswith("+"):
                expected[f"{repo}:{line}:{col}"] += 1
            else:
                negatives += 1
        for mode, counts in ((False, automatic), (True, full)):
            for file, line, col in scan(binary, home, project, mode):
                if project / file != project / "case.rs":
                    raise ValueError(f"Unexpected file {file}")
                counts[f"{repo}:{line}:{col}"] += 1

    hits = (expected & automatic).total()
    count = automatic.total()
    projects = {key.split(":")[0] for key in automatic}
    return dict(rule=RULE, projects=len(cases), positives=expected.total(), negatives=negatives,
                automatic=count, projects_reporting=len(projects), true_positives=hits,
                precision=hits / count if count else None, recall=hits / expected.total(),
                reports=sorted(automatic.elements()), misses=sorted((expected - automatic).elements()),
                false_positives=sorted((automatic - expected).elements()), full=full.total(),
                full_only=sorted((full - automatic).elements()),
                absent_from_full=sorted((automatic - full).elements()),
                duplicates_in_full=sorted(key for key, n in full.items() if n > 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path("target/field-rust-cache"))
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--fetch", action="store_true", help="Download missing files and exit")
    action.add_argument("--binary", type=Path, help="Score a Nyx binary offline")
    check = parser.add_mutually_exclusive_group()
    check.add_argument("--check", action="store_true", help="Require automatic promotion thresholds")
    check.add_argument("--full-only", action="store_true", help="Verify demotion and full coverage")
    args = parser.parse_args()
    if args.fetch and (args.check or args.full_only):
        parser.error("Checks require --binary")
    manifest = MANIFEST.read_bytes()
    cases = list(csv.DictReader(manifest.decode().splitlines()))
    if len({c["repo"] for c in cases}) != len(cases) or len({c["sha256"] for c in cases}) != len(cases):
        raise ValueError("Each case must be a distinct project and source")
    if args.fetch:
        args.cache.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda case: source(case, args.cache, download=True), cases))
        return
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    sources = [source(case, args.cache) for case in cases]
    with tempfile.TemporaryDirectory(dir=args.cache) as tmp:
        home = Path(tmp).resolve()
        score = evaluate(binary, home, cases, sources)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during replay")
    print(json.dumps(dict(binary_sha256=digest, manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                          **score), indent=2))
    if args.check and (score["automatic"] < 50 or score["precision"] < 0.95
                       or score["projects_reporting"] < 3 or score["absent_from_full"]
                       or score["duplicates_in_full"]):
        raise SystemExit("Automatic qualification failed for " + RULE)
    if args.full_only:
        candidate = json.loads(CANDIDATE.read_text())
        if candidate["manifest_sha256"] != hashlib.sha256(manifest).hexdigest():
            raise SystemExit("Candidate and replay use different sources or labels")
        if score["automatic"]:
            raise SystemExit(f"Unexpected automatic reports {score['reports']}")
        required = set(candidate["reports"] + candidate["full_only"])
        missing = required - set(score["full_only"])
        if missing or score["duplicates_in_full"]:
            raise SystemExit(f"Missing {sorted(missing)}, duplicates {score['duplicates_in_full']}")


if __name__ == "__main__":
    main()
