"""Score the pinned Python sleep sample. Only Nyx runs against the source."""

import argparse
import ast
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
SOURCES = HERE / "python-sources.csv"
LABELS = HERE / "python-labels.csv"
RULE = "perf.python.blocking_sleep"


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def fetch(source, cache):
    url, expected = source["url"], source["sha256"]
    if not url.startswith("https://files.pythonhosted.org/packages/"):
        raise ValueError(url)
    archive = cache / expected
    if not archive.exists():
        with urlopen(url, timeout=60) as response:
            data = response.read(25_000_001)
        if sha256(data).hexdigest() != expected:
            raise ValueError(f"Unexpected download for {url}")
        archive.write_bytes(data)


def materialize(cache, sources, labels, root):
    # Copy only regular files to manifest paths. Never unpack the archive tree.
    paths = defaultdict(set)
    for row in labels:
        if row["label"] not in {"literal", "dynamic", "zero", "sync", "other"}:
            raise ValueError(f"Unknown label at {site(row)}")
        paths[row["project"]].add(row["path"])
    if len(paths) != len(sources) or set(paths) != {r["project"] for r in sources}:
        raise ValueError("Expected one archive per labelled package")
    seen = set()
    for source in sources:
        project, digest = source["project"], source["sha256"]
        archive = cache / digest
        if sha256(archive.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Changed archive for {project}")
        with tarfile.open(archive, mode="r:gz") as package:
            for member in package:
                name = member.name.partition("/")[2]
                if name not in paths[project]:
                    continue
                dest = root / project / name
                if (not member.isfile() or not dest.resolve().is_relative_to(root)
                        or dest.suffix != ".py" or dest.exists()):
                    raise ValueError(member.name)
                data = package.extractfile(member).read()
                fingerprint = sha256(data).digest()
                if fingerprint in seen:
                    raise ValueError(f"Duplicate module {name}")
                seen.add(fingerprint)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
    # Independently inventory calls. An incomplete manifest invalidates recall.
    sites = Counter()
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Call):
                fn = node.func
                if ((isinstance(fn, ast.Attribute) and fn.attr == "sleep")
                        or (isinstance(fn, ast.Name) and fn.id in {"sleep", "sync_sleep"})):
                    sites[f"{path.relative_to(root)}:{node.lineno}"] += 1
    if sites != Counter(map(site, labels)) or any(n != 1 for n in sites.values()):
        raise ValueError("Sleep calls and labels disagree")


def site(row):
    return f"{row['project']}/{row['path']}:{row['line']}"


def scan(binary, root, home, full):
    env = {k: v for k, v in os.environ.items() if not k.startswith("NYX_")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / "config"),
               XDG_DATA_HOME=str(home / "data"), NO_COLOR="1", RAYON_NUM_THREADS="3")
    reports = Counter()
    for project in sorted(root.iterdir()):
        command = [binary, "scan", project, "--mode", "ast", "--no-verify", "--quiet",
                   "--index", "off", "--format", "json", "--all"]
        if full:
            command.append("--performance")
        result = json.loads(subprocess.check_output(command, cwd=project, env=env))
        ordinary = result["findings"]
        automatic = result.get("performance_advisories", [])
        if any(item["id"] == RULE for item in (automatic if full else ordinary)):
            raise ValueError(f"Wrong reporting channel for {project.name}")
        for item in (ordinary if full else automatic):
            if item["id"] == RULE:
                path = (project / item["path"]).relative_to(root)
                reports[f"{path}:{item['line']}"] += 1
    return reports


def counts(labels, auto):
    positives = Counter(site(row) for row in labels if row["label"] == "literal")
    matched = positives & auto
    functions = {(r["project"], r["path"], r["function"]) for r in labels if site(r) in matched}
    return dict(positives=len(positives), negatives=len(labels) - len(positives),
                automatic=auto.total(), true_positives=matched.total(),
                matched_functions=len(functions))


def score(labels, auto, full):
    groups = {}
    for group in sorted({r["group"] for r in labels}):
        subset = [r for r in labels if r["group"] == group]
        files = {site(r).rsplit(":", 1)[0] for r in subset}
        reported = Counter({s: n for s, n in auto.items() if s.rsplit(":", 1)[0] in files})
        groups[group] = counts(subset, reported)
    positives = Counter(site(row) for row in labels if row["label"] == "literal")
    direct = Counter(site(row) for row in labels if row["label"] in {"literal", "dynamic"})
    metrics = counts(labels, auto)
    n, tp = metrics["automatic"], metrics["true_positives"]
    return dict(
        **metrics, groups=groups, projects_reporting=len({s.partition("/")[0] for s in auto}),
        precision=tp / n if n else None, recall=tp / len(positives),
        direct_including_dynamic=len(direct), recall_including_dynamic=(direct & auto).total() / len(direct),
        misses=sorted((positives - auto).elements()),
        false_positives=sorted((auto - positives).elements()),
        full=full.total(), full_only=sorted((full - auto).elements()),
        absent_from_full=sorted((auto - full).elements()),
        duplicates_in_full=sorted(s for s, count in full.items() if count > 1),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path("target/field-python-archives"))
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--fetch", action="store_true", help="Download missing archives and exit")
    action.add_argument("--binary", type=Path, help="Score a Nyx binary offline")
    parser.add_argument("--check", action="store_true", help="Enforce the field precision gate")
    args = parser.parse_args()
    sources, labels = read_csv(SOURCES), read_csv(LABELS)
    if args.fetch:
        args.cache.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda source: fetch(source, args.cache), sources))
        return
    binary = args.binary.resolve(strict=True)
    digest = sha256(binary.read_bytes()).hexdigest()
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "projects"
        home = root.parent / "home"
        home.mkdir()
        materialize(args.cache, sources, labels, root)
        auto = scan(binary, root, home, False)
        full = scan(binary, root, home, True)
    if sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during scoring")
    result = score(labels, auto, full)
    print(json.dumps(dict(rule=RULE, binary_sha256=digest,
                          labels_sha256=sha256(LABELS.read_bytes()).hexdigest(),
                          sources_sha256=sha256(SOURCES.read_bytes()).hexdigest(),
                          packages=len(sources), **result), indent=2))
    if args.check and (result["automatic"] < 50 or result["precision"] < 0.95
                       or result["projects_reporting"] < 3
                       or result["duplicates_in_full"] or result["absent_from_full"]):
        raise SystemExit("Python qualification failed")


if __name__ == "__main__":
    main()
