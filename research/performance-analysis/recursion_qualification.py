"""Score direct recursion on paired Python and Rust functions in the public CLI.

Run python3 -B research/performance-analysis/recursion_qualification.py --binary PATH --check.
Each positive has two eager call paths to the same subproblem. Controls
remove the overlap or make reuse inappropriate. These synthetic regression
scores do not estimate field precision. The scanner never runs the fixtures.

As in memory_qualification, + and - select variant lines. A * labels the
first recursive call in each function, including calls on the same line.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from async_qualification import scan
from io_qualification import MODES
from measure import isolated_environment
from memory_qualification import duplicates, score, write_source


PYTHON = "perf.python.overlapping_recursion"
RUST = "perf.rust.overlapping_recursion"
CASES = {
    PYTHON: """
-from functools import cache

def fib(n: int) -> int:
    if n < 2:
        return n
+*    return fib(n - 1) + fib(n - 2)
-*    return fib(n - 1)

def trib(n: int) -> int:
-    if n > 8:
-        return 0
    if n < 3:
        return 1
*    return trib(n - 1) + trib(n - 2) + trib(n - 3)

def jumps(n: int) -> int:
    if n < 3:
        return 1
+*    return jumps(n - 2) + jumps(n - 3)
-    if n % 2 == 0:
-*        return jumps(n - 2)
-    return jumps(n - 3)

def doubled(n: int) -> int:
    if n < 1:
        return 1
+*    return doubled(n - 1) + doubled(n - 1)
-*    child = doubled(n - 1)
-    return child + child

def reverse(n: int) -> int:
    if n < 2:
        return 1
-    print(n)
*    return reverse(n - 2) + reverse(n - 1)

-@cache
def weighted(n: int) -> int:
    if n < 2:
        return 1
*    return 2 * weighted(n - 1) + weighted(n - 2)

+def even(n: int) -> int:
-def even(values: list[int]) -> int:
+    if n < 4:
-    if len(values) < 4:
        return 1
+*    return even(n - 2) + even(n - 4)
-    mid = len(values) // 2
-*    return even(values[:mid]) + even(values[mid:])

def spaced(n: int) -> int:
    if n < 4:
        return 1
+*    return spaced(n - 1) + spaced(n - 4)
-*    return spaced(n - 1) if n % 2 else spaced(n - 4)

+def parts(n: int) -> int:
-def parts(n: int, memo: dict[int, int]) -> int:
    if n < 2:
        return 1
+*    left = parts(n - 1)
+    right = parts(n - 2)
-    if n in memo:
-        return memo[n]
-*    left = parts(n - 1, memo)
-    right = parts(n - 2, memo)
-    memo[n] = left + right
    return left + right

def choose(n: int, k: int) -> int:
+    if k == 0 or k == n:
-    if n == 0:
        return 1
+*    return choose(n - 1, k - 1) + choose(n - 1, k)
-*    return choose(n - 1, 2 * k) + choose(n - 1, 2 * k + 1)
""",
    RUST: """
-use std::collections::HashMap;

fn fib(n: u64) -> u64 {
    if n < 2 { return n; }
+*    fib(n - 1) + fib(n - 2)
-*    fib(n - 1)
}

fn trib(n: u64) -> u64 {
-    if n > 8 { return 0; }
    if n < 3 { return 1; }
*    trib(n - 1) + trib(n - 2) + trib(n - 3)
}

fn jumps(n: u64) -> u64 {
    if n < 3 { return 1; }
+*    jumps(n - 2) + jumps(n - 3)
-*    if n % 2 == 0 { return jumps(n - 2); }
-    jumps(n - 3)
}

fn doubled(n: u64) -> u64 {
    if n < 1 { return 1; }
+*    doubled(n - 1) + doubled(n - 1)
-*    let child = doubled(n - 1);
-    child + child
}

fn reverse(n: u64) -> u64 {
    if n < 2 { return 1; }
-    println!("{n}");
*    reverse(n - 2) + reverse(n - 1)
}

+fn weighted(n: u64) -> u64 {
-fn weighted(n: u64, memo: &mut HashMap<u64, u64>) -> u64 {
    if n < 2 { return 1; }
+*    2 * weighted(n - 1) + weighted(n - 2)
-    if let Some(&value) = memo.get(&n) { return value; }
-*    let value = 2 * weighted(n - 1, memo) + weighted(n - 2, memo);
-    memo.insert(n, value);
-    value
}

+fn even(n: u64) -> u64 {
+    if n < 4 { return 1; }
+*    even(n - 2) + even(n - 4)
-fn even(values: &[u64]) -> u64 {
-    if values.len() < 4 { return 1; }
-    let mid = values.len() / 2;
-*    even(&values[..mid]) + even(&values[mid..])
}

fn spaced(n: u64) -> u64 {
    if n < 4 { return 1; }
+*    spaced(n - 1) + spaced(n - 4)
-*    if n % 2 == 1 { spaced(n - 1) } else { spaced(n - 4) }
}

+fn parts(n: usize) -> usize {
-fn parts(n: usize, memo: &mut [Option<usize>]) -> usize {
    if n < 2 { return 1; }
+*    let left = parts(n - 1);
+    let right = parts(n - 2);
-    if let Some(value) = memo[n] { return value; }
-*    let left = parts(n - 1, memo);
-    let right = parts(n - 2, memo);
-    memo[n] = Some(left + right);
    left + right
}

fn choose(n: u64, k: u64) -> u64 {
+    if k == 0 || k == n { return 1; }
-    if n == 0 { return 1; }
+*    choose(n - 1, k - 1) + choose(n - 1, k)
-*    choose(n - 1, 2 * k) + choose(n - 1, 2 * k + 1)
}
""",
}


def materialize(root):
    labels, sources = {}, {}
    for rule, template in CASES.items():
        name = "series.py" if rule == PYTHON else "lib.rs"
        positive = write_source(root, f"positive/{name}", template, "+")
        negative = write_source(root, f"negative/{name}", template, "-")
        if len(positive) < 10 or positive.keys() != negative.keys():
            raise ValueError(f"Expected at least ten pairs for {rule}")
        labels[rule] = positive, negative
        for group in ("positive", "negative"):
            path = f"{group}/{name}"
            sources[path] = (root / path).read_text(encoding="utf-8")
    sample = json.dumps([sources, labels], sort_keys=True).encode()
    return labels, sources, hashlib.sha256(sample).hexdigest()


def arguments(params, steps):
    return [f"{name} - {step}" if step else name for name, step in zip(params, steps)]


def valid_evidence(finding, name, source):
    work = finding.get("evidence", {}).get("performance", {})
    proof = work.get("recursion", {})
    params = ["n", "k"] if name == "choose" else ["n"]
    branches = proof.get("branches", [])
    paths = proof.get("paths", [])
    if ("loop_span" in work or proof.get("parameters") != params or len(branches) < 2
            or len(paths) != 2 or not all(paths) or paths[0][0] == paths[1][0]):
        return False
    operation = work.get("operation_span")
    if (not operation or operation != branches[0].get("span")
            or operation.get("line") != finding["line"] or operation.get("col") != finding["col"]):
        return False
    starts = [m.start() for m in re.finditer(rf"\b{name}\(n - ", source)]
    if len(branches) != len(starts):
        return False
    for branch, start in zip(branches, starts):
        span, steps = branch.get("span", {}), branch.get("decrements", [])
        if (len(steps) != len(params) or not any(steps)
                or any(type(step) is not int or step < 0 for step in steps)):
            return False
        # The ASCII fixtures let us compare byte offsets and source columns directly.
        call = f"{name}({', '.join(arguments(params, steps))})"
        if (span.get("start") != start or source[start:span.get("end")] != call
                or source.count("\n", 0, start) + 1 != span.get("line")
                or start - source.rfind("\n", 0, start) != span.get("col")):
            return False
    for path in paths:
        if any(type(i) is not int or not 0 <= i < len(branches) for i in path):
            return False
        totals = [sum(branches[i]["decrements"][j] for i in path) for j in range(len(params))]
        if arguments(params, totals) != proof.get("shared_arguments"):
            return False
    return True


def extract(report, root, labels, sources):
    hits = {rule: Counter() for rule in labels}
    names = {site: name for positive, _ in labels.values() for name, site in positive.items()}
    invalid = []
    for bucket in ("findings", "performance_advisories"):
        for finding in report.get(bucket, []):
            rule = finding["id"]
            if rule not in hits:
                continue
            path = (root / finding["path"]).relative_to(root).as_posix()
            site = f"{path}:{finding['line']}"
            hits[rule][site] += 1
            if (bucket != "findings" or site not in names
                    or not valid_evidence(finding, names[site], sources[path])):
                invalid.append(site)
    return hits, invalid


def evaluate(labels, reports):
    full, invalid = reports["performance"]
    combined, other = reports["combined"]
    results, leaks, differences = {}, {}, {}
    for rule, (positive, negative) in labels.items():
        result = score(positive, negative, full[rule])
        result["findings"] = result.pop("full")
        results[rule] = result
        for mode in ("default", "off", "database"):
            if unexpected := reports[mode][0][rule]:
                leaks.setdefault(mode, {})[rule] = sorted(unexpected.elements())
        if combined[rule] != full[rule]:
            differences[rule] = dict(missing=sorted((full[rule] - combined[rule]).elements()),
                                     extra=sorted((combined[rule] - full[rule]).elements()))
    return dict(rules=results, leaked_sites=leaks, combined_differences=differences,
                duplicate_sites=duplicates(full), invalid_evidence=sorted(set(invalid + other)))


def replay(binary, root, env, baseline, labels, sources):
    flags = MODES["performance"]
    # Prebuilding exercises summary extraction outside the fused scan path.
    config = Path(subprocess.check_output([binary, "config", "path"], cwd=root,
                                          env=env, text=True).strip()).resolve()
    config.relative_to(Path(env["HOME"]))
    config.mkdir(parents=True, exist_ok=True)
    (config / "nyx.local").write_text('[advisory]\nperformance = "full"\n')
    subprocess.run([binary, "index", "build", root], cwd=root, env=env,
                   capture_output=True, check=True)

    def verified(expected):
        settings = dict(env, NYX_INCREMENTAL_VERIFY="1",
                        RUST_LOG="nyx_scanner::commands::scan[{reused}]=info")
        cmd = [binary, "scan", root, "--all", "--index", "auto", "--no-verify",
               "--format", "json", *flags]
        run = subprocess.run(cmd, cwd=root, env=settings, text=True,
                             capture_output=True, check=True)
        return json.loads(run.stdout) == expected and any(
            "verify_mismatches: 0" in line and "reused: " in line
            and "reused: 0," not in line for line in run.stderr.splitlines())

    parity = {"prebuilt": scan(binary, root, env, flags, "auto") == baseline}
    parity.update({index: scan(binary, root, env, flags, index) == baseline
                   for index in ("rebuild", "auto")})
    parity["verified"] = verified(baseline)
    expected = {}
    for rule, (positive, _) in labels.items():
        path = positive["fib"].split(":")[0]
        sources[path] = sources[path].replace("fib(n - 1) + fib(n - 2)", "fib(n - 1)", 1)
        (root / path).write_text(sources[path], encoding="utf-8")
        expected[rule] = Counter(site for name, site in positive.items() if name != "fib")
    edited = scan(binary, root, env, flags, "auto")
    hits, invalid = extract(edited, root, labels, sources)
    parity["edited_sites"] = hits == expected and not invalid
    parity["edited_unindexed"] = edited == scan(binary, root, env, flags)
    parity["edited_verified"] = verified(edited)
    parity["edited_rebuild"] = edited == scan(binary, root, env, flags, "rebuild")
    return parity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--check", action="store_true",
                        help="Require all labels, evidence, mode boundaries and indexed parity")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        root = home / "sample"
        root.mkdir()
        labels, sources, sample = materialize(root)
        env = isolated_environment(home)
        modes = {**MODES, "off": ["--no-performance"]}
        reports = {mode: scan(binary, root, env, flags) for mode, flags in modes.items()}
        results = evaluate(labels, {mode: extract(data, root, labels, sources)
                                    for mode, data in reports.items()})
        parity = None
        if args.check:
            parity = replay(binary, root, env, reports["performance"], labels, sources)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during qualification")
    print(json.dumps(dict(binary_sha256=digest, sample_sha256=sample, indexed_parity=parity,
                          **results), indent=2, sort_keys=True))
    if args.check and (not all(parity.values())
                       or any(value for key, value in results.items() if key != "rules")
                       or any(r["false_positives"] or r["misses"] for r in results["rules"].values())):
        raise SystemExit("Recursion qualification failed")


if __name__ == "__main__":
    main()
