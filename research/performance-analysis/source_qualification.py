"""Check rule scores, evidence, domain separation and indexed CLI parity."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from io_qualification import MODES, check_replay
from measure import isolated_environment
from memory_qualification import duplicates, score


def check_sarif(binary, root, env, labels, report):
    """Every reported site must have the same identity and evidence in both outputs."""
    command = [binary, "scan", root, "--all", "--index", "off", "--no-verify", "--quiet",
               "--format", "sarif", *MODES["combined"]]
    sarif = json.loads(subprocess.check_output(command, cwd=root, env=env))
    results = [r for r in sarif["runs"][0]["results"] if r["ruleId"] in labels]
    findings = [d for d in report["findings"] if d["id"] in labels]
    actual = {r["properties"]["finding_id"]: (r["ruleId"], r["properties"]["performance"])
              for r in results}
    expected = {d["finding_id"]: (d["id"], d["evidence"]["performance"]) for d in findings}
    if len(actual) != len(results) or len(expected) != len(findings) or expected != actual:
        raise ValueError("Expected unique sites with matching JSON and SARIF evidence")


def extract(report, root, labels, bound):
    hits = {rule: Counter() for rule in labels}
    invalid = []
    for finding in report["findings"] + report.get("performance_advisories", []):
        rule = finding["id"]
        if rule not in hits:
            continue
        path = (root / finding["path"]).relative_to(root).as_posix()
        site = f"{path}:{finding['line']}"
        hits[rule][site] += 1
        evidence = finding.get("evidence", {}).get("performance", {})
        trace = evidence.get("trace", [])
        valid = evidence.get("function") and evidence.get("suggestion") and evidence.get("operation_span")
        if rule.endswith(".overlapping_recursion"):
            valid = valid and len(evidence.get("recursion", {}).get("paths", [])) == 2
        elif rule.endswith(".blocking_in_async"):
            valid = valid and evidence.get("async_pattern") == "blocking"
        else:
            valid = valid and evidence.get("iteration_bound") == bound and evidence.get("work_bound")
            pattern = {"sequential_await": "sequential_await", "sequential_read": "sequential_read",
                       "unbounded_goroutines": "goroutine_launch",
                       "unbounded_threads": "thread_launch",
                       "unbounded_tasks": "task_submission"}.get(rule.rsplit(".", 1)[-1])
            if pattern:
                valid = valid and evidence.get("async_pattern") == pattern
        if site == labels[rule][0].get("helper"):
            expected = "Lookup.contains" if rule.startswith(("perf.java.", "perf.ruby.")) else "contains"
            valid = valid and len(trace) == 2 and trace[-1]["function"] == expected
        if not valid:
            invalid.append(site)
    return hits, invalid


def qualify(description, materialize, edit, bound):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    results, leaks, invalid, differences = {}, {}, set(), []
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        root = home / "sample"
        root.mkdir()
        env = isolated_environment(home)
        labels, sample = materialize(root)
        modes = {**MODES, "off": ["--no-performance"], "ast": ["--all-domains", "--mode", "ast"]}
        reports = {}
        for mode, flags in modes.items():
            report = scan(binary, root, env, flags)
            if args.check and mode == "combined":
                check_sarif(binary, root, env, labels, report)
            reports[mode], errors = extract(report, root, labels, bound)
            invalid.update(errors)
        for rule, (positive, negative) in labels.items():
            mode = "database" if rule.endswith(".query_in_loop") else "performance"
            expected = reports[mode][rule]
            results[rule] = score(positive, negative, expected)
            results[rule]["mode"] = mode
            results[rule]["findings"] = results[rule].pop("full")
            for disabled in set(modes) - {mode, "combined"}:
                if extra := reports[disabled][rule]:
                    leaks.setdefault(disabled, {})[rule] = sorted(extra.elements())
            if expected != reports["combined"][rule]:
                differences.append(rule)
        if args.check:
            edited, errors = extract(check_replay(binary, root, env, edit), root, labels, bound)
            invalid.update(errors)
            for rule, (positive, _) in labels.items():
                expected = Counter(site for name, site in positive.items() if name != "helper")
                if edited[rule] != expected:
                    differences.append(rule + " after edit")
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during qualification")
    extras = duplicates(reports["combined"])
    print(json.dumps(dict(binary_sha256=digest, sample_sha256=sample, rules=results,
                          leaked_sites=leaks, invalid_evidence=sorted(invalid),
                          duplicate_sites=extras, differences=differences, indexed_parity=args.check),
                     indent=2, sort_keys=True))
    if args.check and (leaks or invalid or extras or differences or any(
            r["misses"] or r["false_positives"] for r in results.values())):
        raise SystemExit("Source qualification failed")
