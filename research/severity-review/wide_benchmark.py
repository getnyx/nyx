"""Freeze a fictional, metadata-only benchmark with separate review evidence."""

from collections import defaultdict
from hashlib import sha256
from itertools import combinations
from pathlib import Path
import argparse
import json
from random import Random
from shutil import copyfile

SEED = 821103
FAMILIES = 120
STANDARD = 96
DOSSIERS = 7
BUDGET = 3
TASKS = ("promote", "demote", "group")
CONTEXT = ("component", "trust_boundary", "affected_data", "category")
DOMAIN = ("inventory", "batch-review", "reports", "calendar")


def digest_bytes(data):
    return sha256(data).hexdigest()


def digest(path):
    return digest_bytes(path.read_bytes())


def read(path):
    return json.loads(path.read_text())


def save(path, payload):
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")


def tag(*parts):
    return digest_bytes("/".join(map(str, parts)).encode())[:15]


def severity(count):
    return sum(count >= threshold for threshold in (1, 5, 10, 16))


def candidate_groups(findings):
    buckets = defaultdict(list)
    for finding in findings:
        context = [(field, finding[field]) for field in CONTEXT if finding.get(field)]
        for pair in combinations(context, 2):
            buckets[pair].append(finding["finding_id"])
    return {
        group
        for values in buckets.values()
        for size in (2, 3, 4)
        for group in combinations(sorted(values), size)
    }


def partition(scans):
    families = defaultdict(list)
    shifted = set()
    for scan in scans:
        family = scan["incident_family"]
        families[family].append(scan["scan_id"])
        if scan["shifted"]:
            shifted.add(family)
    ordered = sorted(set(families) - shifted, key=lambda family: tag(SEED, family, "split"))
    folds = {"train": ordered[:58], "validation": ordered[58:77], "heldout": ordered[77:],
             "shifted": sorted(shifted)}
    return {name: [sorted(families[family]) for family in keys] for name, keys in folds.items()}


def make_dossier(rng, scan_id, domain, folder, shifted):
    count = rng.choices((2, 3, 4), (44, 38, 18))[0]
    base = rng.sample(range(40), rng.randint(7, 15))
    base_category = rng.randrange(4)
    common_window = f"week-{rng.randrange(4)}"
    mixed_window = rng.random() < 0.16
    changed_scope = rng.random() < 0.11
    component = f"{domain}/station-{folder}"
    boundary = f"dispatch-{folder}"
    ledger = f"{domain}/register-{rng.randrange(4)}"
    blended = rng.random() < 0.13
    weak_context = rng.random() < 0.12
    findings, facts = [], []
    for step in range(count):
        finding_id = "finding-" + tag(scan_id, folder, step)
        category = base_category if step == 0 or rng.random() < 0.52 else rng.randrange(4)
        observed_count = rng.choices((2, 3, 5, 7, 9, 11, 13, 16, 19), (2, 4, 8, 10, 8, 5, 4, 2, 1))[0]
        common_preference = (0.80 if category == base_category else 0.42) - (0.12 if shifted else 0.0)
        observed = set()
        for _ in range(observed_count):
            preferred = [unit for unit in base if unit not in observed]
            pool = preferred if preferred and rng.random() < common_preference else [
                unit for unit in range(40) if unit not in observed
            ]
            observed.add(rng.choice(pool))
        stale = rng.choices((0, 1, 2), (5, 3, 2))[0]
        confidence = rng.choices((1, 2, 3), (2, 4, 4))[0]
        fallback_visible = rng.random() < 0.34
        scope_match = rng.random() < 0.66
        coverage_code = rng.choice((-1, 0, 0, 1))
        review_intake = rng.choice(("inventory-list", "manual-check", "routine-summary"))
        recovery_rate = 0.30 if fallback_visible else (0.18 if shifted else 0.06)
        exclusion_rate = 0.23 if not scope_match else 0.05
        recovered = {unit for unit in sorted(observed) if rng.random() < recovery_rate}
        excluded = {unit for unit in sorted(observed) if rng.random() < exclusion_rate}
        noise_scale = 2 + 2 * stale + (2 if shifted else 0)
        early_estimate = observed_count + rng.randint(-noise_scale, noise_scale)
        early_estimate -= coverage_code * (1 if shifted else 3)
        if not fallback_visible and review_intake == "routine-summary":
            early_estimate -= rng.choice((1, 3, 5))
        early_estimate = max(0, early_estimate)
        stock = severity(early_estimate)
        context_drift = weak_context and step > 0
        finding = {
            "finding_id": finding_id, "stock_severity": stock,
            "component": f"{component}/local-{step}" if context_drift else component,
            "trust_boundary": (f"shared-{folder % 2}" if blended else boundary) if not context_drift else "",
            "affected_data": ledger if not context_drift and rng.random() > 0.13 else "",
            "category": f"review-source-{category}",
            "confidence": confidence, "snapshot_age": stale, "fallback_visible": fallback_visible,
            "scope_match": scope_match, "coverage_code": coverage_code, "review_intake": review_intake,
        }
        facts.append({
            "finding_id": finding_id, "stock_severity": stock,
            "outcome": f"outcome-{folder}" + ("-secondary" if changed_scope and step == 1 else ""),
            "window": common_window + ("-next" if mixed_window and step == count - 1 else ""),
            "observed_units": [f"item-{unit:02}" for unit in sorted(observed)],
            "recovered_units": [f"item-{unit:02}" for unit in sorted(recovered)],
            "out_of_scope_units": [f"item-{unit:02}" for unit in sorted(excluded)],
        })
        findings.append(finding)
    return findings, facts


def generate(output):
    output.mkdir(parents=True, exist_ok=False)
    (output / "snapshots").mkdir()
    copyfile(Path(__file__).with_name("wide-rubric.md"), output / "wide-rubric.md")
    rng = Random(SEED)
    scans, all_facts, all_groups = [], [], []
    for family in range(FAMILIES):
        shifted = family >= STANDARD
        domain = DOMAIN[family % len(DOMAIN)]
        for report in range(2 if family % 5 == 0 else 1):
            scan_id = "snapshot-" + tag(SEED, family, report)
            dossiers = [make_dossier(rng, scan_id, domain, folder, shifted) for folder in range(DOSSIERS)]
            findings = [finding for rows, _ in dossiers for finding in rows]
            facts = [fact for _, rows in dossiers for fact in rows]
            rng.shuffle(findings)
            refs = {}
            for index, fact in enumerate(facts):
                fact["evidence_ref"] = f"static-evidence.json#/snapshots/{len(scans)}/facts/{index}"
                refs[fact["finding_id"]] = fact["evidence_ref"]
            for finding in findings:
                finding["references"] = [refs[finding["finding_id"]]]
            raw_path = output / "snapshots" / f"{scan_id}.json"
            save(raw_path, {"scan_id": scan_id, "findings": findings, "fixture": "fictional operations"})
            scans.append({
                "scan_id": scan_id, "repository": f"fictional/{domain}-{tag(family, report, 'repository')}",
                "incident_family": tag(SEED, "family", family), "shifted": shifted,
                "snapshot": str(raw_path.relative_to(output)), "sha256": digest(raw_path),
            })
            all_facts.append({"scan_id": scan_id, "facts": facts})
            eligible = candidate_groups(findings)
            within_dossiers = {
                tuple(sorted(item["finding_id"] for item in block))
                for rows, _ in dossiers for size in range(2, len(rows) + 1)
                for block in combinations(rows, size)
            }
            all_groups.append({"scan_id": scan_id, "groups": sorted(eligible | within_dossiers)})
    save(output / "static-evidence.json", {"snapshots": all_facts})
    save(output / "review-groups.json", {"snapshots": all_groups})
    save(output / "unlabeled.json", {"scans": scans, "split": partition(scans), "budgets": dict.fromkeys(TASKS, BUDGET)})
    names = ("static-evidence.json", "review-groups.json", "unlabeled.json", "wide-rubric.md")
    save(output / "input-freeze.json", {
        "seed": SEED, "benchmark_kind": "fictional operations", "families": FAMILIES,
        "global_files": {name: digest(output / name) for name in names},
        "generator_sha256": digest(Path(__file__)),
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    generate(parser.parse_args().out)


if __name__ == "__main__":
    main()
