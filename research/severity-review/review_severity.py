"""Adjudicate fictional operations findings from blinded evidence and exact memberships."""

import argparse
from bisect import bisect_right
from dataclasses import dataclass
import json
from pathlib import Path


RUBRIC_REFERENCE = "wide-rubric.md#review-decisions"
LEVEL_STARTS = (1, 5, 10, 16)


@dataclass(frozen=True)
class Finding:
    outcome: str
    window: str
    net_units: frozenset[str]
    stock_severity: int
    evidence_ref: str

    @property
    def final_severity(self) -> int:
        return bisect_right(LEVEL_STARTS, len(self.net_units))


def object_at(value: object, location: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be an object")
    return value


def list_at(value: object, location: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{location} must be an array")
    return value


def text_at(value: object, location: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError(f"{location} must be a nonempty string without surrounding whitespace")
    return value


def units_at(record: dict, key: str, location: str) -> frozenset[str]:
    unit_location = f"{location}.{key}"
    return frozenset(
        text_at(unit, f"{unit_location}[{index}]")
        for index, unit in enumerate(list_at(record.get(key), unit_location))
    )


def snapshots(payload: object, source: str):
    records = list_at(object_at(payload, source).get("snapshots"), f"{source}.snapshots")
    seen = set()
    for index, value in enumerate(records):
        location = f"{source}.snapshots[{index}]"
        snapshot = object_at(value, location)
        scan_id = text_at(snapshot.get("scan_id"), f"{location}.scan_id")
        if scan_id in seen:
            raise ValueError(f"{location} repeats scan_id {scan_id!r}")
        seen.add(scan_id)
        yield scan_id, snapshot, location


def review_findings(payload: object) -> dict[str, dict[str, Finding]]:
    scans = {}
    for scan_id, snapshot, snapshot_location in snapshots(payload, "static"):
        findings = {}
        for index, value in enumerate(list_at(snapshot.get("facts"), f"{snapshot_location}.facts")):
            location = f"{snapshot_location}.facts[{index}]"
            fact = object_at(value, location)
            finding_id = text_at(fact.get("finding_id"), f"{location}.finding_id")
            if finding_id in findings:
                raise ValueError(f"{location} repeats finding_id {finding_id!r}")
            stock = fact.get("stock_severity")
            if type(stock) is not int or not 0 <= stock <= 4:
                raise ValueError(f"{location}.stock_severity must be an integer from 0 to 4")
            observed = units_at(fact, "observed_units", location)
            recovered = units_at(fact, "recovered_units", location)
            out_of_scope = units_at(fact, "out_of_scope_units", location)
            findings[finding_id] = Finding(
                outcome=text_at(fact.get("outcome"), f"{location}.outcome"),
                window=text_at(fact.get("window"), f"{location}.window"),
                net_units=observed - recovered - out_of_scope,
                stock_severity=stock,
                evidence_ref=text_at(fact.get("evidence_ref"), f"{location}.evidence_ref"),
            )
        scans[scan_id] = findings
    return scans


def review_group(scan_id: str, finding_ids: list[str], members: list[Finding]) -> dict:
    max_stock = max(member.stock_severity for member in members)
    max_reviewed = max(member.final_severity for member in members)
    outcome_windows = {(member.outcome, member.window) for member in members}

    final_severity = max_reviewed
    union_count = None
    combined_impact = False
    impact_key = None
    if len(outcome_windows) == 1:
        outcome, window = next(iter(outcome_windows))
        impact_key = json.dumps([scan_id, outcome, window], ensure_ascii=False, separators=(",", ":"))
        union_count = len(frozenset().union(*(member.net_units for member in members)))
        combined_impact = union_count > max(len(member.net_units) for member in members)
        final_severity = bisect_right(LEVEL_STARTS, union_count)

    return {
        "scan_id": scan_id,
        "finding_ids": finding_ids,
        "combined_impact": combined_impact,
        "final_severity": final_severity,
        "max_stock_severity": max_stock,
        "max_reviewed_severity": max_reviewed,
        "net_union_units": union_count,
        "strict_increase": combined_impact and final_severity > max(max_stock, max_reviewed),
        "references": list(dict.fromkeys([*(member.evidence_ref for member in members), RUBRIC_REFERENCE])),
        "impact_key": impact_key,
    }


def adjudicate(static_payload: object, group_payload: object) -> dict:
    scans = review_findings(static_payload)
    singles = [
        {
            "scan_id": scan_id,
            "finding_id": finding_id,
            "stock_severity": finding.stock_severity,
            "final_severity": finding.final_severity,
            "net_units": len(finding.net_units),
            "references": list(dict.fromkeys([finding.evidence_ref, RUBRIC_REFERENCE])),
        }
        for scan_id, findings in scans.items()
        for finding_id, finding in findings.items()
    ]
    groups = []
    for scan_id, snapshot, snapshot_location in snapshots(group_payload, "groups"):
        if scan_id not in scans:
            raise ValueError(f"{snapshot_location} cites unknown scan_id {scan_id!r}")
        findings = scans[scan_id]
        seen = set()
        for index, value in enumerate(list_at(snapshot.get("groups"), f"{snapshot_location}.groups")):
            location = f"{snapshot_location}.groups[{index}]"
            finding_ids = sorted(
                text_at(finding_id, f"{location}[{member_index}]")
                for member_index, finding_id in enumerate(list_at(value, location))
            )
            if not finding_ids or len(finding_ids) != len(set(finding_ids)):
                raise ValueError(f"{location} must have at least one member and no repeated members")
            unknown = sorted(set(finding_ids) - findings.keys())
            if unknown:
                raise ValueError(f"{location} cites unknown finding IDs {unknown!r}")
            member_set = tuple(finding_ids)
            if member_set in seen:
                raise ValueError(f"{location} repeats the group {finding_ids!r}")
            seen.add(member_set)
            groups.append(review_group(scan_id, finding_ids, [findings[item] for item in finding_ids]))

    return {"singles": singles, "groups": groups}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("static_json", type=Path)
    parser.add_argument("groups_json", type=Path)
    parser.add_argument("out_json", type=Path)
    args = parser.parse_args()

    try:
        reviewed = adjudicate(
            json.loads(args.static_json.read_text(encoding="utf-8")),
            json.loads(args.groups_json.read_text(encoding="utf-8")),
        )
        args.out_json.write_text(json.dumps(reviewed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
