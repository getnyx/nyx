#!/usr/bin/env python3
"""Build a Nyx index observation from offline PostgreSQL counter captures."""

import argparse
import datetime
import json
import re
import sys
from pathlib import Path


MAX_BIGINT = (1 << 63) - 1
IDENTITY = ("schema", "table", "index", "table_oid", "index_oid")
STORAGE = ("table_filenode", "index_filenode", "table_tablespace", "index_tablespace")
FLAGS = (
    "valid", "ready", "live", "primary", "unique", "constraint_backing",
    "replica_identity", "partition_related",
)
TABLE_COUNTERS = ("n_tup_ins", "n_tup_upd", "n_tup_hot_upd")


def exact_count(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,19}", value):
        value = int(value)
    if type(value) is not int or not 0 <= value <= MAX_BIGINT:
        raise ValueError("Expected a nonnegative PostgreSQL bigint counter")
    return value


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Expected a timestamp")
    iso = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.datetime.fromisoformat(iso)
    if parsed.utcoffset() is None:
        raise ValueError("Capture timestamps must include a time zone")
    return parsed


class Snapshot:
    def __init__(self, data):
        self.source = data["source_id"]
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("Each source_id must identify a single PostgreSQL node")
        self.database = exact_count(data["dbid"])
        self.version = exact_count(data["server_version_num"])
        self.captured = timestamp(data["captured_at"])
        self.started = timestamp(data["postmaster_started_at"])
        self.reset = None if data["stats_reset"] is None else timestamp(data["stats_reset"])
        self.standby = data["in_recovery"]
        if any((
            not 0 < self.database <= 0xFFFFFFFF,
            self.version < 150000,
            type(self.standby) is not bool,
            data["track_counts"] is not True,
            self.started > self.captured,
            self.reset is not None and self.reset > self.captured,
        )):
            raise ValueError("Invalid snapshot metadata or PostgreSQL statistics tracking was disabled")
        self.indexes = {}
        for row in data["indexes"]:
            oid = exact_count(row["index_oid"])
            if not 0 < oid <= 0xFFFFFFFF or oid in self.indexes:
                raise ValueError("Invalid or duplicate index OID in snapshot")
            self.indexes[oid] = row

    def same_incarnation(self, later):
        return (
            (self.database, self.version, self.started, self.reset, self.standby)
            == (later.database, later.version, later.started, later.reset, later.standby)
            and self.captured < later.captured
        )


def snapshots(captures):
    result = {}
    for data in captures:
        snapshot = Snapshot(data)
        if snapshot.source in result:
            raise ValueError("Each endpoint must contain one capture per source_id")
        result[snapshot.source] = snapshot
    return result


def counter_delta(before, after, name):
    delta = exact_count(after[name]) - exact_count(before[name])
    if delta < 0:
        raise ValueError("Counter decreased")
    return delta


def index_flags(row):
    flags = {name: row[name] for name in FLAGS}
    if "clustered" in row:
        flags["clustered"] = row["clustered"]
    return flags if all(type(value) is bool for value in flags.values()) else None


def observed_index(oid, reference, before, after, primary):
    identity = tuple(reference[name] for name in IDENTITY)
    protection = index_flags(reference)
    if protection is None:
        return None
    if any(not isinstance(name, str) or not name or "\0" in name for name in identity[:3]):
        return None
    table_oid = exact_count(reference["table_oid"])
    if not 0 < table_oid <= 0xFFFFFFFF or table_oid == oid:
        return None

    scans = 0
    for source, prior in before.items():
        leading = prior.indexes.get(oid)
        trailing = after[source].indexes.get(oid)
        if leading is None or trailing is None:
            return None
        if any(
            tuple(row[name] for name in IDENTITY) != identity
            or index_flags(row) != protection
            for row in (leading, trailing)
        ):
            return None
        first_storage = tuple(leading[name] for name in STORAGE)
        last_storage = tuple(trailing[name] for name in STORAGE)
        if (
            first_storage != last_storage
            or not all(exact_count(value) > 0 for value in first_storage[:2])
        ):
            return None
        scans += counter_delta(leading, trailing, "idx_scan")
    leading = before[primary].indexes[oid]
    counters = {name: counter_delta(leading, reference, name) for name in TABLE_COUNTERS}
    if counters["n_tup_hot_upd"] > counters["n_tup_upd"] or scans > MAX_BIGINT:
        return None
    return {
        **{name: reference[name] for name in IDENTITY},
        **protection,
        "table_oid": table_oid,
        "index_oid": oid,
        "continuous": True,
        "size_bytes": exact_count(reference["size_bytes"]),
        "idx_scan": scans,
        **counters,
    }


def bundle(before, after):
    before = snapshots(before)
    after = snapshots(after)
    if before.keys() != after.keys():
        raise ValueError("Before and after must capture the same PostgreSQL nodes")
    primary = [source for source, snapshot in before.items() if not snapshot.standby]
    if len(primary) != 1:
        raise ValueError("Expected exactly one primary and optionally its physical read replicas")
    primary = primary[0]
    first, last = before[primary], after[primary]
    for source, prior in before.items():
        later = after[source]
        if prior.database != first.database or not prior.same_incarnation(later):
            raise ValueError("Node database, version, role, process, counter reset, or capture order changed")
        if prior.captured > first.captured or later.captured < last.captured:
            raise ValueError("Each replica must cover the entire primary capture interval")
    indexes = []
    for oid, reference in sorted(last.indexes.items()):
        try:
            result = observed_index(oid, reference, before, after, primary)
        except (ValueError, KeyError, TypeError):
            result = None
        if result is not None:
            indexes.append(result)
    return {
        "version": 1,
        "observation": {
            "started_at": first.captured.isoformat(),
            "ended_at": last.captured.isoformat(),
            "representative": True,
            "all_read_nodes_observed": True,
        },
        "indexes": indexes,
    }, len(last.indexes) - len(indexes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, action="append", required=True)
    parser.add_argument("--after", type=Path, action="append", required=True)
    parser.add_argument(
        "--confirm-observation", action="store_true", required=True,
        help="Confirm representative traffic, every read node observed, and uninterrupted counters and index identity",
    )
    args = parser.parse_args()
    try:
        artifact, skipped = bundle(
            [json.loads(path.read_text(encoding="utf-8")) for path in args.before],
            [json.loads(path.read_text(encoding="utf-8")) for path in args.after],
        )
    except (ValueError, TypeError, KeyError, OSError) as error:
        parser.exit(2, f"Could not build index observation. {error}\n")
    json.dump(artifact, sys.stdout, indent=2, allow_nan=False)
    sys.stdout.write("\n")
    if skipped:
        print(f"Skipped {skipped} indexes with incomplete or changed evidence.", file=sys.stderr)


if __name__ == "__main__":
    main()
