#!/usr/bin/env python3
"""Exercise the SQL collector and Nyx against an isolated PostgreSQL 17 database."""

import argparse
import json
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path


CAPTURE = Path(__file__).with_name("capture-workload.sql")
PROBE = "nyx_live_workload_probe"
SORT_PROBE = "nyx_live_temporary_io_probe"


def psql(command, sql, *options):
    return subprocess.run(
        [*command, "-XqAt", "-v", "ON_ERROR_STOP=1", *options],
        input=sql,
        text=True,
        stdout=subprocess.PIPE,
        check=True,
        timeout=60,
    ).stdout


def capture_sql():
    return 'SET ROLE :"reader";\n' + CAPTURE.read_text(encoding="utf-8") + "\nRESET ROLE;\n"


def workload_captures(command, reader, first_calls, second_calls):
    # Keep the prepared statement in one session across all three captures.
    # The first capture sees it parsed with no recorded plans or executions.
    sql = capture_sql()
    result = psql(
        command,
        f"PREPARE {PROBE} AS SELECT pg_sleep(current_setting('nyx.delay')::double precision) AS {PROBE};\n"
        + sql
        + "SET nyx.delay = '0.04';\n"
        + f"EXECUTE {PROBE};\n" * first_calls
        + sql
        + "SET nyx.delay = '0.08';\n"
        + f"EXECUTE {PROBE};\n" * second_calls
        + sql,
        "-v", f"reader={reader}", "-v", "source_id=nyx-postgres-17-live",
    )
    snapshots = [read_capture(line) for line in result.splitlines() if line.strip()]
    if len(snapshots) != 3:
        raise RuntimeError(f"Expected three workload captures, got {len(snapshots)}")
    return snapshots


def run_sort(command, rows):
    psql(command, f"""
        SET work_mem = '64kB';
        SET max_parallel_workers_per_gather = 0;
        SELECT sum(length(payload)) AS {SORT_PROBE}
        FROM (
            SELECT repeat(md5(n::text), 32) AS payload
            FROM generate_series(1, {rows}) AS n
            ORDER BY payload
        ) AS sorted;
    """)


def capture(command, reader):
    result = psql(
        command,
        capture_sql(),
        "-v", f"reader={reader}", "-v", "source_id=nyx-postgres-17-live",
    )
    return read_capture(result)


def read_capture(result):
    if any(marker in result for marker in (PROBE, SORT_PROBE)):
        raise RuntimeError("The capture includes statement text")
    snapshot = json.loads(result)
    if snapshot.get("statements_complete") is not True:
        raise RuntimeError("The collector must mark its statement snapshot complete")
    return snapshot


def statement_rows(snapshot):
    return {
        (row["userid"], row["queryid"], row["toplevel"]): row
        for row in snapshot["statements"]
    }


def workload_identity(baseline, before, after, first_calls, second_calls):
    early, middle, late = map(statement_rows, (baseline, before, after))
    baseline_time = datetime.fromisoformat(baseline["captured_at"])
    identities = []
    for key in middle.keys() & late.keys():
        second, third = middle[key], late[key]
        if (
            key[2]
            and key not in early
            and datetime.fromisoformat(second["stats_since"]) < baseline_time
            and int(second["calls"]) == first_calls
            and int(third["calls"]) - int(second["calls"]) == second_calls
            and second["stats_since"] == third["stats_since"]
        ):
            identities.append(key)
    if len(identities) != 1:
        raise RuntimeError(f"Expected one pre-capture prepared statement, got {identities!r}")
    return identities[0]


def spill_identity(before, after):
    early, late = map(statement_rows, (before, after))
    identities = []
    for key in early.keys() & late.keys():
        first, second = early[key], late[key]
        blocks = int(second["temp_blks_written"]) - int(first["temp_blks_written"])
        if (
            key[2]
            and first["stats_since"] == second["stats_since"]
            and blocks * after["block_size"] >= 128 * 1024**2
        ):
            identities.append(key)
    if len(identities) != 1:
        raise RuntimeError(f"Expected exactly one spilling statement, got {identities!r}")
    return identities[0]


def check_nyx(nyx, workload, key, expected_rules):
    with tempfile.TemporaryDirectory(prefix="nyx-postgres-workload-") as directory:
        artifact = Path(directory) / "live.pg-workload.json"
        artifact.write_text(json.dumps(workload, indent=2), encoding="utf-8")
        scan = subprocess.run(
            [
                str(nyx), "scan", str(artifact), "--database", "--index", "off",
                "--no-verify", "--all", "--format", "json", "--quiet",
            ],
            text=True,
            stdout=subprocess.PIPE,
            check=True,
            timeout=60,
        )
    if any(marker in scan.stdout for marker in (PROBE, SORT_PROBE)):
        raise RuntimeError("The scan output includes statement text")
    report = json.loads(scan.stdout)
    expected_label = (
        f"database OID {workload['after']['dbid']}, role OID {key[0]}, query ID {key[1]}"
    )
    matching = set()
    for finding in report["findings"]:
        if finding["id"] == "postgres.workload.invalid_artifact":
            raise RuntimeError(finding["message"])
        if ["Statement", expected_label] in finding.get("labels", []):
            matching.add(finding["id"])
    if not expected_rules <= matching:
        raise RuntimeError(
            f"Expected {sorted(expected_rules)} for {expected_label}, got {sorted(matching)}"
        )
    print(f"PostgreSQL {workload['after']['server_version_num']} capture produced {', '.join(sorted(matching))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nyx", type=Path, required=True)
    parser.add_argument("--reader-role", required=True)
    parser.add_argument(
        "--psql", nargs=argparse.REMAINDER, required=True,
        help="Command and connection arguments for an isolated PostgreSQL 17 database. Supply this option last.",
    )
    args = parser.parse_args()
    if not args.psql:
        parser.error("--psql requires a command")
    version = int(psql(args.psql, "SHOW server_version_num;"))
    if not 170000 <= version < 180000:
        raise RuntimeError(f"Expected a PostgreSQL 17 server, got {version}")
    non_superuser = psql(
        args.psql,
        'SET ROLE :"reader"; SELECT NOT rolsuper FROM pg_roles WHERE rolname = current_user;',
        "-v", f"reader={args.reader_role}",
    ).strip()
    if non_superuser != "t":
        raise RuntimeError("The collector test expects a non-superuser statistics role")

    baseline, before, after = workload_captures(args.psql, args.reader_role, 32, 40)
    key = workload_identity(baseline, before, after, 32, 40)
    check_nyx(
        args.nyx, {"version": 1, "before": baseline, "after": before}, key,
        {"postgres.workload.execution_hotspot"},
    )
    check_nyx(
        args.nyx, {"version": 1, "baseline": baseline, "before": before, "after": after}, key,
        {"postgres.workload.execution_hotspot", "postgres.workload.execution_regression"},
    )

    run_sort(args.psql, 100)
    before = capture(args.psql, args.reader_role)
    run_sort(args.psql, 80_000)
    after = capture(args.psql, args.reader_role)
    check_nyx(
        args.nyx, {"version": 1, "before": before, "after": after}, spill_identity(before, after),
        {"postgres.workload.temporary_io"},
    )


if __name__ == "__main__":
    main()
