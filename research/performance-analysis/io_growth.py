"""Check Nyx evidence and count executed SQLite SELECTs for two equivalent reports."""

import argparse
import inspect
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from measure import isolated_environment


def account(db: sqlite3.Connection, key: int):
    return db.execute("SELECT name FROM accounts WHERE id = ?", (key,)).fetchone()


def report(rows: list[int], db: sqlite3.Connection):
    result = []
    for row in rows:
        result.append(account(db, row))
    return result


def batched_report(rows: list[int], db: sqlite3.Connection):
    keys = list(dict.fromkeys(rows))
    found = {}
    for start in range(0, len(keys), 64):
        batch = keys[start:start + 64]
        placeholders = ", ".join("?" for _ in batch)
        query = f"SELECT id, name FROM accounts WHERE id IN ({placeholders})"
        for key, name in db.execute(query, batch):
            found[key] = (name,)
    return [found.get(row) for row in rows]


def check(binary):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        root = home / "sample"
        root.mkdir()
        (root / "repository.py").write_text("import sqlite3\n" + inspect.getsource(account))
        (root / "reports.py").write_text(
            "import sqlite3\nfrom repository import account\n"
            + inspect.getsource(report) + "\n" + inspect.getsource(batched_report)
        )
        output = json.loads(subprocess.check_output(
            [binary, "scan", root, "--database", "--no-performance", "--all",
             "--no-verify", "--index", "off", "--format", "json", "--quiet"],
            env=isolated_environment(home), cwd=home,
        ))
    hits = [d["evidence"]["performance"] for d in output["findings"]
            if d["id"] == "perf.python.query_in_loop"]
    assert len(hits) == 1, hits
    finding = hits[0]
    assert [s["function"] for s in finding["trace"]] == ["report", "account"], finding
    assert (finding["work_bound"], finding["work_unit"]) == ("len(rows)", "query executions")


def measured(db, run, rows):
    count = 0

    def observe(statement):
        nonlocal count
        count += int(statement.startswith("SELECT "))

    db.set_trace_callback(observe)
    try:
        return run(rows, db), count
    finally:
        db.set_trace_callback(None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    check(parser.parse_args().binary.resolve(strict=True))
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT)")
        db.executemany("INSERT INTO accounts VALUES (?, ?)", [(i, str(i)) for i in range(120)])
        results = []
        for size in (0, 1, 64, 65, 130, 1000, 4000):
            # Include reordered, missing and repeated IDs.
            rows = [(37 * i) % 130 for i in range(size)]
            original, before = measured(db, report, rows)
            batched, after = measured(db, batched_report, rows)
            unique = len(set(rows))
            assert original == batched == [(str(i),) if i < 120 else None for i in rows]
            assert (before, after) == (size, (unique + 63) // 64)
            results.append(dict(rows=size, distinct=unique, original=before, batched=after))
        print(json.dumps(results, indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
