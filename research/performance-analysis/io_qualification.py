"""Evaluate per-item reads on paired synthetic Python and Rust sources.

Run python3 -B research/performance-analysis/io_qualification.py --binary PATH --check.
Each pair has a positive and a negative driver. Both use the same loop and
call signature. The operation, execution context or cache behavior changes.
Labels describe the supported read models, including their deliberate
exclusions. This regression sample does not estimate field precision.

The scanner only reads the generated sources. No requests or queries run.
"""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from measure import isolated_environment
from memory_qualification import duplicates, score


PY_HTTP = "perf.python.http_request_in_loop"
RS_HTTP = "perf.rust.http_request_in_loop"
SQLITE = "perf.python.query_in_loop"
RUST_SQL = "perf.rust.query_in_loop"
DJANGO = "perf.django.query_in_loop"
MODES = {
    "default": [],
    "performance": ["--performance"],
    "database": ["--database", "--no-performance"],
    "combined": ["--all-domains"],
}


@dataclass(frozen=True)
class Pair:
    name: str
    positive: str
    negative: str
    extra: str = ""
    direct: bool = False
    cached: bool = False


# Each expression is the body of a separate helper unless marked direct.
# The extra argument, when present, is stable across the driver's loop.
CASES = {
    PY_HTTP: [
        Pair("module_get", "requests.get(item, timeout=3)",
             "requests.get('https://example.test/', timeout=3)"),
        Pair("alias_head", "web.head(item)", "web.post(item)"),
        Pair("literal_verb", "requests.request('GET', item, timeout=3)",
             "requests.request('PUT', item, timeout=3)"),
        Pair("keyword_url", "web.get(url=item)", "web.get(url=home)", "home: str"),
        Pair("session", "client.get(item, timeout=3)",
             "client.post(item, timeout=3)", "client: requests.Session", direct=True),
        Pair("client_head", "client.head(item)", "client.build_request('HEAD', item)",
             "client: web.Client", direct=True),
        Pair("query_value", "web.get('https://example.test/', params={'id': item})",
             "web.get('https://example.test/', headers={'X-Id': item})"),
        Pair("async_send", "await client.get(item)", "client.get(item)",
             "client: web.AsyncClient"),
        Pair("async_method", "await client.request('HEAD', item)",
             "await client.request('DELETE', item)", "client: web.AsyncClient", direct=True),
        Pair("unrelated_get", "requests.get(item, timeout=5)", "mapping.get(item)",
             "mapping: dict"),
        Pair("memoized", "web.get(item)", "web.get(item)", cached=True),
    ],
    SQLITE: [
        Pair("connection", "db.execute('SELECT name FROM users WHERE id=?', (item,))",
             "db.execute('DELETE FROM users WHERE id=?', (item,))",
             "db: sqlite3.Connection", direct=True),
        Pair("cursor", "cur.execute('SELECT * FROM users WHERE id=?', [item])",
             "cur.execute('SELECT * FROM users WHERE id=?', [0])", "cur: Cursor"),
        Pair("derived_cursor", "db.cursor().execute('SELECT name FROM users WHERE id=?', (item,))",
             "db.cursor().execute('UPDATE users SET active=0 WHERE id=?', (item,))",
             "db: sqlite3.Connection"),
        Pair("named_bind", "db.execute('SELECT * FROM users WHERE id=:k', {'k': item})",
             "db.execute('SELECT * FROM users WHERE id=:k', {'k': 1, 'unused': item})",
             "db: sqlite3.Connection", direct=True),
        Pair("numbered", "cur.execute('SELECT name FROM users WHERE id=?1 OR manager=?1', (item,))",
             "cur.execute('SELECT name FROM users WHERE id IN (?1, ?2)', (item, 7))",
             "cur: Cursor"),
        Pair("two_binds", "db.execute('SELECT * FROM users WHERE id=? AND active=?', (item, 1))",
             "db.execute('SELECT * FROM users WHERE id IN (?, ?)', (item, 1))",
             "db: sqlite3.Connection"),
        Pair("fetch", "cur.execute('SELECT name FROM users WHERE id=?', (item,)).fetchone()",
             "cur.execute('SELECT name FROM users').fetchall()", "cur: Cursor", direct=True),
        Pair("batch", "cur.execute('SELECT * FROM users WHERE id=?', (item,))",
             "cur.executemany('INSERT INTO users(id) VALUES (?)', [(item,)])", "cur: Cursor"),
        Pair("comment", "db.execute('/* query */ SELECT ? -- id', (item,))",
             "db.execute('SELECT 1 -- ?', ())", "db: sqlite3.Connection"),
        Pair("quoted_marker", "cur.execute(\"SELECT '?' FROM users WHERE id=?\", (item,))",
             "cur.execute(\"SELECT '?' FROM users\", ())", "cur: Cursor"),
        Pair("memoized", "db.execute('SELECT name FROM users WHERE id=?', (item,)).fetchone()",
             "db.execute('SELECT name FROM users WHERE id=?', (item,)).fetchone()",
             "db: sqlite3.Connection", cached=True),
    ],
    DJANGO: [
        Pair("direct_get", "User.objects.get(pk=item)", "User.objects.get(pk=1)"),
        Pair("exists", "User.objects.filter(owner=item).exists()",
             "User.objects.filter(owner=item)"),
        Pair("count", "User.objects.filter(team=item).count()",
             "User.objects.filter(team__in=[item, other]).count()", "other: int"),
        Pair("first", "User.objects.filter(pk=item).first()",
             "User.objects.filter(pk=item).order_by('name')"),
        Pair("last", "User.objects.exclude(pk=item).last()",
             "User.objects.exclude(pk=item).iterator()"),
        Pair("projection", "User.objects.filter(owner=item).values('name').first()",
             "User.objects.filter(owner=item).values('name')"),
        Pair("materialize", "list(User.objects.filter(group=item))",
             "User.objects.in_bulk([item, other])", "other: int"),
        Pair("related", "User.objects.select_related('team').get(pk=item)",
             "User.objects.select_related('team').filter(pk=item)"),
        Pair("async_read", "await User.objects.aget(pk=item)", "User.objects.aget(pk=item)"),
        Pair("dict_get", "User.objects.get(pk=item)", "users.get(item)", "users: dict"),
        Pair("memoized", "User.objects.get(pk=item)", "User.objects.get(pk=item)", cached=True),
        Pair("write", "User.objects.filter(pk=item).exists()",
             "User.objects.filter(pk=item).update(active=True)"),
    ],
    RS_HTTP: [
        Pair("blocking", "reqwest::blocking::get(item)",
             'reqwest::blocking::get("https://example.test/")', direct=True),
        Pair("async_get", "reqwest::get(item).await", "reqwest::get(item)"),
        Pair("blocking_client", "client.get(item).send()", "client.get(item)",
             "client: &reqwest::blocking::Client"),
        Pair("request_builder", "client.get(item).send().await", "client.get(item).build()",
             "client: &reqwest::Client", direct=True),
        Pair("async_send", "client.get(item).send().await", "client.get(item).send()",
             "client: &reqwest::Client"),
        Pair("mutation", "client.get(item).send()", "client.post(item).send()",
             "client: &SyncClient", direct=True),
        Pair("header", 'client.get(item).header("Accept", "text/plain").send()',
             'client.get("https://example.test/").header("X-Id", item).send()',
             "client: &SyncClient"),
        Pair("query", 'client.get("https://example.test/").query(&[("key", item)]).send()',
             'client.get("https://example.test/").bearer_auth(item).send()',
             "client: &SyncClient"),
        Pair("async_header", 'client.get(item).header("Accept", "text/plain").send().await',
             'client.get("https://example.test/").header("X-Id", item).send().await',
             "client: &reqwest::Client"),
        Pair("constructor", "reqwest::blocking::Client::new().get(item).send()",
             "reqwest::blocking::Client::new().get(item).build()", direct=True),
        Pair("fixed_url", "client.get(item).send().await",
             'client.get("https://example.test/").send().await', "client: &reqwest::Client"),
    ],
    RUST_SQL: [
        Pair("optional", 'sqlx::query("SELECT * FROM users WHERE id=$1").bind(item).fetch_optional(pool).await',
             'sqlx::query("SELECT * FROM users WHERE id=$1").bind(item)', "pool: &sqlx::PgPool"),
        Pair("one", 'sqlx::query("SELECT * FROM users WHERE id=$1").bind(item).fetch_one(pool).await',
             'sqlx::query("SELECT * FROM users WHERE id=$1").bind(item).fetch_one(pool)',
             "pool: &sqlx::PgPool", direct=True),
        Pair("many", 'sqlx::query("SELECT name FROM users WHERE team=$1").bind(item).fetch_all(pool).await',
             'sqlx::query("SELECT name FROM users WHERE team=ANY($1)").bind(vec![item]).fetch_all(pool).await',
             "pool: &sqlx::PgPool"),
        Pair("alias", 'query("SELECT name FROM users WHERE id=$1").bind(item).fetch_one(pool).await',
             'query("DELETE FROM users WHERE id=$1 RETURNING name").bind(item).fetch_one(pool).await',
             "pool: &sqlx::PgPool"),
        Pair("two_binds", 'sqlx::query("SELECT * FROM users WHERE id=$1 AND team=$2").bind(item).bind(7).fetch_all(pool).await',
             'sqlx::query("SELECT * FROM users WHERE id IN ($1, $2)").bind(item).bind(7).fetch_all(pool).await',
             "pool: &sqlx::PgPool", direct=True),
        Pair("fixed_bind", 'sqlx::query("SELECT name FROM teams WHERE id=$1").bind(item).fetch_one(pool).await',
             'sqlx::query("SELECT name FROM teams WHERE id=$1").bind(1).fetch_one(pool).await',
             "pool: &sqlx::PgPool"),
        Pair("row", 'db.query_row("SELECT id FROM users WHERE id=?", [item], |r| r.get::<_, i64>(0))',
             'db.query_row("SELECT id FROM users WHERE id=?", [1], |r| r.get::<_, i64>(0))',
             "db: &rusqlite::Connection", direct=True),
        Pair("rows_in", 'db.query_row("SELECT COUNT(*) FROM users WHERE team=?1", [item], |r| r.get::<_, i64>(0))',
             'db.query_row("SELECT COUNT(*) FROM users WHERE team IN (?1, ?2)", [item, &7], |r| r.get::<_, i64>(0))',
             "db: &Connection"),
        Pair("write", 'db.query_row("SELECT id FROM users WHERE id=?1", [item], |r| r.get::<_, i64>(0))',
             'db.execute("DELETE FROM users WHERE id=?1", [item])', "db: &Connection"),
        Pair("connection", 'db.query_row("SELECT id FROM users WHERE id=?", [item], |r| r.get::<_, i64>(0))',
             'db.prepare("SELECT id FROM users WHERE id=?")', "db: &rusqlite::Connection"),
        Pair("quoted", 'db.query_row("SELECT ? /* IN */", [item], |r| r.get::<_, i64>(0))',
             'db.query_row("SELECT 1 -- ?", [], |r| r.get::<_, i64>(0))',
             "db: &rusqlite::Connection", direct=True),
    ],
}

PY_MODULES = {
    PY_HTTP: ("network", ["import requests", "import httpx as web"]),
    SQLITE: ("storage", ["import sqlite3", "from sqlite3 import Cursor"]),
    DJANGO: ("accounts", ["from shop.models import Account as User"]),
}
RS_MODULES = {
    RS_HTTP: ("network", ["use reqwest::blocking::Client as SyncClient;"]),
    RUST_SQL: ("storage", ["use sqlx::query;", "use rusqlite::Connection;"]),
}


def arguments(case):
    if not case.extra:
        return "", ""
    return ", " + case.extra, ", " + case.extra.split(":")[0]


def python_case(rule, case, positive, driver, helper):
    module = PY_MODULES[rule][0]
    name = ("read_" if positive else "control_") + case.name
    ty = "str" if rule == PY_HTTP else "int"
    prefix = "async " if "await " in case.positive else ""
    extra, actual = arguments(case)
    expr = case.positive if positive else case.negative
    if not case.direct:
        if case.cached and not positive:
            helper.append("@cache")
        helper.extend([f"{prefix}def {name}(item: {ty}{extra}):", f"    return {expr}", ""])
        expr = ("await " if prefix else "") + f"{module}.{name}(item{actual})"
    driver.extend([f"{prefix}def run_{name}(rows: list[{ty}]{extra}):",
                   "    for item in rows:", f"        result = {expr}", ""])
    return f"{module}_drivers.py:{len(driver) - 1}"


def rust_case(rule, case, positive, driver, helper):
    module = RS_MODULES[rule][0]
    name = ("read_" if positive else "control_") + case.name
    ty, elem, pattern = ("&str", "&str", "&item") if rule == RS_HTTP else ("&i64", "i64", "item")
    prefix = "async " if ".await" in case.positive else ""
    extra, actual = arguments(case)
    expr = case.positive if positive else case.negative
    if not case.direct:
        helper.extend([f"pub {prefix}fn {name}(item: {ty}{extra}) {{",
                       f"    let _ = {expr};", "}", ""])
        expr = f"{module}::{name}(item{actual})" + (".await" if prefix else "")
    driver.extend([f"{prefix}fn run_{module}_{name}(rows: &[{elem}]{extra}) {{",
                   f"    for {pattern} in rows {{", f"        let _ = {expr};", "    }", "}", ""])
    return f"src/lib.rs:{len(driver) - 3}"


def materialize(root):
    labels = {}
    rust = [f"mod {name};" for name, _ in RS_MODULES.values()]
    files = {"src/lib.rs": rust}
    for rule, cases in CASES.items():
        if len(cases) < 10 or len({case.name for case in cases}) != len(cases):
            raise ValueError(f"Expected at least ten distinct pairs for {rule}")
        if rule in PY_MODULES:
            module, imports = PY_MODULES[rule]
            driver = [*imports, f"import {module}_reads as {module}", ""]
            helper = [*imports, "from functools import cache", ""]
            files[f"{module}_drivers.py"] = driver
            files[f"{module}_reads.py"] = helper
            render = python_case
        else:
            module, imports = RS_MODULES[rule]
            driver = rust
            driver.extend([*imports, ""])
            helper = [*imports, ""]
            files[f"src/{module}.rs"] = helper
            render = rust_case
        labels[rule] = [
            {case.name: render(rule, case, positive, driver, helper) for case in cases}
            for positive in (True, False)
        ]

    sources = {name: "\n".join(lines) for name, lines in files.items()}
    for name, source in sources.items():
        if name.endswith(".py"):
            compile(source, name, "exec")
        path = root / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(source, encoding="utf-8")
    sample = json.dumps([sources, labels], sort_keys=True).encode()
    return labels, hashlib.sha256(sample).hexdigest()


def scan(binary, root, env, flags):
    cmd = [binary, "scan", root, "--all", "--index", "off", "--no-verify",
           "--quiet", "--format", "json", *flags]
    report = json.loads(subprocess.check_output(cmd, cwd=root, env=env))
    hits = {rule: Counter() for rule in CASES}
    for finding in report["findings"] + report.get("performance_advisories", []):
        rule = finding["id"]
        if rule in hits:
            path = (root / finding["path"]).relative_to(root).as_posix()
            hits[rule][f"{path}:{finding['line']}"] += 1
    return hits


def check_replay(binary, root, env, edit=None):
    """Compare complete evidence before and after editing only a helper."""
    config = Path(subprocess.check_output([binary, "config", "path"], cwd=root,
                                          env=env, text=True).strip()).resolve()
    config.relative_to(Path(env["HOME"]))
    config.mkdir(parents=True, exist_ok=True)
    (config / "nyx.local").write_text('[advisory]\nperformance = "full"\ndatabase = true\n')

    def report(index, verify=False):
        args = [binary, "scan", root, "--all", "--index", index, "--no-verify", "--format", "json"]
        settings = dict(env)
        if verify:
            settings.update(NYX_INCREMENTAL_VERIFY="1",
                            RUST_LOG="nyx_scanner::commands::scan[{reused}]=info")
        else:
            args.append("--quiet")
        run = subprocess.run(args, env=settings, cwd=root, capture_output=True, text=True, check=True)
        if verify and not any("verify_mismatches: 0" in line and "reused: " in line
                              and "reused: 0," not in line for line in run.stderr.splitlines()):
            raise ValueError("Expected verified cache reuse with zero mismatches")
        return json.loads(run.stdout)

    expected = report("off")
    subprocess.run([binary, "index", "build", root], cwd=root, env=env,
                   capture_output=True, check=True)
    for index in ("auto", "rebuild", "auto"):
        if report(index) != expected:
            raise ValueError(f"Full report differs on {index} replay")
    if report("auto", verify=True) != expected:
        raise ValueError("Verified replay differs from unindexed report")
    if edit is not None:
        edit(root)
    else:
        helper = root / "network_reads.py"
        pair = CASES[PY_HTTP][0]
        helper.write_text(helper.read_text().replace(pair.positive, pair.negative, 1))
    edited = report("auto")
    if edited == expected or edited != report("off") or edited != report("auto", verify=True):
        raise ValueError("Helper-only edit did not refresh the complete report")
    if edit is not None and edited != report("rebuild"):
        raise ValueError("Rebuild disagrees after editing the helper")
    return edited


def evaluate(labels, reports):
    results, leaks, differences = {}, {}, {}
    for rule, (positive, negative) in labels.items():
        mode = "performance" if rule in (PY_HTTP, RS_HTTP) else "database"
        hits = reports[mode][rule]
        result = score(positive, negative, hits)
        result["findings"] = result.pop("full")
        result["mode"] = mode
        result["helper_pairs"] = sum(not pair.direct for pair in CASES[rule])
        results[rule] = result
        for disabled in set(MODES) - {mode, "combined"}:
            if unexpected := reports[disabled][rule]:
                leaks.setdefault(disabled, {})[rule] = sorted(unexpected.elements())
        combined = reports["combined"][rule]
        if combined != hits:
            differences[rule] = dict(missing=sorted((hits - combined).elements()),
                                     unexpected=sorted((combined - hits).elements()))
    return dict(rules=results, leaked_sites=leaks, combined_differences=differences,
                duplicate_sites=duplicates(reports["combined"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--check", action="store_true",
                        help="Fail on misses, extra reports, duplicates or mode disagreements")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "sample"
        root.mkdir()
        labels, sample = materialize(root)
        home = root.parent / "home"
        home.mkdir()
        env = isolated_environment(home)
        reports = {mode: scan(binary, root, env, flags) for mode, flags in MODES.items()}
        if args.check:
            check_replay(binary, root, env)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during qualification")
    results = evaluate(labels, reports)
    print(json.dumps(dict(binary_sha256=digest, sample_sha256=sample, **results),
                     indent=2, sort_keys=True))
    if args.check and (results["leaked_sites"] or results["combined_differences"]
                       or results["duplicate_sites"] or any(
                           r["false_positives"] or r["misses"] for r in results["rules"].values())):
        raise SystemExit("I/O qualification failed")


if __name__ == "__main__":
    main()
