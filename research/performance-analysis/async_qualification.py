"""Score paired async drivers in the public CLI.

Run python3 -B research/performance-analysis/async_qualification.py --binary PATH --check.
Each blocking pair calls a synchronous helper in another file. Each wait
pair changes how a read runs or whether it is independent. Paced HTTP still
requires a per-item finding, without sequential-await evidence.

The generated sources are scanned only. No HTTP or file operations in the
fixtures run. These synthetic regression scores do not estimate field precision.
"""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from textwrap import indent

from io_qualification import MODES, PY_HTTP, RS_HTTP
from measure import isolated_environment
from memory_qualification import duplicates, score


SLEEP = "perf.python.blocking_sleep"
SYNC_HTTP = "perf.python.sync_http_in_async"
RUST_BLOCK = "perf.rust.blocking_in_async"
PY_FILE = "perf.python.sequential_await"
RS_FILE = "perf.rust.sequential_await"


@dataclass(frozen=True)
class Block:
    name: str
    operation: str
    control: str = ""
    dispatch: str = ""
    constant: bool = False


# The control changes the helper body or the way the driver calls it.
BLOCKS = {
    SLEEP: [
        Block("literal", "time.sleep(0.25)", "time.sleep(0)", constant=True),
        Block("qualified", "time.sleep(value)", "return asyncio.sleep(value)"),
        Block("alias", "clock.sleep(value)", "return lambda: clock.sleep(value)"),
        Block("local_import", "from time import sleep\nsleep(value)",
              "from asyncio import sleep\nreturn sleep(value)"),
        Block("captured", "wait = pause\nwait(value)", "wait = lambda x: x\nwait(value)"),
        Block("generator", "pause(value)", "yield pause(value)"),
        Block("shadow", "pause(value)", "pause = lambda x: x\npause(value)"),
        Block("deferred", "clock.sleep(1)", dispatch="lambda: {call}", constant=True),
        Block("thread", "time.sleep(value)", dispatch="await asyncio.to_thread({fn}, value)"),
        Block("executor", "pause(value)",
              dispatch="await asyncio.get_running_loop().run_in_executor(None, {fn}, value)"),
    ],
    SYNC_HTTP: [
        Block("get", "requests.get(value, timeout=2)", "return requests.get"),
        Block("session", "with requests.Session() as s:\n    s.get(value, timeout=2)",
              "with requests.Session() as s:\n    return s.get"),
        Block("aliased_post", "upload(value, timeout=2)", "return lambda: upload(value, timeout=2)"),
        Block("head", "web.head(value)", "return web.AsyncClient().head(value)"),
        Block("request", "requests.request('GET', value, timeout=2)",
              "requests.request('GET', '/relative', timeout=2)"),
        Block("httpx_client", "client = web.Client()\nclient.get(value)",
              "client = web.Client()\nclient.build_request('GET', value)"),
        Block("context", "with web.Client(timeout=5) as c:\n    c.put(value)",
              "with web.Client(timeout=5) as c:\n    c.build_request('PUT', value)"),
        Block("urlopen", "open_url(value)", "return (open_url(url) for url in [value])"),
        Block("thread", "requests.Session().get(value, timeout=1)",
              dispatch="await asyncio.to_thread({fn}, value)"),
        Block("lazy_driver", "web.get(value)", dispatch="({fn}(url) for url in [value])"),
    ],
    RUST_BLOCK: [
        Block("sleep", "pause(std::time::Duration::from_millis(10))",
              "tokio::time::sleep(std::time::Duration::from_millis(10))", constant=True),
        Block("park", "std::thread::park()", "std::thread::yield_now()", constant=True),
        Block("file", "std::fs::read(value)", "tokio::fs::read(value)"),
        Block("alias", "disk::read_to_string(value)", "tokio::fs::read_to_string(value)"),
        Block("directory", "disk::read_dir(value)", "tokio::fs::read_dir(value)"),
        Block("open", "std::fs::File::open(value)", "tokio::fs::File::open(value)"),
        Block("http", "reqwest::blocking::get(value)", "reqwest::get(value)"),
        Block("builder", "Http::new().get(value).send()", "Http::new().get(value).build()"),
        Block("thread", 'disk::write(value, b"data")',
              dispatch="tokio::task::spawn_blocking(move || {call}).await"),
        Block("deferred", "disk::File::create(value)", dispatch="move || {call}"),
    ],
}


@dataclass(frozen=True)
class Wait:
    name: str
    operation: str
    control: str = "paced"
    shape: str = "loop"


# HTTP controls retain the request. A delay before the operation makes
# concurrent execution inappropriate, including when it lives in a helper.
WAITS = {
    PY_FILE: [
        Wait("bytes", "asyncio.to_thread(Path.read_bytes, item)", "unawaited"),
        Wait("text", "asyncio.to_thread(item.read_text)"),
        Wait("bound", "worker(item.read_bytes)", "guard"),
        Wait("constructor", "asyncio.to_thread(Path(item).read_text)", "fixed"),
        Wait("write", "worker(Path.read_bytes, item)", "write"),
        Wait("shared", "worker(Path.read_text, item)", "shared", "collect"),
        Wait("expression", "worker(Path.read_text, item, encoding='utf-8')", "lazy", "list"),
        Wait("ordered", "asyncio.to_thread(Path.read_text, item)", "break"),
        Wait("helper", "worker(item.read_bytes)", "helper_paced", "helper"),
        Wait("helper_text", "asyncio.to_thread(item.read_text, encoding='utf-8')",
             "unawaited", "helper"),
    ],
    RS_FILE: [
        Wait("bytes", "tokio::fs::read(item)", "unawaited"),
        Wait("text", "tokio::fs::read_to_string(item)"),
        Wait("metadata", "tokio::fs::metadata(item)", "guard"),
        Wait("canonical", "tokio::fs::canonicalize(item)", "fixed"),
        Wait("write", "disk::read(item)", "write"),
        Wait("shared", "tokio::fs::read(item)", "shared", "collect"),
        Wait("symlink", "disk::symlink_metadata(item)", "break"),
        Wait("link", "disk::read_link(item)", "guard"),
        Wait("helper", "tokio::fs::read_to_string(item)", "helper_paced", "helper"),
        Wait("helper_bytes", "disk::read(item)", "unawaited", "helper"),
    ],
    PY_HTTP: [
        Wait("get", "client.get(item)"),
        Wait("head", "client.head(item)"),
        Wait("keyword", "client.get(url=item)"),
        Wait("request", "client.request('GET', item)"),
        Wait("query", "client.get('https://example.test/', params={'q': item})"),
        Wait("deadline", "client.head(item, timeout=3)"),
        Wait("collect", "client.get(item, follow_redirects=True)", shape="collect"),
        Wait("verb", "client.request('HEAD', url=item)", shape="collect"),
        Wait("helper", "client.get(item)", "helper_paced", "helper"),
        Wait("helper_head", "client.head(item)", shape="helper"),
    ],
    RS_HTTP: [
        Wait("get", "reqwest::get(item)"),
        Wait("alias", "download(item)"),
        Wait("builder", "client.get(item).send()"),
        Wait("query", 'client.get("https://example.test/").query(&[("id", item)]).send()'),
        Wait("collect", "reqwest::get(item)", shape="collect"),
        Wait("collect_builder", "client.get(item).send()", shape="collect"),
        Wait("helper", "reqwest::get(item)", "helper_paced", "helper"),
        Wait("helper_alias", "download(item)", shape="helper"),
        Wait("helper_builder", "client.get(item).send()", "helper_paced", "helper"),
        Wait("helper_query", 'client.get("https://example.test/").query(&[("key", item)]).send()',
             shape="helper"),
    ],
}

MODULES = {
    SLEEP: ("delays", "import asyncio\nimport time\nimport time as clock\nfrom time import sleep as pause"),
    SYNC_HTTP: ("downloads", "import asyncio\nimport requests\nfrom requests import post as upload\n"
                "import httpx as web\nfrom urllib.request import urlopen as open_url"),
    RUST_BLOCK: ("jobs", "use std::fs as disk;\nuse std::thread::sleep as pause;\n"
                 "use reqwest::blocking::Client as Http;"),
    PY_FILE: ("documents", "import asyncio\nfrom asyncio import to_thread as worker\nfrom pathlib import Path"),
    RS_FILE: ("documents", "use tokio::fs as disk;"),
    PY_HTTP: ("pages", "import asyncio\nimport httpx"),
    RS_HTTP: ("pages", "use reqwest::get as download;"),
}


def blocking(rule, case, positive, name, helper, driver):
    module = MODULES[rule][0]
    rust = rule == RUST_BLOCK
    ty = {SLEEP: "float", SYNC_HTTP: "str", RUST_BLOCK: "&'static str"}[rule]
    formal = "" if case.constant else f"value: {ty}"
    arg = "" if case.constant else "value"
    fn = module + ("::" if rust else ".") + name
    call = f"{fn}({arg})"
    body = case.operation if positive or case.dispatch else case.control
    if not positive and case.dispatch:
        call = case.dispatch.format(fn=fn, call=call)
    if rust:
        helper.extend([f"pub fn {name}({formal}) {{", f"    let _ = {body};", "}", ""])
        driver.extend([f"async fn run_{name}({formal}) {{", f"    let _ = {call};", "}", ""])
        return len(driver) - 2
    helper.extend([f"def {name}({formal}):", *indent(body, "    ").splitlines(), ""])
    driver.extend([f"async def run_{name}({formal}):", f"    return {call}", ""])
    return len(driver) - 1


def waiting(rule, case, positive, name, helper, driver):
    module = MODULES[rule][0]
    rust = rule in (RS_FILE, RS_HTTP)
    control = None if positive else case.control
    ty = "&str" if rust else "Path" if rule == PY_FILE else "str"
    client = {PY_HTTP: ", client: httpx.AsyncClient", RS_HTTP: ", client: &reqwest::Client"}.get(rule, "")
    pace = ("tokio::time::sleep(std::time::Duration::from_millis(10)).await;"
            if rust else "await asyncio.sleep(0.01)")
    expr = case.operation
    if case.shape == "helper":
        header = (f"pub async fn {name}(item: {ty}{client}) {{" if rust
                  else f"async def {name}(item: {ty}{client}):")
        helper.append(header)
        if control == "helper_paced":
            helper.append("    " + pace)
        if rust:
            helper.extend([f"    let _ = {expr}.await;", "}", ""])
        else:
            helper.extend([f"    return await {expr}", ""])
        actual = "item, client" if client else "item"
        expr = module + ("::" if rust else ".") + f"{name}({actual})"
    if control == "fixed":
        expr = expr.replace("item", '"fixed.txt"')
    if control == "write":
        expr = 'disk::write(item, b"data")' if rust else 'worker(Path.write_bytes, item, b"data")'
    if control != "unawaited":
        expr = f"{expr}.await" if rust else f"await {expr}"

    shared = ""
    if control == "shared":
        shared = ", out: &mut Vec<std::io::Result<Vec<u8>>>" if rust else ", out: list"
    driver.append(f"async fn run_{name}(items: &[&str]{client}{shared}) {{" if rust
                  else f"async def run_{name}(items: list[{ty}]{client}{shared}):")
    if case.shape == "list":
        left, right = ("(", ")") if control == "lazy" else ("[", "]")
        driver.extend([f"    return {left}{expr} for item in items{right}", ""])
        return len(driver) - 1
    collect = case.shape == "collect"
    if collect and not shared:
        driver.append("    let mut out = Vec::new();" if rust else "    out = []")
    driver.append("    for &item in items {" if rust else "    for item in items:")
    if control == "paced":
        driver.append("        " + pace)
    if control == "guard":
        driver.append("        if !item.is_empty() {" if rust else "        if item.name:")
    if collect:
        stmt = f"out.push({expr});" if rust else f"out.append({expr})"
    else:
        stmt = f"let _ = {expr};" if rust else expr
    driver.append(("            " if control == "guard" else "        ") + stmt)
    site = len(driver)
    if control == "break":
        driver.append("        break;" if rust else "        break")
    if rust:
        if control == "guard":
            driver.append("        }")
        driver.extend(["    }", "}"])
    elif collect:
        driver.append("    return out")
    driver.append("")
    return site


def materialize(root):
    files = {"src/lib.rs": []}
    labels = {}
    for rule, cases in {**BLOCKS, **WAITS}.items():
        if len(cases) < 10 or len({case.name for case in cases}) != len(cases):
            raise ValueError(f"Expected ten or more distinct pairs for {rule}")
        module, imports = MODULES[rule]
        rust = rule.startswith("perf.rust.")
        path = "src/lib.rs" if rust else f"{module}_drivers.py"
        target = f"src/{module}.rs" if rust else f"{module}.py"
        driver = files.setdefault(path, [])
        driver.append(f"mod {module};" if rust else f"import {module}")
        if rule in WAITS:
            driver.extend(imports.splitlines())
        elif not rust:
            driver.append("import asyncio")
        driver.append("")
        helper = files[target] = [*imports.splitlines(), ""]
        render = blocking if rule in BLOCKS else waiting
        labels[rule] = ({}, {})
        for group, positive in zip(labels[rule], (True, False)):
            for case in cases:
                name = ("hit_" if positive else "control_") + module + "_" + case.name
                line = render(rule, case, positive, name, helper, driver)
                group[case.name] = f"{path}:{line}"
    sources = {path: "\n".join(lines) for path, lines in files.items()}
    for path, source in sources.items():
        if path.endswith(".py"):
            compile(source, path, "exec")
        dest = root / path
        dest.parent.mkdir(exist_ok=True)
        dest.write_text(source, encoding="utf-8")
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def scan(binary, root, env, flags, index="off"):
    cmd = [binary, "scan", root, "--all", "--index", index, "--no-verify",
           "--quiet", "--format", "json", *flags]
    return json.loads(subprocess.check_output(cmd, cwd=root, env=env))


def extract(report, root):
    raw = {rule: Counter() for rule in MODULES}
    hits = {rule: Counter() for rule in MODULES}
    invalid = []
    for finding in report["findings"] + report.get("performance_advisories", []):
        rule = finding["id"]
        if rule not in hits:
            continue
        path = (root / finding["path"]).relative_to(root).as_posix()
        site = f"{path}:{finding['line']}"
        raw[rule][site] += 1
        work = finding.get("evidence", {}).get("performance", {})
        pattern = work.get("async_pattern")
        if rule in (PY_HTTP, RS_HTTP) and pattern != "sequential_await":
            continue
        hits[rule][site] += 1
        if rule in BLOCKS:
            trace = work.get("trace", [])
            if (pattern != "blocking" or len(trace) < 2 or trace[0]["path"] != path
                    or trace[-1]["path"] == path or trace[-1]["span"] != work.get("operation_span")):
                invalid.append(site)
        elif pattern != "sequential_await" or not work.get("loop_span"):
            invalid.append(site)
    return raw, hits, sorted(invalid)


def evaluate(labels, reports):
    raw, hits, invalid = reports["performance"]
    results, leaks, differences, controls = {}, {}, {}, {}
    for rule, (positive, negative) in labels.items():
        result = score(positive, negative, hits[rule])
        result["findings"] = result.pop("full")
        result["helper_pairs"] = (len(positive) if rule in BLOCKS else
                                  sum(case.shape == "helper" for case in WAITS[rule]))
        results[rule] = result
        if rule in (PY_HTTP, RS_HTTP):
            expected = Counter([*positive.values(), *negative.values()])
            if expected != raw[rule]:
                controls[rule] = dict(missing=sorted((expected - raw[rule]).elements()),
                                      extra=sorted((raw[rule] - expected).elements()))
        for mode in ("default", "database"):
            if unexpected := reports[mode][0][rule]:
                leaks.setdefault(mode, {})[rule] = sorted(unexpected.elements())
        for kind, compared, combined in zip(("all", "async"), (raw, hits), reports["combined"]):
            if compared[rule] != combined[rule]:
                differences.setdefault(rule, {})[kind] = dict(
                    missing=sorted((compared[rule] - combined[rule]).elements()),
                    extra=sorted((combined[rule] - compared[rule]).elements()))
    return dict(rules=results, leaked_sites=leaks, combined_differences=differences,
                duplicate_sites=duplicates(raw), http_control_errors=controls,
                invalid_evidence=sorted(set(invalid + reports["combined"][2])))


def replay(binary, root, env, baseline):
    flags = MODES["performance"]
    parity = {index: scan(binary, root, env, flags, index) == baseline
              for index in ("rebuild", "auto")}
    helper = root / "delays.py"
    literal = BLOCKS[SLEEP][0]
    source = helper.read_text(encoding="utf-8")
    helper.write_text(source.replace(literal.operation, literal.control, 1), encoding="utf-8")
    edited = scan(binary, root, env, flags, "auto")
    parity["helper_edit"] = edited != baseline and edited == scan(binary, root, env, flags)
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
        labels, sample = materialize(root)
        env = isolated_environment(home)
        reports = {mode: scan(binary, root, env, flags) for mode, flags in MODES.items()}
        results = evaluate(labels, {mode: extract(data, root) for mode, data in reports.items()})
        parity = replay(binary, root, env, reports["performance"]) if args.check else None
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise ValueError("Binary changed during qualification")
    print(json.dumps(dict(binary_sha256=digest, sample_sha256=sample, indexed_parity=parity,
                          **results), indent=2, sort_keys=True))
    if args.check and (not all(parity.values())
                       or any(value for key, value in results.items() if key != "rules")
                       or any(r["false_positives"] or r["misses"] for r in results["rules"].values())):
        raise SystemExit("Async qualification failed")


if __name__ == "__main__":
    main()
