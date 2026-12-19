"""Score paired JavaScript and TypeScript examples with the public scanner.

Run python3 -B research/performance-analysis/ecma_qualification.py --binary PATH --check.
Fixtures are source inputs only. The scores measure this regression suite.
"""

import hashlib
import json

from source_qualification import qualify

LANGS = {"js": "javascript", "ts": "typescript"}
LOOP = "for (const x of rows) "
REDUCE = "keys.reduce((s, x) => s + x, 0)"
IMPORTS = """import fs from 'node:fs';
import { readFile } from 'node:fs/promises';
import { fetch as download } from 'undici';
import { Pool, Client } from 'pg';
import { contains } from './lookup';
const pool = new Pool();
const client = new Client();
const get = fetch;
const disk = fs.promises;
"""


def lookups():
    for kind in ("includes", "indexOf"):
        expr = f"keys.{kind}(x)"
        for method in ("filter", "map", "some", "every"):
            yield method + kind, f"rows.{method}(x => {expr});", f"const index = new Set(keys); rows.{method}(x => index.has(x));"
    yield "alias", "const k = keys; " + LOOP + "k.includes(x);", LOOP + "{ keys.push(x); keys.includes(x); }"
    yield "helper", LOOP + "contains(keys, x);", LOOP + "contains([x], x);"


def reductions():
    for i, wrap in enumerate([
        LOOP + "SUM;", LOOP + "{const scale = x * SUM;}", "rows.map(x => x * SUM);",
        "rows.forEach(x => { const n = SUM; });", "rows.filter(x => x < SUM);",
        "for(let i=0;i<rows.length;i++){const n = SUM;}",
        "rows.some(x => x > SUM);", "rows.every(x => x > SUM);",
        "rows.find(x => x === SUM);", "rows.findIndex(x => x === SUM);",
    ]):
        # Keep the current item distinct from the reducer's two local bindings.
        item = "rows[i]" if "let i=" in wrap else "x"
        yield str(i), wrap.replace("SUM", REDUCE), wrap.replace("SUM", f"keys.reduce((s, y) => s + y + {item}, 0)")


def copies():
    for copy in ("keys.slice()", "[...keys]"):
        for access in (".length", "[0]", "[1]", "[x]", "[20]"):
            yield copy + access, LOOP + f"{{ const n = {copy}{access}; }}", "const out = []; " + LOOP + f"out.push({copy});"


def growth():
    for spread in (True, False):
        for tail in ("x", "x, x", "0, x", "x, 1, x", "x, x, x, x"):
            expr = f"[...out, {tail}]" if spread else f"out.concat([{tail}])"
            before = "let out = []; " + LOOP
            yield expr, before + "out = " + expr + ";", before + f"out.push({tail});"


def recursion():
    for i, (a, b) in enumerate([(1, 1), (1, 2), (1, 3), (2, 3), (3, 1),
                                (2, 2), (2, 4), (3, 4), (4, 1), (4, 3)]):
        test = f"if(n < {max(a,b)}) return 1; return "
        calls = [f"SELF(n - {d})" for d in (a, b)]
        yield str(i), test + " + ".join(calls) + ";", test + f"n % 2 ? {calls[0]} : {calls[1]};"


def blocks():
    for method in ("readFile", "stat", "lstat", "readdir", "realpath", "readlink",
                   "mkdir", "opendir", "access", "unlink"):
        yield method, f"return fs.{method}Sync(path);", f"return fs.promises.{method}(path);"


def waits():
    for expr in ("readFile(x)", "readFile(x, 'utf8')", "fs.promises.readFile(x)",
                 "disk.stat(x)", "disk.lstat(x)", "disk.readdir(x)", "disk.realpath(x)",
                 "disk.readlink(x)", "disk.readFile(x, {flag:'r'})", "disk.stat(x, {bigint:true})"):
        yield expr, LOOP + f"await {expr};", LOOP + f"{{ await permit(); await {expr}; }}"


def requests():
    for fn in ("fetch", "globalThis.fetch", "get", "download", "window.fetch"):
        for target in ("x", "'/item/' + x"):
            yield fn + target, LOOP + f"await {fn}({target});", LOOP + f"await {fn}({target}, {{method:'POST'}});"


def queries():
    for receiver in ("pool", "client"):
        for pred, args in (("id=$1", "x"), ("id=$1 AND rev=$2", "x, 2"), ("rev=$2 AND id=$1", "1, x"),
                           ("id=$1 OR other=$1", "x"), ("id=$1 LIMIT 1", "x")):
            call = LOOP + f'await {receiver}.query("SELECT id FROM items WHERE {pred}", [{args}]);'
            yield receiver + pred, call, call.replace(f"[{args}]", "[" + args.replace("x", "1") + "]")


SUITE = {
    "repeated_linear_search": lookups, "invariant_computation": reductions,
    "repeated_allocation": copies, "growing_concatenation": growth,
    "overlapping_recursion": recursion, "blocking_in_async": blocks,
    "sequential_await": waits, "http_request_in_loop": requests, "query_in_loop": queries,
}


def function(ext, rule, name, body):
    fields = {"rows": "number[]", "keys": "number[]"}
    prefix = ""
    if rule == "overlapping_recursion":
        fields = {"n": "number"}
    elif rule == "blocking_in_async":
        prefix, fields = "async ", {"path": "string"}
    elif rule in ("sequential_await", "http_request_in_loop", "query_in_loop"):
        prefix, fields = "async ", {"rows": "number[]" if rule == "query_in_loop" else "string[]"}
    elif rule == "growing_concatenation":
        fields = {"rows": "number[]"}
    if ext == "js":
        signature = ", ".join(fields)
        doc = "/**\n" + "".join(f" * @param {{{ty}}} {arg}\n" for arg, ty in fields.items()) + " */\n"
    else:
        signature = ", ".join(f"{arg}: {ty}" for arg, ty in fields.items())
        doc = ""
    return doc + f"{prefix}function {name}({signature}) {{ {body.replace('SELF', name)} }}"


def materialize(root):
    labels, sources = {}, {}
    for ext, lang in LANGS.items():
        sources[f"{lang}/lookup.{ext}"] = (
            "/** @param {number[]} keys */\nexport function contains(keys, x) { return keys.includes(x); }\n"
            if ext == "js" else
            "export function contains(keys: number[], x: number) { return keys.includes(x); }\n"
        )
        for rule, examples in SUITE.items():
            path = f"{lang}/{rule}.{ext}"
            lines = IMPORTS.splitlines()
            pair = [{}, {}]
            for i, (case, positive, negative) in enumerate(examples()):
                for side, body in enumerate((positive, negative)):
                    name = f"case_{rule}_{i}_{side}"
                    lines.extend(function(ext, rule, name, body).splitlines())
                    pair[side][case] = f"{path}:{len(lines)}"
            if any(len(group) != 10 for group in pair):
                raise ValueError(rule)
            labels[f"perf.{lang}.{rule}"] = pair
            sources[path] = "\n".join(lines) + "\n"
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(exist_ok=True)
        target.write_text(source)
    return labels, hashlib.sha256(json.dumps([sources, labels], sort_keys=True).encode()).hexdigest()


def edit(root):
    for ext, lang in LANGS.items():
        path = root / lang / f"lookup.{ext}"
        path.write_text(path.read_text().replace("keys.includes(x)", "false"))


if __name__ == "__main__":
    qualify(__doc__, materialize, edit, "rows.length")
