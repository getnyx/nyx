"""Scan and run a self-contained array membership example in Node.js.

Only the fixed examples below are executed. Use Node with native TypeScript
support for the .mts version. Counts are per run, independent of timing.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


FUNCTIONS = """
DOC
export function missing(rowsTYPE, keysTYPE) {
    return rows.filter(row => !keys.includes(row));
}

DOC
export function indexed(rowsTYPE, keysTYPE) {
    const known = new Set(keys);
    return rows.filter(row => !known.has(row));
}
"""

EXPERIMENT = r"""
import { missing, indexed } from './SOURCE';
import assert from 'node:assert/strict';

const results = [];
for (const size of [0, 1, 16, 64, 256, 1024]) {
    const rows = Array.from({length: size}, (_, i) => size + i);
    let reads = 0;
    const keys = new Proxy(Array.from({length: size}, (_, i) => i), {
        get(target, property, receiver) {
            if (typeof property === 'string' && /^\d+$/.test(property)) reads++;
            return Reflect.get(target, property, receiver);
        }
    });
    const original = missing(rows, keys);
    const scanned = reads;
    reads = 0;
    let probes = 0;
    const has = Set.prototype.has;
    let actual;
    try {
        Set.prototype.has = function(key) {
            probes++;
            return has.call(this, key);
        };
        actual = indexed(rows, keys);
    } finally {
        Set.prototype.has = has;
    }
    assert.deepEqual(actual, original);
    assert.deepEqual(actual, rows);
    assert.equal(scanned, size * size);
    assert.equal(reads, size);
    assert.equal(probes, size);
    results.push({size, scanned, built: reads, probes});
}
const rows = [NaN, 1, -0, 7, 7, 1];
const keys = [NaN, 0, 1, 1];
assert.deepEqual(missing(rows, keys), [7, 7]);
assert.deepEqual(indexed(rows, keys), [7, 7]);
console.log(JSON.stringify(results));
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        env = isolated_environment(home)
        root = home / "examples"
        root.mkdir()
        doc = "/**\n * @param {number[]} rows\n * @param {number[]} keys\n */"
        files = {"javascript": "missing.mjs", "typescript": "missing.mts"}
        for lang, name in files.items():
            ts = lang == "typescript"
            source = FUNCTIONS.replace("DOC", "" if ts else doc)
            (root / name).write_text(source.replace("TYPE", ": readonly number[]" if ts else ""))
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if len(findings) != 2:
            raise ValueError(findings)
        results = {}
        for lang, name in files.items():
            hit, = [d for d in findings if d["id"] == f"perf.{lang}.repeated_linear_search"]
            work = hit["evidence"]["performance"]
            if work["function"] != "missing" or work["work_bound"] != "rows.length × keys.length":
                raise ValueError(work)
            command = ["node", "--input-type=module", "-"]
            output = subprocess.check_output(command, cwd=root, env=env, text=True,
                                             input=EXPERIMENT.replace("SOURCE", name))
            results[lang] = json.loads(output)
        if results["javascript"] != results["typescript"]:
            raise ValueError("Examples disagree")
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
