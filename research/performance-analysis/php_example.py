"""Scan strict PHP membership searches and count operations in the fixed example.

The experiment uses the local PHP 8+ CLI offline, with configuration disabled.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


FUNCTIONS = """<?php
declare(strict_types=1);

function missing(array $rows, array $keys): array {
    $out = [];
    foreach ($rows as $row) {
        $found = false;
        foreach ($keys as $key) {
            // $GLOBALS['counts']['comparisons']++;
            if ($row === $key) {
                $found = true;
                break;
            }
        }
        if (!$found) $out[] = $row;
    }
    return $out;
}

function lookupKey(int|string $value): string {
    // Preserve the distinction between 1 and "1" when indexing PHP arrays.
    return (is_int($value) ? 'i' : 's') . $value;
}

function indexed(array $rows, array $keys): array {
    $known = [];
    foreach ($keys as $key) {
        // $GLOBALS['counts']['writes']++;
        $known[lookupKey($key)] = true;
    }
    $out = [];
    foreach ($rows as $row) {
        // $GLOBALS['counts']['probes']++;
        if (!isset($known[lookupKey($row)])) $out[] = $row;
    }
    return $out;
}
"""

EXPERIMENT = """
function check(array $rows, array $keys, array $expected, int $comparisons): array {
    global $counts;
    $counts = ['size' => count($rows), 'comparisons' => 0, 'writes' => 0, 'probes' => 0];
    if (missing($rows, $keys) !== $expected || indexed($rows, $keys) !== $expected) {
        throw new RuntimeException('unexpected missing rows');
    }
    if ($counts['comparisons'] !== $comparisons || $counts['writes'] !== count($keys)
            || $counts['probes'] !== count($rows)) {
        throw new RuntimeException('unexpected operation counts');
    }
    return $counts;
}

$samples = [];
foreach ([0, 1, 16, 64, 256, 1024] as $n) {
    $rows = $keys = [];
    for ($i = 0; $i < $n; $i++) {
        $rows[] = $n + $i;
        $keys[] = $i;
    }
    $samples[] = check($rows, $keys, $rows, $n * $n);
}
check([], [1], [], 0);
check([1], [], [1], 0);
check([7, 1, 7, 0, 3], [1, 0, 1], [7, 7, 3], 12);
check([1, '1', '01', 0, '0', 1, '2', 2], ['1', 0, '2'], [1, '01', '0', 1, 2], 21);
echo json_encode($samples, JSON_THROW_ON_ERROR);
"""


def run_example(home, env):
    # Enable counters only for the fixed source sent to PHP over stdin.
    code = FUNCTIONS.replace("// $GLOBALS", "$GLOBALS") + EXPERIMENT
    output = subprocess.check_output(
        ["php", "-n"], cwd=home, input=code, text=True, env=dict(PATH=env["PATH"], HOME=str(home)),
    )
    return json.loads(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        env = isolated_environment(home)
        root = home / "example"
        root.mkdir()
        (root / "membership.php").write_text(FUNCTIONS)
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if [d["id"] for d in findings] != ["perf.php.repeated_linear_search"]:
            raise ValueError(findings)
        work = findings[0]["evidence"]["performance"]
        if work["function"] != "missing" or work["work_bound"] != "count($rows) × count($keys)":
            raise ValueError(work)
        print(json.dumps(run_example(home, env), indent=2))


if __name__ == "__main__":
    main()
