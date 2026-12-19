"""Scan two Go membership searches and count operations in the fixed examples.

The experiment uses the local Go 1.21+ toolchain and standard library offline.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


FUNCTIONS = """package main

func missing(rows, keys []int) []int {
    var out []int
    for _, row := range rows {
        found := false
        for _, key := range keys {
            // counts.Comparisons++
            if key == row {
                found = true
                break
            }
        }
        if !found {
            out = append(out, row)
        }
    }
    return out
}

func indexed(rows, keys []int) []int {
    known := make(map[int]bool, len(keys))
    for _, key := range keys {
        // counts.Writes++
        known[key] = true
    }
    var out []int
    for _, row := range rows {
        // counts.Probes++
        if !known[row] {
            out = append(out, row)
        }
    }
    return out
}
"""

EXPERIMENT = """package main

import (
    "encoding/json"
    "os"
    "slices"
)

type sample struct {
    Size        int `json:"size"`
    Comparisons int `json:"comparisons"`
    Writes      int `json:"writes"`
    Probes      int `json:"probes"`
}

var counts sample

func check(rows, keys, want []int, comparisons int) sample {
    counts = sample{Size: len(rows)}
    before, after := missing(rows, keys), indexed(rows, keys)
    if !slices.Equal(before, want) || !slices.Equal(after, want) {
        panic("unexpected missing rows")
    }
    if counts.Comparisons != comparisons || counts.Writes != len(keys) || counts.Probes != len(rows) {
        panic("unexpected operation counts")
    }
    return counts
}

func main() {
    var results []sample
    for _, n := range []int{0, 1, 16, 64, 256, 1024} {
        rows, keys := make([]int, n), make([]int, n)
        for i := range rows {
            rows[i], keys[i] = n+i, i
        }
        results = append(results, check(rows, keys, rows, n*n))
    }
    check(nil, []int{1}, nil, 0)
    check([]int{1}, nil, []int{1}, 0)
    check([]int{7, 1, 7, 0, 3}, []int{1, 0, 1}, []int{7, 7, 3}, 12)
    if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
        panic(err)
    }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        env = isolated_environment(home)
        root = home / "example"
        root.mkdir()
        (root / "membership.go").write_text(FUNCTIONS)
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if [d["id"] for d in findings] != ["perf.go.repeated_linear_search"]:
            raise ValueError(findings)
        work = findings[0]["evidence"]["performance"]
        if work["function"] != "missing" or work["work_bound"] != "len(rows) × len(keys)":
            raise ValueError(work)

        # Enable counters only for the run. Keep the inner search intact for Nyx.
        (home / "membership.go").write_text(FUNCTIONS.replace("// counts.", "counts."))
        (home / "experiment.go").write_text(EXPERIMENT)
        go_env = dict(PATH=env["PATH"], HOME=str(home), GOENV="off", GOWORK="off",
                      GOPROXY="off", GOTOOLCHAIN="local", GOCACHE=str(home / "go-cache"))
        output = subprocess.check_output(
            ["go", "run", "membership.go", "experiment.go"], cwd=home, env=go_env,
        )
        print(json.dumps(json.loads(output), indent=2))


if __name__ == "__main__":
    main()
