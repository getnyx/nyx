"""Scan C++17 vector membership and measure operations in a fixed offline example.

A counted equality operand records std::find comparisons. The unordered_set
counters measure API calls, which can each involve multiple hash operations.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


HEADERS = """#include <algorithm>
#include <unordered_set>
#include <vector>

"""

LINEAR = """int missing(const std::vector<int>& rows, const std::vector<int>& keys) {
    int count = 0;
    for (int row : rows) {
        if (std::find(keys.begin(), keys.end(), row) == keys.end()) ++count;
    }
    return count;
}
"""

INDEXED = """
int indexed(const std::vector<int>& rows, const std::vector<int>& keys) {
    if (rows.empty()) return 0;
    std::unordered_set<int> known;
    for (int key : keys) {
        // ++insert_attempts;
        known.insert(key);
    }
    int count = 0;
    for (int row : rows) {
        // ++probes;
        if (known.find(row) == known.end()) ++count;
    }
    return count;
}
"""

COUNTERS = """#include <cassert>
#include <cstdio>
#include <numeric>

static std::size_t comparisons, insert_attempts, probes;

struct Needle {
    int value;
};

bool operator==(int key, Needle row) {
    ++comparisons;
    return key == row.value;
}
"""

EXPERIMENT = r"""
static void check(const std::vector<int>& rows, const std::vector<int>& keys,
                  int expected, std::size_t expected_comparisons) {
    comparisons = insert_attempts = probes = 0;
    assert(missing(rows, keys) == expected);
    assert(counted(rows, keys) == expected);
    assert(indexed(rows, keys) == expected);
    assert(comparisons == expected_comparisons);
    assert(insert_attempts == (rows.empty() ? 0 : keys.size()));
    assert(probes == rows.size());
}

int main() {
    check({}, {1}, 0, 0);
    check({1, 1, -2}, {}, 3, 0);
    check({7, 1, 7, 0, 3}, {1, 0, 1}, 3, 12);
    check({-3, -1, -3}, {-1, 2, -3}, 0, 7);

    for (int n : {0, 1, 16, 64, 256, 1024}) {
        std::vector<int> rows(n), keys(n);
        std::iota(rows.begin(), rows.end(), n);
        std::iota(keys.begin(), keys.end(), 0);
        check(rows, keys, n, rows.size() * keys.size());
        std::printf("{\"size\":%d,\"comparisons\":%zu,\"insert_attempts\":%zu,"
                    "\"probes\":%zu}\n", n, comparisons, insert_attempts, probes);
    }
}
"""


def run_example(home, env):
    # Only compile the fixed example, outside the directory supplied to Nyx.
    counted = LINEAR.replace("missing(", "counted(").replace(", row)", ", Needle{row})")
    code = HEADERS + COUNTERS + LINEAR + counted + INDEXED.replace("// ++", "++") + EXPERIMENT
    cpp_env = dict(PATH=env["PATH"], HOME=str(home), TMPDIR=str(home))
    subprocess.run(["clang++", "-std=c++17", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
                    "-x", "c++", "-", "-o", "experiment"],
                   cwd=home, env=cpp_env, input=code, text=True, check=True)
    output = subprocess.check_output([home / "experiment"], cwd=home, env=cpp_env)
    return [json.loads(line) for line in output.splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        env = isolated_environment(home)
        root = home / "example"
        root.mkdir()
        (root / "membership.cpp").write_text(HEADERS + LINEAR + INDEXED)
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if [d["id"] for d in findings] != ["perf.cpp.repeated_linear_search"]:
            raise ValueError(findings)
        work = findings[0]["evidence"]["performance"]
        if work["function"] != "missing" or work["work_bound"] != "rows.size() × keys.size()":
            raise ValueError(work)
        print(json.dumps(run_example(home, env), indent=2))


if __name__ == "__main__":
    main()
