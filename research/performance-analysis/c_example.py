"""Scan C11 byte membership and count operations in a fixed offline example.

Clang builds the example with a scalar reference search alongside libc strchr.
Comparison counts describe the reference search. Libc may compare bytes in bulk.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


HEADERS = """#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

"""

LINEAR = """int missing(const unsigned char *rows, size_t n, const char *keys) {
    int count = 0;
    for (size_t i = 0; i < n; ++i) {
        if (strchr(keys, rows[i]) == NULL) ++count;
    }
    return count;
}
"""

INDEXED = """
int indexed(const unsigned char *rows, size_t n, const char *keys) {
    bool known[UCHAR_MAX + 1];
    for (size_t i = 0; i <= UCHAR_MAX; ++i) {
        // ++initializations;
        known[i] = false;
    }
    for (size_t i = 0; ; ++i) {
        unsigned char key = (unsigned char)keys[i];
        // ++writes;
        known[key] = true;
        if (!key) break;
    }
    int count = 0;
    for (size_t i = 0; i < n; ++i) {
        // ++probes;
        if (!known[rows[i]]) ++count;
    }
    return count;
}
"""

COUNTERS = r"""#include <assert.h>
#include <stdio.h>

static size_t comparisons, initializations, writes, probes;

static const char *search(const char *keys, int row) {
    for (;;) {
        ++comparisons;
        if ((unsigned char)*keys == row) return keys;
        if (!*keys) return NULL;
        ++keys;
    }
}
"""

EXPERIMENT = r"""
static void check(const unsigned char *rows, size_t n, const char *keys,
                  int expected, size_t expected_comparisons) {
    comparisons = initializations = writes = probes = 0;
    assert(missing(rows, n, keys) == expected);
    assert(counted(rows, n, keys) == expected);
    assert(indexed(rows, n, keys) == expected);
    assert(comparisons == expected_comparisons);
    assert(initializations == UCHAR_MAX + 1);
    assert(writes == strlen(keys) + 1);
    assert(probes == n);
}

int main(void) {
    check(NULL, 0, "a", 0, 0);
    check((unsigned char[]){1, 0, 1}, 3, "", 2, 3);
    check((unsigned char[]){7, 1, 7, 0, 3}, 5, "\x01\x03\x01", 2, 15);
    check((unsigned char[]){128, 255, 254, 0, 128}, 5, "\xff\x80", 1, 11);
    check((unsigned char[]){'a', 0, 'b'}, 3, "a\0b", 1, 5);

    const size_t sizes[] = {0, 1, 16, 64, 256, 1024};
    unsigned char rows[1024];
    char keys[1025];
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        size_t n = sizes[i];
        memset(rows, 'b', n);
        memset(keys, 'a', n);
        keys[n] = '\0';
        check(rows, n, keys, (int)n, n * (n + 1));
        printf("{\"size\":%zu,\"comparisons\":%zu,\"initializations\":%zu,"
               "\"writes\":%zu,\"probes\":%zu}\n", n, comparisons, initializations, writes, probes);
    }
    return 0;
}
"""


def run_example(home, env):
    # Compile only the fixed example, outside the directory supplied to Nyx.
    counted = LINEAR.replace("missing(", "counted(").replace("strchr(", "search(")
    code = HEADERS + COUNTERS + LINEAR + counted + INDEXED.replace("// ++", "++") + EXPERIMENT
    c_env = dict(PATH=env["PATH"], HOME=str(home), TMPDIR=str(home))
    subprocess.run(["clang", "-std=c11", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
                    "-x", "c", "-", "-o", "experiment"],
                   cwd=home, env=c_env, input=code, text=True, check=True)
    output = subprocess.check_output([home / "experiment"], cwd=home, env=c_env)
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
        (root / "membership.c").write_text(HEADERS + LINEAR + INDEXED)
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if [d["id"] for d in findings] != ["perf.c.repeated_linear_search"]:
            raise ValueError(findings)
        work = findings[0]["evidence"]["performance"]
        if work["function"] != "missing" or work["work_bound"] != "n × (strlen(keys) + 1)":
            raise ValueError(work)
        print(json.dumps(run_example(home, env), indent=2))


if __name__ == "__main__":
    main()
