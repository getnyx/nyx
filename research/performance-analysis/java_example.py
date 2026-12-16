"""Scan Java membership searches and count operations in a fixed example.

The experiment uses the local JDK 11+ and its standard library offline.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


FUNCTIONS = """import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class Membership {
    static List<Integer> missing(List<Integer> rows, List<Integer> keys) {
        List<Integer> out = new ArrayList<>();
        for (int row : rows) {
            if (!keys.contains(row)) out.add(row);
        }
        return out;
    }

    static List<Integer> indexed(List<Integer> rows, List<Integer> keys) {
        Set<Integer> known = new HashSet<>();
        for (int key : keys) {
            // Experiment.writes++;
            known.add(key);
        }
        List<Integer> out = new ArrayList<>();
        for (int row : rows) {
            // Experiment.probes++;
            if (!known.contains(row)) out.add(row);
        }
        return out;
    }
}
"""

EXPERIMENT = r"""import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class Experiment {
    static int writes, probes;

    static final class CountingList extends ArrayList<Integer> {
        int comparisons;

        CountingList(List<Integer> keys) { super(keys); }

        @Override public boolean contains(Object row) {
            for (Integer key : this) {
                comparisons++;
                if (key.equals(row)) return true;
            }
            return false;
        }
    }

    static String check(List<Integer> rows, List<Integer> keys,
                        List<Integer> expected, int comparisons) {
        writes = probes = 0;
        CountingList counted = new CountingList(keys);
        if (!Membership.missing(rows, keys).equals(expected)
            || !Membership.missing(rows, counted).equals(expected)
            || !Membership.indexed(rows, keys).equals(expected)) {
            throw new AssertionError("unexpected missing rows");
        }
        if (counted.comparisons != comparisons || writes != keys.size() || probes != rows.size()) {
            throw new AssertionError("unexpected operation counts");
        }
        return String.format(Locale.ROOT,
            "{\"size\":%d,\"comparisons\":%d,\"writes\":%d,\"probes\":%d}",
            rows.size(), counted.comparisons, writes, probes);
    }

    public static void main(String[] args) {
        List<String> results = new ArrayList<>();
        for (int n : new int[] {0, 1, 16, 64, 256, 1024}) {
            List<Integer> rows = new ArrayList<>(), keys = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                rows.add(n + i);
                keys.add(i);
            }
            results.add(check(rows, keys, rows, n*n));
        }
        check(List.of(), List.of(1), List.of(), 0);
        check(List.of(1), List.of(), List.of(1), 0);
        check(List.of(7, 1, 7, 0, 3), List.of(1, 0, 1), List.of(7, 7, 3), 12);
        System.out.println("[" + String.join(",", results) + "]");
    }
}
"""


def run_example(home, env):
    # Only instrument and run the two fixed sources, outside the scan directory.
    (home / "Membership.java").write_text(FUNCTIONS.replace("// Experiment.", "Experiment."))
    (home / "Experiment.java").write_text(EXPERIMENT)
    java_env = dict(PATH=env["PATH"], HOME=str(home))
    subprocess.run(["javac", "-proc:none", "Membership.java", "Experiment.java"],
                   cwd=home, env=java_env, check=True)
    output = subprocess.check_output(["java", "-cp", ".", "Experiment"], cwd=home, env=java_env)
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
        (root / "Membership.java").write_text(FUNCTIONS)
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if [d["id"] for d in findings] != ["perf.java.repeated_linear_search"]:
            raise ValueError(findings)
        work = findings[0]["evidence"]["performance"]
        if work["function"] != "Membership.missing" or work["work_bound"] != "len(rows) × len(keys)":
            raise ValueError(work)

        print(json.dumps(run_example(home, env), indent=2))


if __name__ == "__main__":
    main()
