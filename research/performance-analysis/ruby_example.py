"""Scan Ruby membership searches and count operations for Integer inputs.

The offline experiment uses Ruby 2.6+ and its standard library. All keys and
rows are Integers so Array#include? and Hash#key? agree on equality.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from async_qualification import scan
from measure import isolated_environment


FUNCTIONS = """def missing(rows, keys)
  return [] unless keys.is_a?(Array)
  out = []
  rows.each do |row|
    found = keys.include?(row)
    out << row unless found
  end
  out
end

def indexed(rows, keys)
  return [] unless keys.is_a?(Array)
  known = {}
  keys.each do |key|
    # $counts[:writes] += 1
    known[key] = true
  end
  out = []
  rows.each do |row|
    # $counts[:probes] += 1
    out << row unless known.key?(row)
  end
  out
end
"""

EXPERIMENT = """
require "json"

class CountingArray < Array
  def include?(row)
    each do |key|
      $counts[:comparisons] += 1
      return true if key == row
    end
    false
  end
end

def check(rows, keys, expected, comparisons)
  $counts = {size: rows.length, comparisons: 0, writes: 0, probes: 0}
  raise "unexpected inputs" unless (rows + keys).all? { |value| value.instance_of?(Integer) }
  raise "unexpected missing rows" unless missing(rows, keys) == expected
  raise "unexpected counted rows" unless missing(rows, CountingArray.new(keys)) == expected
  raise "unexpected indexed rows" unless indexed(rows, keys) == expected
  raise "unexpected comparisons" unless $counts[:comparisons] == comparisons
  raise "unexpected writes" unless $counts[:writes] == keys.length
  raise "unexpected probes" unless $counts[:probes] == rows.length
  $counts
end

samples = [0, 1, 16, 64, 256, 1024].map do |n|
  rows = (n...2*n).to_a
  check(rows, (0...n).to_a, rows, n*n)
end
check([], [1], [], 0)
check([1], [], [1], 0)
check([7, 1, 7, 0, 3], [1, 0, 1], [7, 7, 3], 12)
puts JSON.generate(samples)
"""


def run_example(home, env):
    # Enable counters only in the fixed source sent to Ruby over stdin.
    code = FUNCTIONS.replace("# $counts", "$counts") + EXPERIMENT
    output = subprocess.check_output(
        ["ruby", "--disable-gems"], cwd=home, input=code, text=True,
        env=dict(PATH=env["PATH"], HOME=str(home)),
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
        (root / "membership.rb").write_text(FUNCTIONS)
        report = scan(binary, root, env, ["--performance"])
        findings = [d for d in report["findings"] if d["id"].startswith("perf.")]
        if [d["id"] for d in findings] != ["perf.ruby.repeated_linear_search"]:
            raise ValueError(findings)
        work = findings[0]["evidence"]["performance"]
        if work["function"] != "missing" or work["work_bound"] != "items(rows) × keys.length":
            raise ValueError(work)
        print(json.dumps(run_example(home, env), indent=2))


if __name__ == "__main__":
    main()
