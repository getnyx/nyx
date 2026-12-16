"""Verify exclusive time on a copy of the host Python standard library's difflib."""

import argparse
import difflib
import json
from pathlib import Path
import platform
import subprocess
import tempfile

from cpu_example import sample_cpu


def exercise():
    first = "".join(chr(65 + (i * 23) % 26) for i in range(1200))
    second = first[:350] + "XYZ" + first[375:875] + "ABC" + first[898:]
    ratios = [
        difflib.SequenceMatcher(None, first, second, autojunk=False).ratio()
        for _ in range(75)
    ]
    if len(set(ratios)) != 1:
        raise ValueError("Inconsistent match results")


def check(binary, home):
    root = home / "project"
    root.mkdir()
    source = Path(difflib.__file__)
    copied = root / source.name
    copied.write_bytes(source.read_bytes())
    env = dict(HOME=str(home), XDG_CONFIG_HOME=str(home / "config"),
               XDG_DATA_HOME=str(home / "data"), NO_COLOR="1")

    def nyx(*args):
        return subprocess.check_output([binary, *args], cwd=root, env=env)

    capture = root / "diff.speedscope.json"
    _, metrics = sample_cpu(str(source), capture, exercise)
    data = json.loads(capture.read_text())
    frames = data["shared"]["frames"]
    run, = data["profiles"]
    # Tally the samples directly, independent of Nyx's attribution and ranking.
    expected = sum(
        weight for stack, weight in zip(run["samples"], run["weights"])
        if stack and frames[stack[-1]]["name"] == "find_longest_match"
    )
    (root / "diff.nyx-cpu.json").write_bytes(
        nyx("cpu-profile", capture.name, "--workload", "difflib ratio 75 pairs")
    )

    def scan(index):
        result = json.loads(nyx("scan", ".", "--index", index, "--no-verify",
                                "--format", "json", "--performance", "--quiet"))
        profile, = result["cpu_profiles"]
        return profile

    off = scan("off")
    if off != scan("rebuild") or off != scan("auto"):
        raise ValueError("Index replay changed the CPU report")
    if (off["status"] != "ready" or off["total_ns"] != metrics["sampled_cpu_ns"]
            or off["samples"] != metrics["samples"]):
        raise ValueError(off)
    top = off["hotspots"][0]
    if (top["function"] != "SequenceMatcher::find_longest_match"
            or top["exclusive_ns"] != expected or not expected):
        raise ValueError((expected, top))
    copied.write_bytes(copied.read_bytes() + b"\n")
    edited = scan("auto")
    if edited["status"] != "stale" or edited["hotspots"]:
        raise ValueError("An edited source retained a ranking")
    return dict(python=platform.python_version(), **metrics,
                unattributed_ns=off["unattributed_ns"], top=top)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    cli = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(check(cli, Path(tmp).resolve()), indent=2))
