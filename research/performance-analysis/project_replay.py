"""Exercise repeated imports, same-name helpers and project replay on a generated tree."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from measure import isolated_environment

HELPER = """def contains(keys: list[int], x: int):
    return x in keys
"""
CALLER = """from .helpers import contains
def missing(rows: list[int], ids: list[int]):
    return [x for x in rows if not contains(ids, x)]
"""


def check(binary: Path, home: Path) -> None:
    root = home / "app"
    names = {f"shop{i:02}" for i in range(96)}
    for name in sorted(names):
        package = root / name
        package.mkdir(parents=True)
        (package / "__init__.py").touch()
        (package / "helpers.py").write_text(HELPER)
        (package / "orders.py").write_text(CALLER)

    def scan(index: str, threads: int, expected: set[str]) -> dict:
        env = isolated_environment(home)
        env["RAYON_NUM_THREADS"] = str(threads)
        report = json.loads(subprocess.check_output(
            [str(binary), "scan", "--performance", "--all", "--no-verify",
             "--index", index, "--quiet", "--format", "json", str(root)],
            cwd=home, env=env,
        ))
        found = set()
        for item in report["findings"]:
            assert item["id"] == "perf.python.repeated_linear_search", item["id"]
            work = item["evidence"]["performance"]
            assert work["work_bound"] == "len(rows) × len(ids)", work
            call, operation = work["trace"]
            package = Path(call["path"]).parent.name
            assert call["path"] == f"{package}/orders.py", call
            assert operation["path"] == f"{package}/helpers.py", operation
            assert package not in found, package
            found.add(package)
        assert found == expected, sorted(found ^ expected)
        print(f"{index:7} {len(found):2} matching packages")
        return report

    initial = scan("off", 1, names)
    assert initial == scan("rebuild", 4, names)
    assert initial == scan("auto", 2, names)

    fixed = set(sorted(names)[::2])
    for name in fixed:
        (root / name / "helpers.py").write_text(HELPER.replace("list[int]", "set[int]"))
    changed = scan("auto", 4, names - fixed)
    assert changed == scan("off", 1, names - fixed)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable replay assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/nyx"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="nyx-project-replay-") as temp:
        check(args.binary.resolve(strict=True), Path(temp))
