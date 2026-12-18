"""Compare ordered file results and count outstanding reads in a controlled example."""

import argparse
import asyncio
import inspect
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from measure import isolated_environment


async def read(path: Path):
    return await asyncio.to_thread(path.read_bytes)


async def sequential(paths: list[Path]):
    result = []
    for path in paths:
        result.append(await read(path))
    return result


async def bounded(paths: list[Path]):
    result = []
    for start in range(0, len(paths), 4):
        batch = paths[start:start + 4]
        result.extend(await asyncio.gather(*(read(path) for path in batch)))
    return result


async def measure(run, paths):
    outstanding = peak = started = 0
    original = read

    async def observed(path):
        nonlocal outstanding, peak, started
        started += 1
        outstanding += 1
        peak = max(peak, outstanding)
        try:
            return await original(path)
        finally:
            outstanding -= 1

    # Instrument this example only. Outstanding coroutines include queue time.
    with patch.object(sys.modules[__name__], "read", observed):
        values = await run(paths)
    assert started == len(paths) and outstanding == 0
    return values, peak


async def check(binary, home):
    scope = home / "source"
    scope.mkdir()
    (scope / "reader.py").write_text(
        "import asyncio\nfrom pathlib import Path\n\n" + inspect.getsource(read)
    )
    (scope / "report.py").write_text(
        "import asyncio\nfrom pathlib import Path\nfrom reader import read\n\n"
        + inspect.getsource(sequential) + "\n" + inspect.getsource(bounded)
    )
    result = json.loads(subprocess.check_output(
        [binary, "scan", scope, "--performance", "--all", "--no-verify",
         "--format", "json", "--index", "off", "--quiet"],
        cwd=home, env=isolated_environment(home),
    ))
    matches = [d["evidence"]["performance"] for d in result["findings"]
               if d["id"] == "perf.python.sequential_await"]
    assert len(matches) == 1, matches
    work = matches[0]
    assert [s["function"] for s in work["trace"]] == ["sequential", "read"], work
    assert work["async_pattern"] == "sequential_await" and work["work_bound"] == "len(paths)"

    files = [home / f"item-{i}" for i in range(7)]
    for i, path in enumerate(files):
        path.write_bytes(bytes([i]))
    samples = []
    for count in (0, 1, 3, 4, 5, 32, 100):
        order = [(5 * i) % len(files) for i in range(count)]
        paths = [files[i] for i in order]
        before, serial = await measure(sequential, paths)
        after, limited = await measure(bounded, paths)
        assert before == after == [bytes([i]) for i in order]
        assert (serial, limited) == (min(count, 1), min(count, 4))
        samples.append(dict(reads=count, sequential_peak=serial, bounded_peak=limited))
    print(json.dumps(samples, indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O for validation.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(check(args.binary.resolve(strict=True), Path(tmp).resolve()))
