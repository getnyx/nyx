import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("compare-builds.py")
SPEC = importlib.util.spec_from_file_location("compare_builds", SCRIPT)
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)

FAKE_TOOL = """
import json
import os
import sys
from pathlib import Path

root = Path.cwd()
args = sys.argv[1:]
if args == ["--version", "--verbose"]:
    changed = root.name == "proposed" and os.environ.get("TEST_TOOLCHAIN_CHANGE")
    print("release: 1.99.1" if changed else "release: 1.97.1")
    print("host: aarch64-apple-darwin")
    raise SystemExit()

if args == ["locate-project", "--workspace", "--offline", "--locked", "--message-format", "json"]:
    member = root.name == "proposed" and os.environ.get("TEST_WORKSPACE_MEMBER")
    print(json.dumps({"root": str((root.parent if member else root) / "Cargo.toml")}))
    raise SystemExit()

target = Path(args[args.index("--target-dir") + 1])
build = Path(os.environ["CARGO_BUILD_BUILD_DIR"])
assert target != build and not target.exists() and not build.exists()
assert os.environ["CARGO_TARGET_DIR"] == str(target)
assert os.environ["RUSTC_WRAPPER"] == os.environ["RUSTC_WORKSPACE_WRAPPER"] == ""
assert os.environ["CARGO_INCREMENTAL"] == "0"
assert os.environ["RUSTFLAGS"] == "--cfg=test_flag"
target.mkdir()
build.mkdir()
with Path(os.environ["TEST_LOG"]).open("a", encoding="utf-8") as out:
    print(json.dumps({"revision": root.name, "arguments": args, "target": str(target), "build": str(build)}), file=out)
if root.name == "proposed" and os.environ.get("TEST_BUILD_FAILURE"):
    raise SystemExit(42)
"""


@unittest.skipUnless(os.name == "posix", "The fake compiler uses POSIX executables.")
class CaptureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.baseline = root / "baseline"
        self.proposed = root / "proposed"
        for checkout in (self.baseline, self.proposed):
            checkout.mkdir()
            (checkout / "Cargo.toml").touch()
            (checkout / "Cargo.lock").touch()
        bin_dir = root / "bin"
        bin_dir.mkdir()
        for name in ("cargo", "rustc"):
            tool = bin_dir / name
            tool.write_text(f"#!{sys.executable}\n{FAKE_TOOL}", encoding="utf-8")
            tool.chmod(0o755)
        self.log = root / "calls.jsonl"
        self.env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                    "TEST_LOG": str(self.log), "RUSTFLAGS": "--cfg=test_flag",
                    "RUSTC_WRAPPER": "prior-wrapper", "RUSTC_WORKSPACE_WRAPPER": "prior-workspace-wrapper"}

    def capture(self, *arguments):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), str(self.baseline), str(self.proposed), *arguments],
            env=self.env, capture_output=True, text=True, check=False,
        )

    def test_collects_alternating_fresh_builds_and_passes_workload(self):
        result = self.capture("--pairs", "4", "--jobs", "3", "--profile", "release", "--package", "web",
                              "--no-default-features", "--features", "web/http,tls", "--all-targets")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = json.loads(result.stdout)
        self.assertEqual(bundle["schema_version"], 1)
        self.assertEqual(bundle["workload"], {
            "cargo": "1.97.1", "rustc": "1.97.1", "host": "aarch64-apple-darwin",
            "target": "aarch64-apple-darwin", "jobs": 3, "profile": "release", "cache": "cold_cargo",
            "all_targets": True, "packages": ["web"], "all_features": False,
            "default_features": False, "features": ["tls", "web/http"],
        })
        self.assertEqual([pair["order"] for pair in bundle["pairs"]], ["baseline_first", "proposed_first"] * 2)
        self.assertTrue(all(pair["baseline_ms"] > 0 and pair["proposed_ms"] > 0 for pair in bundle["pairs"]))
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([call["revision"] for call in calls], ["baseline", "proposed", "proposed", "baseline"] * 2)
        self.assertEqual(len({call["target"] for call in calls}), 8)
        self.assertEqual(len({call["build"] for call in calls}), 8)
        self.assertTrue(all(not Path(call["target"]).exists() and not Path(call["build"]).exists() for call in calls))
        expected_args = [
            "build", "--locked", "--offline", "--target", "aarch64-apple-darwin", "--profile", "release",
            "--jobs", "3", "--color", "never", "--package", "web", "--all-targets",
            "--no-default-features", "--features", "tls,web/http", "--target-dir",
        ]
        for call in calls:
            self.assertEqual(call["arguments"], [*expected_args, call["target"]])

    def test_failure_emits_no_partial_capture(self):
        self.env["TEST_BUILD_FAILURE"] = "1"
        result = self.capture("--pairs", "4")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("status 42", result.stderr)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(not Path(call["target"]).exists() for call in calls))

    def test_incomparable_toolchains_fail_before_building(self):
        self.env["TEST_TOOLCHAIN_CHANGE"] = "1"
        result = self.capture()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("different Cargo or rustc", result.stderr)
        self.assertFalse(self.log.exists())

    def test_rejects_member_checkout_with_a_lockfile(self):
        self.env["TEST_WORKSPACE_MEMBER"] = "1"
        result = self.capture()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("Cargo workspace root", result.stderr)
        self.assertFalse(self.log.exists())

    def test_rejects_overlapping_revision_identity_and_invalid_options(self):
        proposed_alias = self.proposed.with_name("alias")
        proposed_alias.symlink_to(self.baseline, target_is_directory=True)
        original = self.proposed
        self.proposed = proposed_alias
        result = self.capture()
        self.assertIn("two distinct", result.stderr)
        self.proposed = original
        for arguments in [("--pairs", "3"), ("--jobs", "0"), ("--target", "../custom.json"),
                          ("--all-features", "--features", "tls"), ("--package=--workspace",)]:
            result = self.capture(*arguments)
            self.assertEqual(result.returncode, 2, arguments)
            self.assertEqual(result.stdout, "", arguments)
        self.assertFalse(self.log.exists())


class OutputTests(unittest.TestCase):
    def test_color_describes_sign_with_terminal_preferences(self):
        for measured, color in [(90, 32), (120, 31)]:
            pair = [{"baseline_ms": 100, "proposed_ms": measured}]
            for is_terminal, env, expect_color in [(True, {}, True), (True, {"NO_COLOR": "1"}, False),
                                                    (True, {"TERM": "dumb"}, False), (False, {}, False)]:
                stream = io.StringIO()
                stream.isatty = lambda: is_terminal
                COMPARE.report(pair, stream, env)
                self.assertEqual(f"\x1b[{color}m" in stream.getvalue(), expect_color)
                self.assertIn(f"{measured - 100:+.1f}%", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
