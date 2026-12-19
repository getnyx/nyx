"""Offline integration tests for the Cargo unused dependency evidence capture."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("capture-unused.py")


@unittest.skipUnless(os.name == "posix" and shutil.which("cargo") and shutil.which("rustc"), "requires Cargo and rustc")
class CaptureUnusedTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="nyx-cargo-unused-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = self.root / "app"
        self.output = self.root / "fixture.cargo-unused.json"
        self.env = os.environ.copy()
        for key in (
            "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
            "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        ):
            self.env.pop(key, None)
        self.env["CARGO_HOME"] = str(self.root / "cargo-home")
        version = subprocess.check_output(["rustc", "-vV"], text=True, env=self.env)
        self.target = next(line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: "))

        for package in ("normal", "test_only", "variant", "builder", "dev"):
            dependency = self.root / package
            (dependency / "src").mkdir(parents=True)
            (dependency / "Cargo.toml").write_text(
                f'[package]\nname = "{package}"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8",
            )
            (dependency / "src/lib.rs").write_text("pub fn used() {}\n", encoding="utf-8")

        (self.app / "src").mkdir(parents=True)
        (self.app / "Cargo.toml").write_text(
            '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n'
            '[features]\nvariant = []\n'
            '[dependencies]\n'
            'unused-alias = { package = "normal", path = "../normal" }\n'
            'test-alias = { package = "test_only", path = "../test_only" }\n'
            'variant-alias = { package = "variant", path = "../variant" }\n'
            '[dev-dependencies]\ndev = { path = "../dev" }\n'
            '[build-dependencies]\nbuilder = { path = "../builder" }\n',
            encoding="utf-8",
        )
        (self.app / "src/lib.rs").write_text(
            '#[cfg(all(test, nyx_capture_configured))]\npub fn test_only() { test_alias::used(); }\n'
            '#[cfg(all(feature = "variant", nyx_capture_configured))]\npub fn variant() { variant_alias::used(); }\n',
            encoding="utf-8",
        )
        (self.app / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (self.app / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
        (self.app / ".cargo").mkdir()
        (self.app / ".cargo/config.toml").write_text(
            f'[target.{self.target}]\nrustflags = ["--cfg=nyx_capture_configured", '
            '"--check-cfg=cfg(nyx_capture_configured)"]\n', encoding="utf-8",
        )
        subprocess.run(
            ["cargo", "generate-lockfile", "--offline"], cwd=self.app, env=self.env, capture_output=True, check=True,
        )

    def capture(self, *parameters):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--manifest-path", str(self.app / "Cargo.toml"),
             "--output", str(self.output), *parameters],
            cwd=self.root, env=self.env, capture_output=True, text=True,
        )

    def test_capture_distinguishes_test_units_and_preserves_rustflags(self):
        matrix_path = self.root / "matrix.json"
        baseline = {
            "name": "default", "target": self.target, "default_features": True, "features": [], "all_features": False,
        }
        matrix_path.write_text(json.dumps([baseline, {**baseline, "name": "variant", "features": ["variant"]}]))
        result = self.capture("--matrix", str(matrix_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        artifact = json.loads(self.output.read_text())
        self.assertEqual(artifact["schema_version"], 1)

        default, variant = artifact["configurations"]
        for config in (default, variant):
            self.assertTrue(config["success"])
            self.assertEqual(len(config["units"]), 5)
            self.assertEqual(len(config["units"]), len(config["artifacts"]))
            self.assertFalse(any(item["fresh"] for item in config["artifacts"]))
            lib = [unit for unit in config["units"] if unit["target"]["kind"] == ["lib"]]
            ordinary, test = sorted(lib, key=lambda unit: unit["test"])
            self.assertIn("unused_alias", ordinary["unused"])
            self.assertIn("unused_alias", test["unused"])
            self.assertIn("test_alias", ordinary["unused"])
            self.assertIn("test_alias", test["externs"])
            self.assertNotIn("test_alias", test["unused"])
            self.assertIn("dev", test["unused"])
            self.assertEqual("variant_alias" in ordinary["unused"], config["name"] == "default")
            build = next(unit for unit in config["units"] if unit["target"]["kind"] == ["custom-build"])
            self.assertEqual(build["unused"], ["builder"])

    def test_failed_check_leaves_existing_output_intact(self):
        self.output.write_text("previous capture")
        (self.app / "src/lib.rs").write_text('compile_error!("intentional fixture failure");\n', encoding="utf-8")
        result = self.capture("--target", self.target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("intentional fixture failure", result.stderr)
        self.assertEqual(self.output.read_text(), "previous capture")

    def test_metadata_excludes_dependencies_for_uncaptured_platforms(self):
        foreign = self.root / "foreign"
        (foreign / "src").mkdir(parents=True)
        (foreign / "Cargo.toml").write_text(
            '[package]\nname = "foreign"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8",
        )
        (foreign / "src/lib.rs").touch()
        manifest = self.app / "Cargo.toml"
        with manifest.open("a", encoding="utf-8") as contents:
            contents.write('\n[target.\'cfg(target_os = "none")\'.dependencies]\n'
                           'foreign = { path = "../foreign" }\n')
        subprocess.run(
            ["cargo", "generate-lockfile", "--offline"], cwd=self.app, env=self.env, capture_output=True, check=True,
        )

        result = self.capture("--target", self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        metadata = json.loads(self.output.read_text())["metadata"]
        names = {package["name"] for package in metadata["packages"]}
        self.assertNotIn("foreign", names)
        self.assertIn("builder", names)

    def test_capture_accepts_a_configuration_with_no_enabled_targets(self):
        (self.app / "build.rs").unlink()
        (self.app / "src/lib.rs").unlink()
        with (self.app / "Cargo.toml").open("a", encoding="utf-8") as manifest:
            manifest.write('\n[[bin]]\nname = "fixture"\npath = "src/main.rs"\n'
                           'required-features = ["variant"]\n')
        matrix_path = self.root / "matrix.json"
        baseline = {
            "name": "default", "target": self.target, "default_features": True, "features": [], "all_features": False,
        }
        matrix_path.write_text(json.dumps([baseline, {**baseline, "name": "variant", "features": ["variant"]}]))

        result = self.capture("--matrix", str(matrix_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        default, variant = json.loads(self.output.read_text())["configurations"]
        self.assertTrue(default["success"])
        self.assertEqual(default["artifacts"], [])
        self.assertEqual(default["units"], [])
        self.assertEqual(len(variant["units"]), 2)

    def test_captures_nondefault_build_script(self):
        manifest = self.app / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace(
            '[features]', 'build = "custom.rs"\n[features]',
        ))
        (self.app / "build.rs").rename(self.app / "custom.rs")
        result = self.capture("--target", self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        units = json.loads(self.output.read_text())["configurations"][0]["units"]
        script = next(unit for unit in units if unit["target"]["kind"] == ["custom-build"])
        self.assertEqual(script["target"]["name"], "build-script-custom")
        self.assertEqual(script["unused"], ["builder"])

    def test_successful_cargo_run_without_compiler_evidence_is_rejected(self):
        wrapper = self.root / "bypass-wrapper"
        wrapper.write_text(
            '#!/bin/sh\ncase "$1" in */nyx-cargo-unused-*/rustc-wrapper) shift;; esac\nexec "$@"\n', encoding="utf-8",
        )
        wrapper.chmod(0o700)
        self.env["RUSTC_WRAPPER"] = str(wrapper)
        result = self.capture("--target", self.target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no unique fresh compiler evidence", result.stderr)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
