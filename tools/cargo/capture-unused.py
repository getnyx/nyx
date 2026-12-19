#!/usr/bin/env python3
"""Capture compiler evidence for Nyx's unused Cargo dependency advisory."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib


UNIT_DIR = "NYX_CARGO_UNUSED_UNIT_DIR"
TARGET = re.compile(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+\Z")


def json_object(line):
    if not line.startswith(b"{"):
        return {}
    try:
        value = json.loads(line)
    except (UnicodeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def extern_names(args):
    names = set()
    args = iter(args)
    for arg in args:
        if arg == "--extern":
            arg = next(args, "")
        elif arg.startswith("--extern="):
            arg = arg.removeprefix("--extern=")
        else:
            continue
        names.add(arg.split("=", 1)[0].rsplit(":", 1)[-1])
    return names


def output_keys(filename):
    path = Path(filename)
    keys = [("path", str(path.resolve()))]
    try:
        stat = path.stat()
    except FileNotFoundError:
        return keys
    keys.append(("inode", stat.st_dev, stat.st_ino))
    return keys


def run_compiler(args):
    manifest = os.environ.get("CARGO_MANIFEST_PATH")
    if not manifest or "--crate-name" not in args or "--error-format=json" not in args:
        os.execvp(args[0], args)

    reports = []
    outputs = set()
    link_directories = set()
    command = [*args, "--force-warn=unused_crate_dependencies", "--json=unused-externs-silent"]
    # Keep Cargo's jobserver file descriptors open in rustc.
    with subprocess.Popen(command, stderr=subprocess.PIPE, close_fds=False) as compiler:
        for line in compiler.stderr:
            message = json_object(line)
            if message.get("$message_type") == "unused_extern":
                reports.append(message)
                continue
            filename = message.get("artifact")
            if message.get("$message_type") == "artifact" and isinstance(filename, str):
                outputs.update(output_keys(filename))
                if message.get("emit") == "link":
                    link_directories.add(str(Path(filename).resolve().parent))
            sys.stderr.buffer.write(line)
            sys.stderr.buffer.flush()
        status = compiler.wait()

    if status != 0:
        return status if status > 0 else 128 - status

    externs = extern_names(args)
    unused = reports[0].get("unused_extern_names") if len(reports) == 1 else None
    if not isinstance(unused, list) or any(not isinstance(name, str) or name not in externs for name in unused):
        print(f"Missing or invalid unused extern report for {manifest}", file=sys.stderr)
        return 1

    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.environ[UNIT_DIR], delete=False) as unit:
        json.dump({
            "manifest_path": str(Path(manifest).resolve()),
            "outputs": sorted(outputs),
            "link_directories": sorted(link_directories),
            "externs": sorted(externs),
            "unused": sorted(set(unused)),
        }, unit)
    return 0


def find_workspace_wrapper(cwd):
    # A wrapper that runs inside ours can change rustc's arguments after capture.
    for name in ("RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
        if name in os.environ:
            return name if os.environ[name] else None

    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    cargo_dirs = [directory / ".cargo" for directory in [cwd, *cwd.parents]]
    cargo_dirs.append(cwd / cargo_home)
    visited = set()

    def search(path):
        path = path.resolve()
        if path in visited or not path.is_file():
            return None
        visited.add(path)
        with path.open("rb") as config_file:
            config = tomllib.load(config_file)
        if config.get("build", {}).get("rustc-workspace-wrapper"):
            return str(path)
        for include in config.get("include", []):
            source = search(path.parent / (include if isinstance(include, str) else include["path"]))
            if source:
                return source
        return None

    for directory in cargo_dirs:
        legacy = directory / "config"
        source = search(legacy if legacy.is_file() else directory / "config.toml")
        if source:
            return source
    return None


def matrix_item(item):
    if not isinstance(item, dict) or set(item) != {"name", "target", "default_features", "features", "all_features"}:
        raise ValueError("each configuration needs name, target, default_features, features, and all_features")
    name, target, features = item["name"], item["target"], item["features"]
    if not isinstance(name, str) or not name.strip() or not name.isprintable():
        raise ValueError("configuration names must be nonempty printable strings")
    if not isinstance(target, str) or not TARGET.fullmatch(target) or target == "host-tuple":
        raise ValueError("each configuration needs a concrete Rust target triple")
    if not all(isinstance(item[key], bool) for key in ("all_features", "default_features")):
        raise ValueError("all_features and default_features must be booleans")
    if not isinstance(features, list) or any(
        not isinstance(feature, str) or not feature or any(char.isspace() or char == "," for char in feature)
        for feature in features
    ):
        raise ValueError("features must be an array of individual Cargo feature names")
    return {**item, "features": sorted(set(features))}


def load_matrix(args):
    if args.matrix:
        items = json.loads(args.matrix.read_text(encoding="utf-8"))
    else:
        items = [{
            "name": "default",
            "target": args.target,
            "default_features": True,
            "features": [],
            "all_features": False,
        }]
    if not isinstance(items, list) or not items:
        raise ValueError("the configuration matrix must be a nonempty JSON array")
    matrix = [matrix_item(item) for item in items]
    if len({item["name"] for item in matrix}) != len(matrix):
        raise ValueError("configuration names must be unique")
    return matrix


def read_metadata(manifest, configurations):
    version = subprocess.run(
        ["cargo", "--version", "--verbose"], cwd=manifest.parent,
        stdout=subprocess.PIPE, check=True, text=True,
    )
    host = next((line.removeprefix("host: ") for line in version.stdout.splitlines()
                 if line.startswith("host: ")), "")
    if not TARGET.fullmatch(host):
        raise ValueError("cannot determine the Cargo host target triple")

    command = [
        "cargo", "metadata", "--manifest-path", str(manifest), "--locked", "--offline",
        "--all-features", "--format-version", "1",
    ]
    targets = {config["target"] for config in configurations}
    # Build scripts and proc macros can use host-only dependencies when cross-compiling.
    targets.add(host)
    for target in sorted(targets):
        command.extend(["--filter-platform", target])
    result = subprocess.run(
        command, cwd=manifest.parent, stdout=subprocess.PIPE, check=True,
    )
    return json.loads(result.stdout)


def cargo_artifacts(command, env, cwd, members):
    artifacts = []
    finished = []
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE) as build:
        for line in build.stdout:
            item = json_object(line)
            reason = item.get("reason")
            if reason == "compiler-artifact" and item.get("package_id") in members:
                artifacts.append(item)
            elif reason == "compiler-message":
                rendered = item.get("message", {}).get("rendered")
                if isinstance(rendered, str):
                    print(rendered, end="", file=sys.stderr)
            elif reason == "build-finished":
                finished.append(item.get("success"))
        status = build.wait()

    if status != 0 or finished != [True]:
        raise ValueError("Cargo check did not report a successful workspace build")
    return artifacts


def match_units(artifacts, unit_dir):
    rustc_units = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(unit_dir.iterdir())]
    by_output = {}
    by_build_directory = {}
    for index, unit in enumerate(rustc_units):
        for key in unit["outputs"]:
            by_output.setdefault((unit["manifest_path"], tuple(key)), set()).add(index)
        for directory in unit["link_directories"]:
            key = (unit["manifest_path"], directory)
            by_build_directory.setdefault(key, set()).add(index)

    used_units = set()
    units = []
    for artifact in artifacts:
        manifest = str(Path(artifact["manifest_path"]).resolve())
        matches = set()
        for filename in artifact["filenames"]:
            for key in output_keys(filename):
                matches.update(by_output.get((manifest, key), ()))
            if artifact["target"]["kind"] == ["custom-build"]:
                # Cargo may copy the build script to a second filename in the same hashed directory.
                key = (manifest, str(Path(filename).resolve().parent))
                matches.update(by_build_directory.get(key, ()))
        if artifact["fresh"] or len(matches) != 1 or not matches.isdisjoint(used_units):
            target = artifact["target"]["name"]
            raise ValueError(f"no unique fresh compiler evidence for {target} in {manifest}")
        index = matches.pop()
        used_units.add(index)
        unit = rustc_units[index]
        units.append({
            "package_id": artifact["package_id"],
            "target": artifact["target"],
            "test": artifact["profile"]["test"],
            "features": artifact["features"],
            "externs": unit["externs"],
            "unused": unit["unused"],
        })

    if len(used_units) != len(rustc_units):
        raise ValueError("some workspace compiler invocations could not be matched to Cargo artifacts")
    return units


def capture_configuration(config, manifest, members, wrapper, scratch):
    name = config["name"]
    print(f"Capturing {name} ({config['target']})", file=sys.stderr)
    scratch.mkdir()
    unit_dir = scratch / "units"
    unit_dir.mkdir()
    env = dict(os.environ)
    env.update({
        UNIT_DIR: str(unit_dir),
        "RUSTC_WORKSPACE_WRAPPER": str(wrapper),
        "CARGO_BUILD_BUILD_DIR": str(scratch / "build"),
    })
    command = [
        "cargo", "check", "--manifest-path", str(manifest), "--locked", "--offline", "--workspace", "--all-targets",
        "--message-format=json", "--target", config["target"], "--target-dir", str(scratch / "target"),
    ]
    if config["all_features"]:
        command.append("--all-features")
    if not config["default_features"]:
        command.append("--no-default-features")
    if config["features"]:
        command.append("--features=" + ",".join(config["features"]))
    artifacts = cargo_artifacts(command, env, manifest.parent, members)
    return {
        **config,
        "success": True,
        "artifacts": artifacts,
        "units": match_units(artifacts, unit_dir),
    }


def write_artifact(output, data):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(data, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def capture(args):
    configurations = load_matrix(args)
    manifest = args.manifest_path.resolve(strict=True)
    existing_wrapper = find_workspace_wrapper(manifest.parent)
    if existing_wrapper:
        raise ValueError(f"a Cargo workspace rustc wrapper is already configured in {existing_wrapper}")

    metadata = read_metadata(manifest, configurations)
    members = set(metadata["workspace_members"])
    with tempfile.TemporaryDirectory(prefix="nyx-cargo-unused-") as directory:
        scratch = Path(directory).resolve()
        wrapper = scratch / "rustc-wrapper"
        command = shlex.join([sys.executable, str(Path(__file__).resolve()), "--rustc-wrapper"])
        wrapper.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
        wrapper.chmod(0o700)
        results = [
            capture_configuration(config, manifest, members, wrapper, scratch / str(index))
            for index, config in enumerate(configurations)
        ]

    write_artifact(args.output, {"schema_version": 1, "metadata": metadata, "configurations": results})
    print(f"Wrote {args.output}")


def main():
    parser = argparse.ArgumentParser(
        description="Capture unused extern evidence from a trusted Cargo workspace. Cargo can run build scripts and proc macros.",
    )
    parser.add_argument("--manifest-path", type=Path, default=Path("Cargo.toml"))
    parser.add_argument("--output", type=Path, required=True, help="path ending in .cargo-unused.json")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--target", help="Rust target triple to check with default features")
    selection.add_argument("--matrix", type=Path, help="JSON array of target and feature configurations")
    args = parser.parse_args()
    if not args.output.name.endswith(".cargo-unused.json"):
        parser.error("--output must end in .cargo-unused.json")
    try:
        capture(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Capture failed. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--rustc-wrapper" and UNIT_DIR in os.environ:
        raise SystemExit(run_compiler(sys.argv[2:]))
    raise SystemExit(main())
