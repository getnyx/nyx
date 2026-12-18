#!/usr/bin/env python3
"""Compare two trusted Cargo checkouts with paired cold builds on one machine."""

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def workspace(path):
    root = path.resolve(strict=True)
    if not (root / "Cargo.toml").is_file() or not (root / "Cargo.lock").is_file():
        raise ValueError("Each checkout must be a Cargo workspace root with Cargo.toml and Cargo.lock.")
    return root


def executable(name):
    path = shutil.which(name)
    if path is None:
        raise ValueError(f"{name} is required on PATH.")
    # Keep rustup proxy names intact. Resolving the symlink replaces the tool name.
    return os.path.abspath(path)


def environment(rustc):
    env = os.environ.copy()
    env.update({
        "RUSTC": rustc,
        "RUSTC_WRAPPER": "",
        "RUSTC_WORKSPACE_WRAPPER": "",
        "CARGO_INCREMENTAL": "0",
    })
    return env


def tool_version(tool, root, env):
    result = subprocess.run(
        [tool, "--version", "--verbose"], cwd=root, env=env,
        stdout=subprocess.PIPE, check=True, text=True,
    )
    return result.stdout


def verify_workspace(cargo, root, env):
    result = subprocess.run(
        [cargo, "locate-project", "--workspace", "--offline", "--locked", "--message-format", "json"],
        cwd=root, env=env, stdout=subprocess.PIPE, check=True, text=True,
    )
    location = json.loads(result.stdout)
    manifest = location.get("root") if isinstance(location, dict) else None
    if not isinstance(manifest, str) or Path(manifest).resolve() != (root / "Cargo.toml").resolve():
        raise ValueError("Supply the Cargo workspace root for each checkout, rather than a workspace member.")


def field(description, key):
    for line in description.splitlines():
        name, separator, value = line.partition(": ")
        if separator and name == key and valid_name(value):
            return value
    raise ValueError(f"Cannot determine toolchain {key} from its version output.")


def version_info(cargo, rustc, baseline, proposed, env):
    cargo_version = tool_version(cargo, baseline, env)
    rustc_version = tool_version(rustc, baseline, env)
    if (cargo_version != tool_version(cargo, proposed, env)
            or rustc_version != tool_version(rustc, proposed, env)):
        raise ValueError("The two checkouts select different Cargo or rustc toolchains.")
    return {
        "cargo": field(cargo_version, "release"),
        "rustc": field(rustc_version, "release"),
        "host": field(rustc_version, "host"),
    }


def valid_name(value):
    return len(value) <= 256 and re.fullmatch(r"[\w][\w.+-]*", value) is not None


def valid_feature(value):
    parts = value.split("/")
    return len(value) <= 256 and len(parts) <= 2 and all(valid_name(part) for part in parts)


def selections(packages, requested_features):
    features = [feature for argument in requested_features for feature in re.split(r"[,\s]+", argument.strip())]
    if len(packages) > 128 or any(not valid_name(package) for package in packages):
        raise ValueError("Use Cargo package names for --package.")
    if len(features) > 128 or any(not valid_feature(feature) for feature in features):
        raise ValueError("Use a feature name or package/feature for --features.")
    return sorted(set(packages)), sorted(set(features))


def build_args(cargo, workload):
    command = [
        cargo, "build", "--locked", "--offline", "--target", workload["target"],
        "--profile", workload["profile"], "--jobs", str(workload["jobs"]),
        "--color", "never",
    ]
    if workload["packages"]:
        for package in workload["packages"]:
            command.extend(["--package", package])
    else:
        command.append("--workspace")
    if workload["all_targets"]:
        command.append("--all-targets")
    if workload["all_features"]:
        command.append("--all-features")
    if not workload["default_features"]:
        command.append("--no-default-features")
    if workload["features"]:
        command.extend(["--features", ",".join(workload["features"])])
    return command


def measure(command, root, env):
    with tempfile.TemporaryDirectory(prefix="nyx-cargo-build-") as directory:
        target = Path(directory) / "target"
        build = Path(directory) / "build"
        run_env = {**env, "CARGO_TARGET_DIR": str(target), "CARGO_BUILD_BUILD_DIR": str(build)}
        invocation = [*command, "--target-dir", str(target)]
        start = time.perf_counter_ns()
        subprocess.run(invocation, cwd=root, env=run_env, check=True, stdout=sys.stderr)
        elapsed_ns = time.perf_counter_ns() - start
    return max(1, (elapsed_ns + 500_000) // 1_000_000)


def compare(args):
    baseline = workspace(args.baseline)
    proposed = workspace(args.proposed)
    if baseline.samefile(proposed):
        raise ValueError("Supply two distinct Cargo workspaces for the baseline and proposed revision.")
    if not (4 <= args.pairs <= 50 and 0 < args.jobs < 2 ** 32):
        raise ValueError("Choose 4 to 50 pairs and a positive Cargo job count.")
    if not valid_name(args.profile) or (args.target is not None and not valid_name(args.target)):
        raise ValueError("Supply a Cargo profile name and a built-in Rust target triple.")
    packages, features = selections(args.package, args.features)
    if args.all_features and features:
        raise ValueError("Choose --all-features or a list of --features.")

    cargo = executable("cargo")
    rustc = executable("rustc")
    env = environment(rustc)
    toolchain = version_info(cargo, rustc, baseline, proposed, env)
    for revision in (baseline, proposed):
        verify_workspace(cargo, revision, env)
    workload = {
        **toolchain, "target": toolchain["host"] if args.target in (None, "host-tuple") else args.target,
        "profile": args.profile, "jobs": args.jobs, "packages": packages,
        "all_targets": args.all_targets, "default_features": not args.no_default_features,
        "all_features": args.all_features, "features": features, "cache": "cold_cargo",
    }
    command = build_args(cargo, workload)
    pairs = []
    for number in range(args.pairs):
        first, second = (baseline, proposed) if number % 2 == 0 else (proposed, baseline)
        order = "baseline_first" if first == baseline else "proposed_first"
        print(f"Cargo build pair {number + 1}/{args.pairs} ({order.replace('_', ' ')})", file=sys.stderr)
        first_ms = measure(command, first, env)
        second_ms = measure(command, second, env)
        baseline_ms, proposed_ms = (first_ms, second_ms) if first == baseline else (second_ms, first_ms)
        pairs.append({"order": order, "baseline_ms": baseline_ms, "proposed_ms": proposed_ms})

    return {"schema_version": 1, "workload": workload, "pairs": pairs}


def report(pairs, stream, env):
    percent = statistics.median(
        100 * (pair["proposed_ms"] - pair["baseline_ms"]) / pair["baseline_ms"] for pair in pairs
    )
    result = f"Median paired change {percent:+.1f}%"
    if stream.isatty() and not env.get("NO_COLOR") and env.get("TERM") != "dumb" and percent != 0:
        color = 32 if percent < 0 else 31
        result = f"\x1b[{color}m{result}\x1b[0m"
    print(result, file=stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Baseline Cargo workspace root")
    parser.add_argument("proposed", type=Path, help="Proposed Cargo workspace root")
    parser.add_argument("--target", help="Built-in target triple (defaults to the compiler host)")
    parser.add_argument("--profile", default="dev", help="Cargo profile (default dev)")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="Cargo jobs per build")
    parser.add_argument("--pairs", type=int, default=6, help="Number of paired builds (default 6)")
    parser.add_argument("--package", action="append", default=[], help="Workspace package name, repeatable")
    parser.add_argument("--all-targets", action="store_true", help="Also compile test, bench, and example targets")
    parser.add_argument("--features", action="append", default=[], help="Cargo feature names, repeatable")
    feature_group = parser.add_mutually_exclusive_group()
    feature_group.add_argument("--no-default-features", action="store_true", help="Disable package default features")
    feature_group.add_argument("--all-features", action="store_true", help="Enable all features")
    args = parser.parse_args()

    try:
        review = compare(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        detail = (f"Cargo exited with status {error.returncode}." if isinstance(error, subprocess.CalledProcessError)
                  else str(error))
        parser.exit(2, f"Could not compare Cargo builds. {detail}\n")
    report(review["pairs"], sys.stderr, os.environ)
    json.dump(review, sys.stdout, indent=2, ensure_ascii=False)
    print()


if __name__ == "__main__":
    main()
