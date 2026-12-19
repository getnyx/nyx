# Review Cargo builds and dependencies

Use `--performance` to scan the saved reports. The same artifacts work with
indexed scans and scans of individual files.

## Resolved dependencies

Capture the graph for the features and target you build.

```sh
cargo metadata --offline --locked --format-version 1 --filter-platform host-tuple \
  > build.cargo-metadata.json
nyx scan build.cargo-metadata.json --performance --no-verify --all
```

Nyx identifies versions of the same registry package reachable from one
workspace package through unconditional, non-optional dependencies. It also
reports differing feature requests in application and build-time roles.
[Cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html)

## Unreferenced dependencies

The capture script runs `cargo check --workspace --all-targets` with a fresh
build directory for each configuration. It uses the workspace's Cargo flags
and requires Python 3.11 or later on a POSIX system. Run it on trusted
workspaces because Cargo can execute build scripts and procedural macros.
The saved artifact may contain local source paths and dependency URLs.

From the workspace root, supply the target triple you want to check. The
example uses default features on Apple Silicon.

```sh
python3 /path/to/nyx/tools/cargo/capture-unused.py \
  --target aarch64-apple-darwin --output build.cargo-unused.json
nyx scan build.cargo-unused.json --performance --no-verify --all
```

Use `--matrix matrix.json` in place of `--target` when you ship multiple
platform or feature configurations. Supply a JSON array with a unique name,
target triple, `default_features`, `all_features`, and explicit `features`
for each configuration. Include the configurations where removal would need
to work.

```json
[
  {
    "name": "default",
    "target": "aarch64-apple-darwin",
    "default_features": true,
    "all_features": false,
    "features": []
  },
  {
    "name": "server",
    "target": "aarch64-apple-darwin",
    "default_features": false,
    "all_features": false,
    "features": ["app/server"]
  }
]
```

Nyx reports direct unconditional declarations when rustc lists the extern
as unused in every applicable compiled unit in the capture. A reference in
an integration test, example, or feature configuration can clear the finding.
Review doctests, other configurations, and intentional feature or linking
effects before removing a declaration. [rustc unused extern notifications](https://doc.rust-lang.org/rustc/json.html#unused-dependency-notifications)

## Compilation and build-script timings

Save the native HTML for a representative build. Use a fresh target directory
to measure a full compilation or your usual target directory to measure work
that Cargo actually ran during an incremental build.

```sh
cargo build --locked --offline --timings
cp target/cargo-timings/cargo-timing.html build.cargo-timings.html
nyx scan build.cargo-timings.html --performance --no-verify --all
```

Nyx reads Cargo's embedded timing data locally. It reports time spent on
compiled dependency versions, distinct feature sets when present in the
report, and build scripts with at least one second of measured compilation
or execution. Cargo units can overlap, so their summed durations describe
compilation work. Use the elapsed time to compare whole builds. [Cargo build timings](https://doc.rust-lang.org/cargo/reference/timings.html)

## Compare cold-build wall time

Pass two trusted workspace directories with lockfiles to the comparison
script. It runs the same locked, offline `cargo build` workload in both
checkouts and alternates which revision runs first. Each sample uses new
Cargo target and intermediate directories, disables incremental compilation
and compiler wrappers, and uses Cargo and rustc from `PATH`. Filesystem
caches and the Cargo dependency download cache can stay warm.

```sh
python3 /path/to/nyx/tools/cargo/compare-builds.py ./baseline ./proposed \
  --profile release --jobs 8 --pairs 6 > build.cargo-build-review.json
nyx scan build.cargo-build-review.json --performance --no-verify --all
```

Use `--package`, `--target`, and Cargo feature flags to match your workload.
The collector prints the median paired change. Nyx reports a regression if
at least three quarters of pairs are slower by both 10% and 250 ms, and the
median in each run order meets both thresholds.
