//! Cross-file performance findings through the public scanner and its index.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PY: &str = "perf.python.repeated_linear_search";
const RS: &str = "perf.rust.repeated_linear_search";
const PY_CALLER: &str = "from helpers import has_customer

def missing(orders: list[int], customers: list[int]):
    for order in orders:
        if has_customer(customers, order):
            pass
";
const PY_HELPER: &str = "def has_customer(customers: list[int], key: int):
    return key in customers
";
const RS_CALLER: &str = "mod helpers;

fn missing(orders: &[u32], customers: &[u32]) {
    for order in orders {
        helpers::has_customer(customers, order);
    }
}
";
const RS_HELPER: &str = "pub fn has_customer(customers: &[u32], key: &u32) -> bool {
    customers.contains(key)
}
";

struct Project {
    home: TempDir,
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("app");
        fs::create_dir_all(root.join("src")).unwrap();
        let app = Self { home, root };
        app.write("orders.py", PY_CALLER);
        app.write("helpers.py", PY_HELPER);
        app.write("src/lib.rs", RS_CALLER);
        app.write("src/helpers.rs", RS_HELPER);
        app
    }

    fn write(&self, file: &str, source: &str) {
        fs::write(self.root.join(file), source).unwrap();
    }

    fn nyx(&self) -> assert_cmd::Command {
        let home = self.home.path();
        let mut command = cargo_bin_cmd!("nyx");
        command
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG");
        command
    }

    fn configure(&self, contents: &str) {
        let result = self.nyx().args(["config", "path"]).assert().success();
        let dir = std::str::from_utf8(&result.get_output().stdout)
            .unwrap()
            .trim_end();
        let local = Path::new(dir).join("nyx.local");
        assert!(local.starts_with(self.home.path()));
        fs::write(local, contents).unwrap();
    }

    fn command(&self, format: &str, index: &str) -> assert_cmd::Command {
        let mut command = self.nyx();
        command
            .args(["scan", "--no-verify", "--format", format, "--index", index])
            .arg(&self.root);
        command
    }

    fn scan(&self, format: &str, index: &str, args: &[&str], exit: i32) -> Value {
        let result = self
            .command(format, index)
            .arg("--quiet")
            .args(args)
            .assert()
            .code(exit);
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    }

    fn full(&self, index: &str) -> Value {
        self.scan("json", index, &["--performance"], 0)
    }

    fn verify(&self) -> Value {
        let result = self
            .command("json", "auto")
            .arg("--performance")
            .env("NYX_INCREMENTAL_VERIFY", "1")
            .env("RUST_LOG", "nyx_scanner::commands::scan[{reused}]=info")
            .assert()
            .success();
        let log = String::from_utf8_lossy(&result.get_output().stderr);
        assert!(
            log.lines().any(|line| {
                line.contains("verify_mismatches: 0")
                    && line.contains("reused: ")
                    && !line.contains("reused: 0,")
            }),
            "{log}"
        );
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    }

    fn check_edit(&self, expected: &[&str]) -> Value {
        // Check ordinary cache replay first. Verification replaces reused
        // results with fresh ones and could otherwise hide stale findings.
        let indexed = self.full("auto");
        assert_ids(&indexed, expected);
        assert_eq!(indexed, self.full("off"));
        assert_eq!(indexed, self.verify());
        indexed
    }
}

fn assert_ids(report: &Value, expected: &[&str]) {
    let mut ids: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, expected, "{report}");
    assert!(report.get("performance_advisories").is_none(), "{report}");
}

fn finding<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == id)
        .unwrap()
}

fn assert_site(site: &Value, path: &str, span: &Value) {
    let location = &site["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], path);
    assert_eq!(location["region"]["startLine"], span["line"]);
    assert_eq!(location["region"]["startColumn"], span["col"]);
}

#[test]
fn json_and_sarif_anchor_findings_at_the_call_and_trace_the_helper_operation() {
    let app = Project::new();
    let args = ["--performance", "--fail-on", "LOW"];
    let report = app.scan("json", "off", &args, 1);
    assert_ids(&report, &[PY, RS]);
    let sarif = app.scan("sarif", "off", &args, 1);
    assert_eq!(sarif, app.scan("sarif", "rebuild", &args, 1));
    assert_eq!(sarif, app.scan("sarif", "auto", &args, 1));
    let run = &sarif["runs"][0];
    assert!(run["properties"].get("performanceAdvisories").is_none());
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for (id, caller, helper, call, operation) in [
        (
            PY,
            "orders.py",
            "helpers.py",
            "has_customer(customers, order)",
            "key in customers",
        ),
        (
            RS,
            "src/lib.rs",
            "src/helpers.rs",
            "helpers::has_customer(customers, order)",
            "customers.contains(key)",
        ),
    ] {
        let d = finding(&report, id);
        assert!(Path::new(d["path"].as_str().unwrap()).ends_with(caller));
        assert_eq!(d["severity"], "Low");
        assert_eq!(d["confidence"], "Medium");
        assert_eq!(d["category"], "Quality");
        assert_ne!(d["stable_hash"].as_u64().unwrap(), 0);
        assert!(d["finding_id"].as_str().unwrap().starts_with("perf-"));
        let work = &d["evidence"]["performance"];
        assert_eq!(work["function"], "missing");
        assert_eq!(work["iteration_bound"], "len(orders)");
        assert_eq!(work["work_bound"], "len(orders) × len(customers)");
        assert_eq!(work["work_unit"], "element visits");
        assert_eq!(work["loop_span"]["line"], 4);
        assert_eq!(work["loop_span"]["col"], 5);
        assert!(!work["suggestion"].as_str().unwrap().is_empty());

        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        for (step, file, function, snippet) in [
            (&trace[0], caller, "missing", call),
            (&trace[1], helper, "has_customer", operation),
        ] {
            assert!(Path::new(step["path"].as_str().unwrap()).ends_with(file));
            assert_eq!(step["function"], function);
            let source = fs::read_to_string(app.root.join(file)).unwrap();
            let span = &step["span"];
            let start = span["start"].as_u64().unwrap() as usize;
            let end = span["end"].as_u64().unwrap() as usize;
            assert_eq!(&source[start..end], snippet);
            let prefix = &source[..start];
            assert_eq!(span["line"], prefix.matches('\n').count() + 1);
            assert_eq!(span["col"], prefix.rsplit('\n').next().unwrap().len() + 1);
        }
        assert_eq!(d["line"], trace[0]["span"]["line"]);
        assert_eq!(d["col"], trace[0]["span"]["col"]);
        assert_eq!(work["operation_span"], trace[1]["span"]);

        let item = results.iter().find(|r| r["ruleId"] == id).unwrap();
        assert_eq!(item["properties"]["performance"], *work);
        assert_eq!(item["properties"]["finding_id"], d["finding_id"]);
        assert_eq!(item["message"]["text"], d["message"]);
        assert_site(&item["locations"][0], caller, &trace[0]["span"]);
        let related = item["relatedLocations"].as_array().unwrap();
        assert_eq!(related.len(), 2);
        assert_site(&related[0], caller, &work["loop_span"]);
        assert_site(&related[1], helper, &work["operation_span"]);
    }
}

#[test]
fn cold_rebuilt_and_warm_project_reviews_match_clean_output() {
    let app = Project::new();
    let clean = app.full("off");
    assert_ids(&clean, &[PY, RS]);
    assert_eq!(app.full("auto"), clean);
    assert_eq!(app.full("rebuild"), clean);
    assert_eq!(app.full("auto"), clean);
    assert_eq!(app.verify(), clean);
}

#[test]
fn a_file_pass_one_cannot_read_does_not_hide_findings_in_other_files() {
    use std::os::unix::fs::PermissionsExt;
    let app = Project::new();
    app.write(
        "extra.py",
        "def has_order(orders: list[int], key: int):\n    return key in orders\n",
    );
    // Index the file first so the next scan finds its saved facts.
    assert_ids(&app.full("auto"), &[PY, RS]);
    let extra = app.root.join("extra.py");
    fs::set_permissions(&extra, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&extra).is_ok() {
        // Root reads the file anyway.
        return;
    }
    assert_ids(&app.full("auto"), &[PY, RS]);
    assert_ids(&app.full("off"), &[PY, RS]);
    // The helper's saved facts no longer describe anything the scan can read.
    let helper = app.root.join("helpers.py");
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o000)).unwrap();
    assert_ids(&app.full("auto"), &[RS]);
    assert_ids(&app.full("off"), &[RS]);
}

#[test]
fn index_build_supplies_the_same_project_facts_as_a_clean_scan() {
    let app = Project::new();
    // The analysis cache key includes the review mode. Build with the same
    // settings as the first scan so the persisted summaries can be reused.
    app.configure("[advisory]\nperformance = 'full'\n");
    let built = app
        .nyx()
        .args(["index", "build"])
        .arg(&app.root)
        .assert()
        .success();
    assert!(String::from_utf8_lossy(&built.get_output().stdout).contains("Index built"));
    let indexed = app.scan("json", "auto", &[], 0);
    assert_ids(&indexed, &[PY, RS]);
    assert_eq!(indexed, app.full("off"));
    assert_eq!(indexed, app.verify());
}

#[test]
fn unchanged_callers_track_helper_costs_renames_deletions_and_additions() {
    let app = Project::new();
    let initial = app.full("auto");
    assert_ids(&initial, &[PY, RS]);

    app.write("helpers.py", &PY_HELPER.replace("list[int]", "set[int]"));
    app.check_edit(&[RS]);
    app.write(
        "src/helpers.rs",
        &RS_HELPER.replace("has_customer", "has_consumer"),
    );
    app.check_edit(&[]);
    app.write("src/helpers.rs", RS_HELPER);
    app.write("helpers.py", PY_HELPER);
    assert_eq!(app.check_edit(&[PY, RS]), initial);

    // Moving the operation updates its evidence but leaves the caller's
    // triage identity intact.
    app.write("helpers.py", &format!("\n{PY_HELPER}"));
    let shifted = app.check_edit(&[PY, RS]);
    let caller = finding(&shifted, PY);
    assert_eq!(caller["finding_id"], finding(&initial, PY)["finding_id"]);
    assert_eq!(
        caller["evidence"]["performance"]["operation_span"]["line"],
        3
    );

    fs::remove_file(app.root.join("helpers.py")).unwrap();
    app.check_edit(&[RS]);
    app.write("helpers.py", PY_HELPER);
    assert_eq!(app.check_edit(&[PY, RS]), initial);
}

#[test]
fn switching_imports_selects_the_named_module_even_when_the_call_is_unchanged() {
    let app = Project::new();
    app.write("indexed.py", &PY_HELPER.replace("list[int]", "set[int]"));
    let initial = app.full("auto");
    assert_ids(&initial, &[PY, RS]);
    app.write(
        "orders.py",
        &PY_CALLER.replace("from helpers", "from indexed"),
    );
    app.check_edit(&[RS]);
    app.write("orders.py", PY_CALLER);
    assert_eq!(app.check_edit(&[PY, RS]), initial);
}

#[test]
fn project_findings_obey_review_mode_filters_disabled_rules_and_caller_suppression() {
    let app = Project::new();
    assert_ids(&app.full("auto"), &[PY, RS]);
    for args in [
        &["--performance", "--mode", "cfg"][..],
        &["--performance", "--mode", "taint"],
        &["--all-domains"],
    ] {
        assert_ids(&app.scan("json", "off", args, 0), &[PY, RS]);
    }
    for args in [
        &[][..],
        &["--no-performance"],
        &["--all-domains", "--no-performance"],
        &["--performance", "--mode", "ast"],
        &["--performance", "--severity", "MEDIUM"],
        &["--performance", "--min-confidence", "high"],
    ] {
        assert_ids(&app.scan("json", "auto", args, 0), &[]);
    }
    app.configure(&format!("[analysis]\ndisabled_rules = ['{RS}']\n"));
    assert_ids(&app.full("auto"), &[PY]);
    app.write(
        "orders.py",
        &PY_CALLER.replace("order):", &format!("order):  # nyx:ignore {PY}")),
    );
    let hidden = app.scan("json", "auto", &["--performance", "--fail-on", "LOW"], 0);
    assert_ids(&hidden, &[]);
    let shown = app.scan("json", "auto", &["--performance", "--show-suppressed"], 0);
    assert_ids(&shown, &[PY]);
    assert_eq!(shown["findings"][0]["suppressed"], true);
}

#[test]
fn aliases_and_forwarded_arguments_preserve_a_concrete_multihop_path() {
    let app = Project::new();
    app.write(
        "orders.py",
        "from middle import accepts as valid
def missing(orders: list[int], accounts: list[int]):
    return [o for o in orders if valid(o, accounts)]
",
    );
    app.write(
        "middle.py",
        "import helpers as library
def accepts(key: int, ids: list[int]):
    return library.has_customer(ids, key)
",
    );
    app.write(
        "src/lib.rs",
        "mod helpers;
use crate::helpers::has_customer as valid;
fn missing(orders: &[u32], accounts: &[u32]) {
    for order in orders {
        let hit = valid(accounts, order);
    }
}
",
    );
    let report = app.full("off");
    assert_ids(&report, &[PY, RS]);
    for id in [PY, RS] {
        let work = &finding(&report, id)["evidence"]["performance"];
        assert_eq!(work["work_bound"], "len(orders) × len(accounts)");
        let frames = work["trace"].as_array().unwrap();
        assert_eq!(frames.len(), if id == PY { 3 } else { 2 });
        if id == PY {
            assert_eq!(frames[1]["function"], "accepts");
        }
        assert_eq!(frames.last().unwrap()["function"], "has_customer");
    }
    let output = app
        .command("console", "off")
        .arg("--performance")
        .env("NO_COLOR", "1")
        .assert()
        .success();
    let console = String::from_utf8_lossy(&output.get_output().stdout);
    let path = console.split_once("Call path").unwrap().1;
    assert!(path.contains("missing (orders.py:3:"), "{console}");
    assert!(path.contains("accepts (middle.py:3:"), "{console}");
    assert!(path.contains("has_customer (helpers.py:2:"), "{console}");
    assert_eq!(app.full("auto"), report);
    assert_eq!(app.verify(), report);
    app.write(
        "middle.py",
        "def accepts(key: int, ids: list[int]):\n    return True\n",
    );
    app.check_edit(&[RS]);
}

#[test]
fn unsafe_aliases_ambiguous_effects_and_cycles_are_not_reuse_evidence() {
    let app = Project::new();
    app.write("src/lib.rs", "");
    app.write(
        "orders.py",
        "from helpers import has_customer
def changed(rows: list[int], keys: list[int]):
    alias = keys
    for x in rows:
        hit = has_customer(keys, x)
        alias.append(x)
def alias_input(rows: list[int], keys: list[int], other: list[int]):
    for x in rows:
        hit = has_customer(keys, x)
        other.append(x)
def mutable_callee(rows: list[int], keys: list[int]):
    for x in rows:
        hit = has_customer(keys, x)
        unknown(keys)
def per_row(rows: list[list[int]]):
    for row in rows:
        hit = has_customer(row, 42)
def already_cached(rows: list[int], keys: list[int], cache: dict):
    for x in rows:
        if x not in cache:
            cache[x] = has_customer(keys, x)
def tiny(keys: list[int]):
    for x in range(2):
        hit = has_customer(keys, x)
def shadow(rows: list[int], keys: list[int], has_customer):
    for x in rows:
        hit = has_customer(keys, x)
def cycle_a(keys: list[int], x: int):
    return cycle_b(keys, x)
def cycle_b(keys: list[int], x: int):
    if x:
        return has_customer(keys, x)
    return cycle_a(keys, x)
def recursion(rows: list[int], keys: list[int]):
    for x in rows:
        result = cycle_a(keys, x)
",
    );
    assert_ids(&app.full("off"), &[]);
    app.write(
        "orders.py",
        &PY_CALLER.replace(
            "from helpers import has_customer",
            "from missing import has_customer",
        ),
    );
    assert_ids(&app.full("off"), &[]);
    app.write(
        "orders.py",
        &PY_CALLER.replace("from helpers import has_customer", ""),
    );
    assert_ids(&app.full("auto"), &[]);
}

#[test]
fn all_cost_families_propagate_without_counting_static_callers() {
    let app = Project::new();
    app.write(
        "helpers.py",
        "def subtotal(data: list[int]):
    return sum(data)
def size(data: list[int]):
    return len(list(data))
",
    );
    app.write(
        "orders.py",
        "from helpers import subtotal, size
def report(rows: list[int], values: list[int]):
    for row in rows:
        amount = subtotal(values)
        count = size(values)
def once(values: list[int]):
    return subtotal(values)
def twice(values: list[int]):
    return subtotal(values) + subtotal(values)
",
    );
    app.write(
        "src/helpers.rs",
        "pub fn subtotal(data: &[i32]) -> i32 {
    data.iter().sum::<i32>()
}
pub fn size(data: &[i32]) -> usize {
    data.to_vec().len()
}",
    );
    app.write(
        "src/lib.rs",
        "mod helpers;
fn report(rows: &[i32], values: &[i32]) {
    for row in rows {
        let amount = helpers::subtotal(values);
        let count = helpers::size(values);
    }
}
",
    );
    let report = app.scan("json", "rebuild", &["--performance", "--all"], 0);
    assert_ids(
        &report,
        &[
            "perf.python.invariant_computation",
            "perf.python.repeated_allocation",
            "perf.rust.invariant_computation",
            "perf.rust.repeated_allocation",
        ],
    );
    for d in report["findings"].as_array().unwrap() {
        let w = &d["evidence"]["performance"];
        assert_eq!(w["function"], "report");
        assert_eq!(w["work_bound"], "len(rows) × len(values)");
        assert_eq!(w["trace"].as_array().unwrap().len(), 2);
    }
    assert_eq!(
        report,
        app.scan("json", "off", &["--performance", "--all"], 0)
    );
}

#[test]
fn two_distinct_inputs_share_neither_cost_nor_a_triage_key() {
    let app = Project::new();
    app.write("src/lib.rs", "");
    app.write(
        "orders.py",
        "from helpers import has_customer
def missing(rows: list[int], left: list[int], right: list[int]):
    for row in rows:
        a = has_customer(left, row)
        b = has_customer(right, row)
        c = has_customer(left, row)
",
    );
    let report = app.scan("json", "off", &["--performance", "--all"], 0);
    assert_ids(&report, &[PY, PY]);
    let hits = report["findings"].as_array().unwrap();
    assert_ne!(hits[0]["finding_id"], hits[1]["finding_id"]);
    for (hit, name) in hits.iter().zip(["left", "right"]) {
        assert_eq!(
            hit["evidence"]["performance"]["work_bound"],
            format!("len(rows) × len({name})")
        );
    }
}

#[test]
fn distinct_effects_at_one_call_keep_independent_triage_and_baselines() {
    let app = Project::new();
    app.write("src/lib.rs", "");
    app.write(
        "orders.py",
        "from helpers import has_customer
def both(left, right, key):
    return has_customer(left, key) or has_customer(right, key)
def missing(rows: list[int], left: list[int], right: list[int]):
    for row in rows:
        result = both(left, right, row)
",
    );
    let report = app.scan("json", "auto", &["--performance", "--all"], 0);
    assert_ids(&report, &[PY, PY]);
    let hits = report["findings"].as_array().unwrap();
    assert_eq!(hits[0]["line"], hits[1]["line"]);
    assert_eq!(hits[0]["col"], hits[1]["col"]);
    assert_ne!(hits[0]["finding_id"], hits[1]["finding_id"]);
    assert_ne!(hits[0]["stable_hash"], hits[1]["stable_hash"]);
    assert_ne!(
        hits[0]["evidence"]["performance"]["work_bound"],
        hits[1]["evidence"]["performance"]["work_bound"]
    );
}

#[test]
fn a_later_assignment_can_replace_an_exported_function() {
    let app = Project::new();
    let initial = app.full("auto");
    assert_ids(&initial, &[PY, RS]);
    app.write(
        "helpers.py",
        &format!(
            "{PY_HELPER}
def indexed(customers, key):
    return True
has_customer = indexed
"
        ),
    );
    app.check_edit(&[RS]);
    app.write("helpers.py", PY_HELPER);
    assert_eq!(app.check_edit(&[PY, RS]), initial);
}

#[test]
fn prioritize_input_products_within_a_driver_and_under_the_file_limit() {
    let app = Project::new();
    app.write("src/lib.rs", "");
    app.write(
        "orders.py",
        "from helpers import has_customer
def smaller(keys: list[int]):
    for key in range(10):
        has_customer(keys, key)
def larger(orders: list[int], keys: list[int]):
    for key in range(10):
        has_customer(keys, key)
    for key in orders:
        has_customer(keys, key)
",
    );
    let report = app.scan("json", "off", &["--performance", "--all"], 0);
    assert_ids(&report, &[PY, PY, PY]);
    let work = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["evidence"]["performance"])
        .collect::<Vec<_>>();
    assert_eq!(work[0]["function"], "larger");
    assert_eq!(work[0]["bound_kind"], "input_product");
    assert_eq!(work[1]["function"], "larger");
    assert_eq!(work[1]["bound_kind"], "input");
    assert_eq!(work[2]["function"], "smaller");
    let limited = app.full("auto");
    assert_ids(&limited, &[PY]);
    assert_eq!(finding(&limited, PY)["evidence"]["performance"], *work[0]);
}

#[test]
fn paths_are_bounded_and_cannot_create_a_partial_explanation() {
    let app = Project::new();
    app.write("src/lib.rs", "");
    for (depth, expected) in [(6, 1), (7, 0), (40, 0)] {
        let mut wrappers = String::from("from helpers import has_customer\n");
        for i in 0..depth {
            let target = if i == 0 {
                "has_customer".to_owned()
            } else {
                format!("layer{}", i - 1)
            };
            wrappers.push_str(&format!(
                "def layer{i}(keys, key):\n    return {target}(keys, key)\n"
            ));
        }
        wrappers.push_str(&format!("def missing(rows: list[int], keys: list[int]):\n    for row in rows:\n        result = layer{}(keys, row)\n",depth-1));
        app.write("orders.py", &wrappers);
        let report = app.scan("json", "off", &["--performance", "--all"], 0);
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            expected,
            "{depth}: {report}"
        );
        if expected > 0 {
            assert_eq!(
                finding(&report, PY)["evidence"]["performance"]["trace"]
                    .as_array()
                    .unwrap()
                    .len(),
                depth + 2
            );
        }
    }
}

#[test]
fn single_file_traces_include_the_basename_at_both_ends() {
    let app = Project::new();
    app.write(
        "single.py",
        &format!(
            "{PY_HELPER}{}",
            PY_CALLER.lines().skip(1).collect::<Vec<_>>().join("\n")
        ),
    );
    let result = app
        .nyx()
        .args([
            "scan",
            "--performance",
            "--no-verify",
            "--quiet",
            "--index",
            "off",
            "--format",
            "json",
        ])
        .arg(app.root.join("single.py"))
        .assert()
        .success();
    let report: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_ids(&report, &[PY]);
    let d = finding(&report, PY);
    let trace = &d["evidence"]["performance"]["trace"];
    assert_eq!(trace[0]["path"], "single.py");
    assert_eq!(trace[1]["path"], "single.py");
    assert!(
        d["message"]
            .as_str()
            .unwrap()
            .contains("via `has_customer` (single.py:2)")
    );
}

#[test]
fn explicit_dotted_and_relative_imports_resolve_until_shadowed() {
    let app = Project::new();
    fs::create_dir(app.root.join("pkg")).unwrap();
    app.write("pkg/__init__.py", "");
    app.write("pkg/helpers.py", PY_HELPER);
    app.write(
        "pkg/local.py",
        &PY_CALLER.replace("from helpers", "from .helpers"),
    );
    let dotted = PY_CALLER
        .replace("from helpers import has_customer", "import pkg.helpers")
        .replace("if has_customer", "if pkg.helpers.has_customer");
    app.write("orders.py", &dotted);
    let report = app.full("auto");
    assert_ids(&report, &[PY, PY, RS]);
    for d in report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["id"] == PY)
    {
        assert_eq!(
            d["evidence"]["performance"]["trace"][1]["path"],
            "pkg/helpers.py"
        );
    }
    app.write(
        "orders.py",
        &dotted.replace("import pkg.helpers", "import pkg.helpers\npkg = other"),
    );
    app.check_edit(&[PY, RS]);
}

#[test]
fn method_traces_skip_the_receiver_when_binding_arguments() {
    let app = Project::new();
    app.write(
        "orders.py",
        "class A:
    def contains(self, keys:list[int],key:int):
        return key in keys
    def check(self, xs:list[int],ys:list[int]):
        for x in xs:
            z = self.contains(ys,x)
",
    );
    app.write(
        "src/lib.rs",
        "struct A;
impl A {
    fn contains(&self, keys: &[u32], key: &u32) -> bool {
        keys.contains(key)
    }
    fn check(&self, xs: &[u32], ys: &[u32]) {
        for x in xs {
            self.contains(ys,x);
        }
    }
}
",
    );
    let report = app.full("off");
    assert_ids(&report, &[PY, RS]);
    for (id, caller, target) in [
        (PY, "A.check", "A.contains"),
        (RS, "A::check", "A::contains"),
    ] {
        let work = &finding(&report, id)["evidence"]["performance"];
        assert_eq!(work["function"], caller);
        assert_eq!(work["trace"][1]["function"], target);
        assert_eq!(work["work_bound"], "len(xs) × len(ys)");
    }
}

#[test]
fn helper_copies_and_filled_scratch_storage_follow_the_callers_inputs() {
    let app = Project::new();
    app.write(
        "orders.py",
        "from helpers import read, fill
def compute(rows: list[int], values: list[int], width: int):
    for row in rows:
        a = read(values)
        b = fill(width)
",
    );
    app.write(
        "helpers.py",
        "def read(data: list[int]):
    return data[:][0]

def fill(n: int):
    buf = [0] * n
    buf[0] = 1
    return buf[0]
",
    );
    app.write(
        "src/lib.rs",
        "mod helpers;
fn compute(rows: &[u8], values: &[u8], width: usize) {
    for row in rows {
        let a = helpers::read(values);
        let b = helpers::fill(width);
    }
}",
    );
    app.write(
        "src/helpers.rs",
        "pub fn read(data: &[u8]) -> u8 {
    data.to_vec()[0]
}
pub fn fill(n: usize) -> u8 {
    let mut buf = vec![0u8; n];
    buf[0] = 1;
    buf[0]
}",
    );
    let scan = |index| app.scan("json", index, &["--performance", "--all"], 0);
    let report = scan("off");
    const PC: &str = "perf.python.repeated_allocation";
    const RC: &str = "perf.rust.repeated_allocation";
    assert_ids(&report, &[PC, PC, RC, RC]);
    for d in report["findings"].as_array().unwrap() {
        let work = &d["evidence"]["performance"];
        assert_eq!(work["function"], "compute");
        let trace = work["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        match trace[1]["function"].as_str().unwrap() {
            "read" => {
                assert_eq!(work["work_bound"], "len(rows) × len(values)");
                assert_eq!(work["work_unit"], "elements copied");
            }
            "fill" => {
                assert_eq!(work["work_bound"], "len(rows) × width");
                assert_eq!(work["work_unit"], "elements initialized");
                assert!(work["suggestion"].as_str().unwrap().contains("helper"));
            }
            _ => panic!("unexpected path {work}"),
        }
    }
    assert_eq!(report, scan("rebuild"));
    assert_eq!(report, scan("auto"));
    app.write(
        "src/helpers.rs",
        "pub fn read(data: &[u8]) -> u8 { data[0] }
pub fn fill(n: usize) -> u8 { 1 }
",
    );
    app.write(
        "helpers.py",
        "def read(data: list[int]):
    return data[0]

def fill(n: int):
    return 1
",
    );
    app.check_edit(&[]);
}

#[test]
fn a_direct_clone_in_a_helper_keeps_one_warning_and_its_original_identity() {
    const CLONE: &str = "perf.rust.redundant_buffer_clone";
    let app = Project::new();
    app.write("orders.py", "");
    app.write("src/lib.rs", "mod helpers;");
    app.write(
        "src/helpers.rs",
        "pub fn size(data: &Vec<u8>) -> usize {
    data
        .clone().len()
}
",
    );
    let original = app.full("off");
    assert_ids(&original, &[CLONE]);
    app.write(
        "src/lib.rs",
        "mod helpers;
fn work(rows: &[usize], data: &Vec<u8>) {
    for row in rows {
        let n=helpers::size(data);
    }
}",
    );
    let report = app.full("off");
    assert_ids(&report, &[CLONE]);
    let d = finding(&report, CLONE);
    for field in ["path", "line", "col", "stable_hash", "finding_id"] {
        assert_eq!(d[field], finding(&original, CLONE)[field], "{field}");
    }
    let w = &d["evidence"]["performance"];
    assert_eq!(w["work_bound"], "len(rows) × len(data)");
    assert_eq!(w["trace"][0]["path"], "src/lib.rs");
    assert_eq!(w["trace"][1]["path"], "src/helpers.rs");
    assert_eq!(report, app.full("rebuild"));
    assert_eq!(report, app.verify());
    let sarif = app.scan("sarif", "auto", &["--performance"], 0);
    let sarif_d = &sarif["runs"][0]["results"][0];
    assert_site(
        &sarif_d["relatedLocations"][0],
        "src/lib.rs",
        &w["loop_span"],
    );
    assert_site(
        &sarif_d["relatedLocations"][1],
        "src/helpers.rs",
        &w["operation_span"],
    );
    app.write(
        "src/helpers.rs",
        "pub fn size(data: &Vec<u8>) -> usize {
    data.clone().len() // nyx:ignore perf.rust.redundant_buffer_clone
}
",
    );
    app.check_edit(&[]);
}

#[test]
fn growing_concatenation_is_a_full_review_finding_on_both_scan_paths() {
    let app = Project::new();
    app.write("orders.py", "def accumulate(rows: list[int]):\n    values = []\n    for row in rows:\n        values = values + [row]\n    return values\n");
    app.write(
        "src/lib.rs",
        r#"fn accumulate(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        out = format!("{out}{part}");
    }
    out
}
"#,
    );
    const PG: &str = "perf.python.growing_concatenation";
    const RG: &str = "perf.rust.growing_concatenation";
    let report = app.full("off");
    assert_ids(&report, &[PG, RG]);
    assert_eq!(report, app.full("rebuild"));
    assert_eq!(report, app.verify());
    let sarif = app.scan("sarif", "auto", &["--performance"], 0);
    for result in sarif["runs"][0]["results"].as_array().unwrap() {
        let d = finding(&report, result["ruleId"].as_str().unwrap());
        assert_eq!(
            d["evidence"]["performance"],
            result["properties"]["performance"]
        );
        assert!(d["finding_id"].as_str().unwrap().starts_with("perf-"));
    }
    for args in [
        &[][..],
        &["--performance", "--mode", "ast"],
        &["--no-performance"],
    ] {
        assert_ids(&app.scan("json", "auto", args, 0), &[]);
    }
    app.configure(&format!("[analysis]\ndisabled_rules=['{PG}']\n"));
    assert_ids(&app.full("auto"), &[RG]);
}

#[test]
fn database_reads_keep_independent_triage_and_evidence_when_performance_is_off() {
    const RULE: &str = "perf.python.query_in_loop";
    const SOURCE: &str = "from helpers import account

def report(rows: list[int], db):
    for row in rows:
        record = account(db, row)
";
    const HELPER: &str = "import sqlite3
def account(db: sqlite3.Connection, key):
    return db.execute('SELECT private_column FROM accounts WHERE id = ?', (key,)).fetchone()
";
    let app = Project::new();
    app.write("orders.py", SOURCE);
    app.write("helpers.py", HELPER);
    let args = ["--no-performance", "--database", "--fail-on", "LOW"];
    let report = app.scan("json", "off", &args, 1);
    assert_ids(&report, &[RULE]);
    assert_eq!(app.scan("json", "rebuild", &args, 1), report);
    let sarif = app.scan("sarif", "auto", &args, 1);
    assert_eq!(app.scan("sarif", "off", &args, 1), sarif);
    assert!(!sarif.to_string().contains("private_column"));
    let issue = finding(&report, RULE);
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], RULE);
    let work = &issue["evidence"]["performance"];
    assert_eq!(result["properties"]["performance"], *work);
    assert_site(
        &result["relatedLocations"][0],
        "orders.py",
        &work["loop_span"],
    );
    assert_site(
        &result["relatedLocations"][1],
        "helpers.py",
        &work["operation_span"],
    );
    assert_eq!(
        result["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    app.write("helpers.py", &format!("# unrelated\n{HELPER}"));
    let moved = app.scan("json", "auto", &args, 1);
    for field in ["finding_id", "stable_hash"] {
        assert!(!issue[field].is_null());
        assert_eq!(finding(&moved, RULE)[field], issue[field]);
    }
    for flag in [
        ["--mode", "ast"],
        ["--min-confidence", "high"],
        ["--severity", "MEDIUM"],
    ] {
        assert_ids(
            &app.scan(
                "json",
                "auto",
                &["--no-performance", "--database", flag[0], flag[1]],
                0,
            ),
            &[],
        );
    }
    app.configure(&format!("[analysis]\ndisabled_rules = ['{RULE}']\n"));
    assert_ids(&app.scan("json", "auto", &args, 0), &[]);
    app.configure("");
    app.write(
        "orders.py",
        &SOURCE.replace("db, row)", &format!("db, row)  # nyx:ignore {RULE}")),
    );
    assert_ids(&app.scan("json", "auto", &args, 0), &[]);
    let shown = app.scan(
        "json",
        "auto",
        &["--no-performance", "--database", "--show-suppressed"],
        0,
    );
    assert_eq!(finding(&shown, RULE)["suppressed"], true);
}

#[test]
fn python_method_traces_require_an_unchanged_receiver_and_method() {
    let app = Project::new();
    app.write("src/lib.rs", "");
    let source = "class Lookup:
    def contains(self, keys: list[int], key: int):
        return key in keys
    def check(self, rows: list[int], keys: list[int], other):
        for row in rows:
            found = self.contains(keys, row)
";
    app.write("orders.py", source);
    let initial = app.full("auto");
    assert_ids(&initial, &[PY]);
    for changed in [
        source.replace("        for row", "        self = other\n        for row"),
        source.replace(
            "        for row",
            "        self.contains = lambda keys, key: True\n        for row",
        ),
        source
            .replace("for row in rows", "for self in rows")
            .replace("keys, row)", "keys, 1)"),
        format!("{source}    def __init__(self, lookup):\n        self.contains = lookup\n"),
        format!("{source}    contains = indexed\n"),
        format!("{source}Lookup.contains = indexed\n"),
    ] {
        app.write("orders.py", &changed);
        assert_ids(&app.full("auto"), &[]);
        assert_ids(&app.full("off"), &[]);
    }
    app.write("orders.py", &format!("{source}    def __init__(self, lookup):\n        self.other = lookup\n\nclass Unrelated:\n    contains = indexed\n"));
    assert_eq!(app.full("auto"), initial);
}
