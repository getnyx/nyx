//! A finding needs two eager paths to the same arguments. Verify the
//! witness independently of its formatting and of the index state.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const PY: &str = "perf.python.overlapping_recursion";
const RS: &str = "perf.rust.overlapping_recursion";
const PYTHON: &str = "def stairs(n: int):
    if n <= 1:
        return 1
    return stairs(n - 1) + stairs(n - 2)
";
const RUST: &str = "fn stairs(n: u32) -> u32 {
    if n <= 1 { return 1; }
    stairs(n - 1) + stairs(n - 2)
}
";

fn review(path: &str, code: &str, cfg: &Config) -> Vec<Diag> {
    let mut ds = run_rules_on_bytes(code.as_bytes(), Path::new(path), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| matches!(d.id.as_str(), PY | RS))
        .collect::<Vec<_>>();
    ds.sort_by_key(|d| (d.line, d.col));
    ds
}

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn names(path: &str, code: &str) -> Vec<String> {
    review(path, code, &full())
        .iter()
        .map(|d| {
            d.evidence
                .as_ref()
                .unwrap()
                .performance
                .as_ref()
                .unwrap()
                .function
                .clone()
        })
        .collect()
}

#[test]
fn paired_paths_reach_the_same_input_and_obey_review_settings() {
    for (path, src, id) in [("steps.py", PYTHON, PY), ("steps.rs", RUST, RS)] {
        let mut cfg = full();
        for mode in [AnalysisMode::Cfg, AnalysisMode::Taint, AnalysisMode::Full] {
            cfg.scanner.mode = mode;
            let hits = review(path, src, &cfg);
            assert_eq!(hits.len(), 1, "{path} {mode:?}");
            let d = &hits[0];
            assert_eq!(d.id, id);
            let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
            assert_eq!(w.function, "stairs");
            assert!(w.work_bound.is_none() && w.iteration_bound.is_none() && w.trace.is_empty());
            assert_eq!(w.operation_span.line as usize, d.line);
            assert_eq!(w.operation_span.col as usize, d.col);
            let r = w.recursion.as_ref().unwrap();
            assert_eq!(r.parameters, ["n"]);
            assert_eq!(r.shared_arguments, ["n - 3"]);
            assert_eq!(r.paths, [vec![0, 1], vec![1, 0]]);
            assert_eq!(r.branches.len(), 2);
            for (i, b) in r.branches.iter().enumerate() {
                assert_eq!(b.decrements, [(i + 1) as u32]);
                assert_eq!(
                    &src[b.span.start as usize..b.span.end as usize],
                    format!("stairs(n - {})", i + 1)
                );
            }
        }
        cfg.scanner.mode = AnalysisMode::Ast;
        assert!(review(path, src, &cfg).is_empty());
        cfg.scanner.mode = AnalysisMode::Full;
        cfg.analysis.disabled_rules.push(id.to_owned());
        assert!(review(path, src, &cfg).is_empty());
        for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
            let mut cfg = Config::default();
            cfg.advisory.database = true;
            cfg.advisory.performance = mode;
            assert!(review(path, src, &cfg).is_empty());
        }
    }
}

#[test]
fn multidimensional_and_immediate_overlaps_have_distinct_paths() {
    let src = r#"def paths(x: int, y: int):
    if x == 0 or y == 0: return 1
    return paths(x-1,y) + paths(x,y-1)

def duplicate(n):
    if n < 1: return 1
    a = duplicate(n - 1)
    b = duplicate(n - 1)
    return a + b

def choose(n,k):
    if k == n or k == 0: return 1
    return choose(n-1,k-1) + choose(n-1,k)
"#;
    let hits = review("series.py", src, &full());
    assert_eq!(hits.len(), 3, "{hits:?}");
    for (d, expected) in hits.iter().zip([
        vec!["x - 1", "y - 1"],
        vec!["n - 1"],
        vec!["n - 2", "k - 1"],
    ]) {
        let r = d
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_ref()
            .unwrap()
            .recursion
            .as_ref()
            .unwrap();
        assert_eq!(r.shared_arguments, expected);
        assert_ne!(r.paths[0][0], r.paths[1][0]);
        for path in &r.paths {
            assert_eq!(path.len(), if expected == ["n - 1"] { 1 } else { 2 });
            for (i, p) in r.parameters.iter().enumerate() {
                let step: u32 = path.iter().map(|&j| r.branches[j].decrements[i]).sum();
                assert_eq!(expected[i], format!("{p} - {step}"));
            }
        }
    }
}

#[test]
fn matching_base_cases_and_eager_return_forms() {
    let py = r#"def conditional(n):
    return n if n < 2 else conditional(n-1) + conditional(n-2)
def reverse(n):
    if n > 1:
        return reverse(n-1) + reverse(n-2)
    else:
        return n
def split(n):
    if n==0: return 0
    if n==1: return 1
    return split(n-1) + split(n-2)
def triple(n):
    "Count walks with jumps up to three."
    if 3 > n: return 1
    return triple(n-1) + triple(n-2) + triple(n-3)
"#;
    assert_eq!(
        names("series.py", py),
        ["conditional", "reverse", "split", "triple"]
    );
    let rs = r#"fn expression(n:u32)->u32 { if n<=1 { n } else { expression(n-1)+expression(n-2) } }
fn matching(n:u32)->u32 { match n {0|1=>n, _=>matching(n-1)+matching(n-2)} }
fn separate(n:u32)->u32 { match n {0=>0, 1=>1, _=>separate(n-1)+separate(n-2)} }
fn guarded(n:u32)->u32 { if n>1 { guarded(n-1)+guarded(n-2) } else { n } }
"#;
    assert_eq!(
        names("series.rs", rs),
        ["expression", "matching", "separate", "guarded"]
    );
}

#[test]
fn skip_deferred_cached_ambiguous_and_disjoint_or_bounded_paths() {
    let py = r#"from functools import lru_cache
@lru_cache(maxsize=64)
def cached(n):
    if n < 2: return n
    return cached(n-1) + cached(n-2)
def guarded(n):
    if n in memo: return memo[n]
    if n < 2: return n
    return guarded(n-1)+guarded(n-2)
def deferred(n):
    if n < 2: return n
    return lambda: deferred(n-1)+deferred(n-2)
async def lazy(n):
    if n < 2: return n
    return lazy(n-1)+lazy(n-2)
def capped(n):
    if n > 6: return 0
    if n < 2: return 1
    return capped(n-1)+capped(n-2)
def alternate(n):
    if n < 2: return 1
    return alternate(n-1) if n % 2 else alternate(n-2)
def left(n):
    if n < 2: return 1
    return left(n-1) or left(n-2)
def shadow(n,shadow):
    if n < 2: return 1
    return shadow(n-1,shadow)+shadow(n-2,shadow)
def rebound(n):
    if n < 2: return 1
    return rebound(n-1)+rebound(n-2)
rebound = lru_cache()(rebound)
def nonstandard(n: float):
    if n < 2: return n
    return nonstandard(n-1) + nonstandard(n-2)
def no_stop(n):
    return no_stop(n-1) + no_stop(n-2)
def tree(n,i):
    if n < 2: return i
    return tree(n-1,2*i) + tree(n-1,2*i+1)
def mutated(n):
    if n < 2: return n
    first = mutated(n-1)
    n += 1
    return first + mutated(n-2)
"#;
    assert!(
        names("cases.py", py).is_empty(),
        "{:?}",
        names("cases.py", py)
    );
    let rs = r#"#[cached]
// keep the cache annotation across comments
fn cached(n:u32)->u32 { if n < 2 {return n;} cached(n-1)+cached(n-2) }
fn tree(n:u64,i:u64)->u64 {if n==0{return i;}tree(n-1,2*i)+tree(n-1,2*i+1)}
fn effects(n:u32)->u32 {if n<2{return n;} println!("{n}"); effects(n-1)+effects(n-2)}
fn capped(n:u32)->u32 {if n>5{return n;}if n<2{return 1;} capped(n-1)+capped(n-2)}
fn other(n:u32)->u32 {if n<2{return n;} other(n-1)+other_mod::other(n-2)}
fn tiny(n:u8)->u8 { if n < 32 {return n;} tiny(n-31) + tiny(n-32) }
fn gap(n:u32)->u32 { if n == 0 {return 0;} gap(n-1)+gap(n-2) }
fn halves(n:u32)->u32 {if n<=1{return n;} halves(n/2)+halves(n-n/2)}
"#;
    assert!(
        names("cases.rs", rs).is_empty(),
        "{:?}",
        names("cases.rs", rs)
    );
}

#[test]
fn scalar_case_patterns_and_literal_membership_are_not_cache_lookups() {
    let py = r#"def one(n: int):
    if n in (0,1): return n
    return one(n-1)+one(n-2)
def two(n):
    match n:
        case 0 | 1: return n
        case _: return two(n-1)+two(n-2)
def three(n):
    if n==0: return 0
    elif n==1: return 1
    else: return three(n-1)+three(n-2)
def four(n):
    if n in [0,1]: return n
    return four(n-1)+four(n-2)
def hit(n):
    if n in existing: return existing[n]
    if n < 2: return n
    return hit(n-1)+hit(n-2)
def conditional(n):
    match n:
        case 0 | 1: return n
        case _ if n < 4: return conditional(n-1)+conditional(n-2)
        case _: return n
"#;
    assert_eq!(names("cases.py", py), ["one", "two", "three", "four"]);
    let rs = r#"fn cases(n:u32)->u32 {match n {0..=1=>1,_=>cases(n-1)+cases(n-2)}}
fn nested(n:u32)->u32 {if n==0 {0} else if n==1 {1} else {nested(n-1)+nested(n-2)}}
fn rebound(n:u32)->u32 {if n<2 {return n;} let r#n=2; rebound(n-1)+rebound(n-2)}
fn guard(n:u32)->u32 {match n {0|1=>n, _ if n<6=>guard(n-1)+guard(n-2), _=>0}}
"#;
    assert_eq!(names("cases.rs", rs), ["cases", "nested"]);
}

#[test]
fn shadowed_types_and_conflicting_names_are_unknown() {
    for (path, src) in [
        ("local.py", format!("class int: pass\n{PYTHON}")),
        ("local.rs", format!("struct u32;\n{RUST}")),
        ("local.py", format!("{PYTHON}\ndef stairs(n): return n\n")),
        ("local.py", format!("from functions import *\n{PYTHON}")),
        ("local.rs", format!("#[cfg(any())]\n{RUST}")),
    ] {
        assert!(names(path, &src).is_empty(), "{src}");
    }
}

#[cfg(unix)]
#[test]
fn indexed_evidence_sarif_identity_and_inline_suppression() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use serde_json::Value;
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let root = home.join("app");
    fs::create_dir(&root).unwrap();
    let file = root.join("stairs.py");
    fs::write(&file, PYTHON).unwrap();
    let scan = |format: &str, index: &str, flags: &[&str], status: i32| -> Value {
        let result = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--quiet",
                "--all",
                "--no-verify",
                "--format",
                format,
                "--index",
                index,
            ])
            .args(flags)
            .arg(&root)
            .assert()
            .code(status);
        serde_json::from_slice(&result.get_output().stdout).unwrap()
    };
    let full = &["--performance"][..];
    for mode in [
        &[][..],
        &["--no-performance"],
        &["--database"],
        &["--performance", "--mode", "ast"],
        &["--performance", "--severity", "MEDIUM"],
    ] {
        let report = scan("json", "auto", mode, 0);
        assert_eq!(report["findings"].as_array().unwrap().len(), 0, "{report}");
        assert!(report.get("performance_advisories").is_none());
    }
    let initial = scan("json", "off", full, 0);
    assert_eq!(initial, scan("json", "rebuild", full, 0));
    assert_eq!(initial, scan("json", "auto", full, 0));
    let d = &initial["findings"][0];
    assert_eq!(d["id"], PY);
    let work = &d["evidence"]["performance"];
    assert!(work.get("loop_span").is_none() && work.get("work_bound").is_none());
    let sarif = scan("sarif", "auto", &["--performance", "--fail-on", "LOW"], 1);
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["properties"]["performance"], *work);
    assert!(result.get("codeFlows").is_none());
    let related = result["relatedLocations"].as_array().unwrap();
    assert_eq!(related.len(), 1);
    let secondary = &related[0]["physicalLocation"]["region"];
    assert_eq!(
        secondary["startColumn"],
        work["recursion"]["branches"][1]["span"]["col"]
    );
    assert_eq!(secondary["startLine"], 4);
    assert_ne!(secondary["startColumn"], d["col"]);
    fs::write(&file, format!("def other(): return 0\n{PYTHON}")).unwrap();
    let shifted = scan("json", "auto", full, 0);
    assert_eq!(shifted["findings"][0]["finding_id"], d["finding_id"]);
    assert_eq!(shifted["findings"][0]["line"], 5);
    fs::write(&file, PYTHON.replace("n - 2", "n - 1")).unwrap();
    let edited = scan("json", "auto", full, 0);
    assert_ne!(edited["findings"][0]["finding_id"], d["finding_id"]);
    assert_eq!(edited, scan("json", "off", full, 0));
    assert_eq!(
        edited["findings"][0]["evidence"]["performance"]["recursion"]["shared_arguments"][0],
        "n - 1"
    );
    fs::write(&file, format!("{}  # nyx:ignore {PY}\n", PYTHON.trim_end())).unwrap();
    assert_eq!(
        scan("json", "auto", full, 0)["findings"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let suppressed = scan("json", "auto", &["--performance", "--show-suppressed"], 0);
    assert_eq!(suppressed["findings"][0]["suppressed"], true);
    fs::write(&file, PYTHON.replace(" + stairs(n - 2)", "")).unwrap();
    let fixed = scan("json", "auto", full, 0);
    assert_eq!(fixed, scan("json", "off", full, 0));
    assert_eq!(fixed["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn match_subject_and_pattern_shape_and_raw_identifier_shadowing_matter() {
    let py = r#"import functools
def wrapped(n):
    if n <= 1: return n
    return wrapped(n-1)+wrapped(n-2)
(wrapped := functools.cache(wrapped))
def single(n):
    match n,:
        case 0 | 1: return n
        case _: return single(n-1)+single(n-2)
def pair(n,m):
    match n,m:
        case 0 | 1: return n
        case _: return pair(n-1,m)+pair(n-2,m)
def signs(n):
    match n:
        case -1 | 2: return n
        case _: return signs(n-1)+signs(n-2)
"#;
    assert!(names("traps.py", py).is_empty());
    let rs = r#"fn cfg_arm(n:u32)->u32 {
    match n { #[cfg(any())] 0|1=>n, _=>cfg_arm(n-1)+cfg_arm(n-2) }
}
fn raw(r#n:u32)->u32 {
    if r#n<2 {return r#n;}
    let n=2;
    raw(r#n-1)+raw(r#n-2)
}
fn good(r#n:u32)->u32 {
    if r#n<2 {return r#n;}
    good(r#n-1)+good(r#n-2)
}
"#;
    assert_eq!(names("raw.rs", rs), ["good"]);
}

#[test]
fn nested_module_assignments_can_memoize_a_recursive_function() {
    let source = format!("from functools import cache\n{PYTHON}");
    for replacement in [
        "callbacks = [(stairs := cache(stairs))]",
        "callbacks = [(stairs := cache(stairs)) for _ in [0]]",
        "register(stairs := cache(stairs))",
        "match cache(stairs):\n    case stairs: pass",
        "match [cache(stairs)]:\n    case [_ as stairs]: pass",
        "def wrap():\n    global stairs\n    stairs = cache(stairs)\nwrap()",
    ] {
        let code = format!("{source}{replacement}\n");
        assert!(names("steps.py", &code).is_empty(), "{code}");
    }
    // A lambda's local assignment does not replace the module binding.
    let code = format!("{source}callbacks = [lambda: (stairs := 0)]\n");
    assert_eq!(names("steps.py", &code), ["stairs"]);
    let code = format!("{source}match value:\n    case data.stairs: pass\n");
    assert_eq!(names("steps.py", &code), ["stairs"]);
}
