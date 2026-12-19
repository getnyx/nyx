//! Invariant work needs evidence for both the callee and the input.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

fn computations(path: &str, source: &str) -> Vec<Diag> {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    let id = if path.ends_with(".py") {
        "perf.python.invariant_computation"
    } else {
        "perf.rust.invariant_computation"
    };
    let mut hits = run_rules_on_bytes(source.as_bytes(), Path::new(path), &cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == id)
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn python_reductions_keep_their_own_input_and_call_site() {
    let hits = computations(
        "app.py",
        "def scores(rows: list[int], weights: list[int]):
    return [row * sum(weights) for row in rows]

def bounds(rows: list[int], values: tuple[float, ...]):
    for row in rows:
        low = min(values)
        high = max(values)
",
    );
    let sites: Vec<_> = hits.iter().map(|d| (d.line, d.col)).collect();
    assert_eq!(sites, [(2, 19), (6, 15), (7, 16)], "{hits:#?}");
    assert!(
        hits[0]
            .message
            .as_deref()
            .unwrap()
            .contains("sum of `weights`")
    );
}

#[test]
fn python_requires_a_resolved_numeric_sequence() {
    let hits = computations(
        "app.py",
        "import typing
from typing import List
from custom import Tuple

def stats(rows: list[int], a: List[int], b: typing.Tuple[float, ...], c: Tuple[int, ...], d: list):
    for row in rows:
        total = sum(a)
        high = max(b)
        low = min(c)
        unknown = sum(d)
",
    );
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [7, 8],
        "{hits:#?}"
    );
}

#[test]
fn python_skips_fixed_cached_deferred_and_empty_cases() {
    let hits = computations(
        "app.py",
        "def scores(rows: list[int], weights: list[int]):
    if not rows:
        return []
    scale = sum(weights)
    return [row * scale for row in rows]

def bounds(rows: list[int], values: tuple[float, ...]):
    low = None
    for row in rows:
        if low is None:
            low = min(values)
        result = row - low

def skipped(rows: list[int], values: list[int]):
    for row in range(0):
        high = max(values)
    return (row * sum(values) for row in rows)
",
    );
    assert!(hits.is_empty(), "{hits:#?}");
}

#[test]
fn python_rejects_mutation_rebinding_and_unknown_effects() {
    for body in [
        "alias.append(row)",
        "weights[0] = row",
        "weights = [row]",
        "refresh(alias)",
    ] {
        let code = format!(
            "def scores(rows: list[int], weights: list[int]):
    alias = weights
    for row in rows:
        score = sum(weights)
        {body}
"
        );
        let hits = computations("app.py", &code);
        assert!(hits.is_empty(), "{body} {hits:#?}");
    }
}

#[test]
fn python_rejects_custom_elements_shadowing_and_variable_arguments() {
    let hits = computations(
        "app.py",
        "def shadow(rows: list[int], values: list[int], sum):
    for row in rows:
        result = sum(values)

def compare(rows: list[int], values: list[Score]):
    for row in rows:
        result = max(values)

def variable(rows: list[int], values: list[int], key):
    for row in rows:
        offset = sum(values, row)
        maximum = max(values, key=key)
        subset = min(item for item in values if item > row)

def once(rows: list[int], values: list[int]):
    for row in rows:
        return sum(values)
",
    );
    assert!(hits.is_empty(), "{hits:#?}");
}

#[test]
fn rust_recognizes_fresh_shared_iterators_on_numeric_data() {
    let hits = computations(
        "lib.rs",
        "fn scores(rows: &[i32], weights: &[i32]) {
    for row in rows {
        let total = weights.iter().sum::<i32>();
        let low = weights.iter().min();
        let high = weights.iter().copied().max();
    }
}
fn product(rows: &[i32], factors: Vec<f64>) {
    for row in rows {
        let result: f64 = factors.iter().copied().product();
    }
}",
    );
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [3, 4, 5, 10],
        "{hits:#?}"
    );
}

#[test]
fn rust_skips_fixed_cached_deferred_and_empty_cases() {
    let hits = computations(
        "lib.rs",
        r#"fn scores(rows: &[i32], weights: &[i32]) {
    if rows.is_empty() { return; }
    let total = weights.iter().sum::<i32>();
    for row in rows {
        let score = row * total;
    }
}
fn patterns(rows: &[&str]) {
    if rows.is_empty() { return; }
    let pattern = regex::Regex::new("first").unwrap();
    let mut other = None;
    for row in rows {
        if other.is_none() {
            other = Some(regex::Regex::new("second").unwrap());
        }
        let matched = pattern.is_match(row);
    }
}
fn skipped(rows: &[i32], weights: &[i32]) {
    for row in 0..0 {
        let score = row * weights.iter().sum::<i32>();
    }
    let later = rows.iter().map(|row| row * weights.iter().sum::<i32>());
}"#,
    );
    assert!(hits.is_empty(), "{hits:#?}");
}

#[test]
fn rust_rejects_custom_folds_mutations_and_dependent_adapters() {
    let hits = computations(
        "lib.rs",
        "fn custom(rows: &[u32], values: &[u32], scores: &[Score]) {
    for row in rows {
        let total = values.iter().sum::<MySum>();
        let low = scores.iter().min();
        let filtered = values.iter().filter(|x| *x > row).max();
        let transformed = values.iter().map(|x| x + row).sum::<u32>();
    }
}
fn change(rows: &[u32], mut values: Vec<u32>) {
    for row in rows {
        let total = values.iter().sum::<u32>();
        values.push(*row);
    }
}",
    );
    assert!(hits.is_empty(), "{hits:#?}");
}

#[test]
fn rust_regex_requires_a_literal_and_a_resolved_constructor() {
    let hits = computations(
        "lib.rs",
        r#"use regex::Regex;
fn matches(rows: &[&str]) {
    for row in rows {
        let pattern = Regex::new(r"private_pattern").unwrap();
        let other = regex::Regex::new("second");
        let variable = Regex::new(row);
        let custom = other::Regex::new("fixed");
    }
}"#,
    );
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [4, 5],
        "{hits:#?}"
    );
    assert!(
        !hits[0]
            .message
            .as_deref()
            .unwrap()
            .contains("private_pattern")
    );
    // A known call count says nothing about the cost of compiling a pattern.
    let evidence = hits[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert_eq!(evidence.iteration_bound.as_deref(), Some("len(rows)"));
    assert_eq!(evidence.work_bound, None);
    for prefix in [
        "struct Regex;",
        "use other::Regex;",
        "mod regex {} use regex::Regex;",
    ] {
        let code = format!(
            r#"{prefix}
fn matches(rows: &[&str]) {{
    for row in rows {{
        let pattern = Regex::new("fixed");
    }}
}}"#
        );
        let hits = computations("lib.rs", &code);
        assert!(hits.is_empty(), "{prefix} {hits:#?}");
    }
}

#[test]
fn no_invariance_after_conditional_rebinding_or_an_untyped_write() {
    for code in [
        "def f(rows: list[list[int]], weights: list[int]):
    for row in rows:
        if (weights := row):
            total = sum(weights)
",
        "def f(rows: list[int], weights: list[int], other):
    for row in rows:
        total = sum(weights)
        other.append(row)
",
        "def f(sum):
    def g(rows: list[int], weights: list[int]):
        for row in rows:
            total = sum(weights)
",
    ] {
        let hits = computations("f.py", code);
        assert!(hits.is_empty(), "{hits:?}");
    }
}

#[test]
fn typed_and_non_decimal_iterator_limits_still_bound_repetition() {
    for n in ["1usize", "1_usize", "0x1usize", "0b1"] {
        let code = format!(
            "fn f(rows: &[u8], data: &[i32]) {{
    for row in rows.iter().take({n}) {{
        let n = data.iter().sum::<i32>();
    }}
}}"
        );
        let hits = computations("lib.rs", &code);
        assert!(hits.is_empty(), "{n} {hits:?}");
    }
}
