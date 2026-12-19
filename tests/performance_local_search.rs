//! Paired regressions for repeated work, lookup semantics and cost evidence.
use nyx_scanner::ast::{extract_all_summaries_from_bytes, run_rules_on_bytes};
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::performance::PerformanceEvidence;
use nyx_scanner::summary::{GlobalSummaries, merge_summaries};
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn scan(path: &str, source: &str, global: Option<&GlobalSummaries>) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(source.as_bytes(), Path::new(path), &full(), global, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".repeated_linear_search"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

fn work(d: &Diag) -> &PerformanceEvidence {
    d.evidence.as_ref().unwrap().performance.as_deref().unwrap()
}

const ORDERS: &str = "def missing(orders: list[int], customers: list[int]):
    return [order for order in orders if order not in customers]
";

#[test]
fn membership_has_two_independent_inputs_and_disappears_with_an_index() {
    for (path, before, after) in [
        (
            "app.py",
            ORDERS,
            "def missing(orders: list[int], customers: list[int]):
    known = set(customers)
    return [order for order in orders if order not in known]
",
        ),
        (
            "orders.rs",
            "fn missing(orders: &[u32], customers: &[u32]) -> usize {
    let mut missing = 0;
    for order in orders {
        if !customers.contains(order) { missing += 1; }
    }
    missing
}",
            "fn missing(orders: &[u32], customers: &[u32]) -> usize {
    let known: std::collections::HashSet<_> = customers.iter().collect();
    let mut missing = 0;
    for order in orders {
        if !known.contains(order) { missing += 1; }
    }
    missing
}",
        ),
    ] {
        let hits = scan(path, before, None);
        assert_eq!(hits.len(), 1, "{path}: {hits:?}");
        let evidence = work(&hits[0]);
        assert_eq!(evidence.function, "missing");
        assert_eq!(
            evidence.work_bound.as_deref(),
            Some("len(orders) × len(customers)")
        );
        assert!(scan(path, after, None).is_empty(), "{path}");
    }
}

#[test]
fn python_search_distinguishes_first_match_count_and_membership() {
    let hits = scan(
        "lookup.py",
        "from typing import List
def scores(rows: list[int], keys: List[int]):
    for row in rows:
        if row:
            slot = keys.index(row)
        count = keys.count(row)
        seen = row in keys
",
        None,
    );
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [5, 6, 7],
        "{hits:?}"
    );
    assert!(work(&hits[0]).conditional);
    assert!(work(&hits[0]).suggestion.contains("exception"));
    assert!(work(&hits[1]).suggestion.contains("frequency"));
    assert!(work(&hits[2]).suggestion.contains("set"));

    let output = scan(
        "lookup.py",
        "def matches(rows: list[int], keys: list[int]):
    return [row in keys for row in rows]
",
        None,
    );
    assert_eq!(output.len(), 1);
}

#[test]
fn rust_iterator_search_requires_a_direct_equality_probe() {
    let hits = scan(
        "lookup.rs",
        "fn lookup(rows: &[u32], keys: Vec<u32>) {
    for row in rows {
        let seen = keys.iter().any(|k| k == row);
        let pos = keys.iter().position(|k| *k == *row);
        let found = keys.iter().find(|k| *k == row);
        let other = keys.iter().any(|k| k > row);
    }
}",
        None,
    );
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [3, 4, 5],
        "{hits:?}"
    );
    assert!(work(&hits[1]).suggestion.contains("first match"));
    assert!(work(&hits[2]).suggestion.contains("borrowing"));
}

#[test]
fn changing_aliased_or_cached_inputs_and_opaque_effects_are_skipped() {
    for body in [
        "seen = key in keys\n        alias.append(key)",
        "seen = key in keys\n        keys = [key]",
        "seen = key in keys\n        other.append(key)",
        "seen = key in keys\n        update(alias)",
        "seen = key in keys\n        yield seen",
        "seen = key in keys\n        break",
        "return key in keys",
        "if key not in cache:\n            cache[key] = key in keys",
        "if key in cache:\n            continue\n        cache[key] = key in keys",
        "if not cached:\n            cached = keys.index(key)",
        "if key in cache:\n            return key in keys",
    ] {
        let source = format!(
            "def lookup(rows: list[int], keys: list[int], other: list[int], cache: dict):
    cached = None
    alias = keys
    for key in rows:
        {body}
"
        );
        let hits = scan("lookup.py", &source, None);
        assert!(hits.is_empty(), "{body}: {hits:?}");
    }
}

#[test]
fn avoid_inferences_from_names_or_nesting_alone() {
    for ty in [
        "set[int]",
        "dict[int, int]",
        "list[Custom]",
        "Collection",
        "tuple[int, int]",
    ] {
        let source = ORDERS.replace("customers: list[int]", &format!("customers: {ty}"));
        assert!(scan("lookup.py", &source, None).is_empty(), "{ty}");
    }
    for prefix in [
        "class list: pass\n",
        "from x import list\n",
        "int = UserValue\n",
    ] {
        assert!(
            scan("lookup.py", &format!("{prefix}{ORDERS}"), None).is_empty(),
            "{prefix}"
        );
    }
    for (prefix, ty) in [
        ("", "&[u32; 3]"),
        ("", "&[Custom]"),
        ("", "&HashSet<u32>"),
        ("struct Vec<T>(T);", "Vec<u32>"),
        ("", "&Index"),
    ] {
        let code = format!(
            "{prefix}
fn count(rows: &[u32], values: {ty}) {{
    for row in rows {{ values.contains(row); }}
}}"
        );
        assert!(scan("lookup.rs", &code, None).is_empty(), "{ty}");
    }
}

#[test]
fn small_trip_counts_and_unbounded_loops_are_distinct() {
    for n in [0, 1, 8, 100] {
        for (path, source) in [
            (
                "lookup.py",
                format!(
                    "def lookup(keys: list[int]):
    for key in range({n}):
        seen = key in keys
"
                ),
            ),
            (
                "lookup.rs",
                format!(
                    "fn lookup(keys: &[u32]) {{
    for key in 0..{n} {{ keys.contains(&key); }}
}}"
                ),
            ),
        ] {
            let hits = scan(path, &source, None);
            assert_eq!(hits.len(), usize::from(n > 8), "{path} n={n} {hits:?}");
            if n > 8 {
                assert_eq!(
                    work(&hits[0]).work_bound.as_deref(),
                    Some("100 × len(keys)")
                );
            }
        }
    }
    let hits = scan(
        "lookup.py",
        "def lookup(keys: list[int], remaining: int):
    while remaining:
        seen = remaining in keys
        remaining -= 1
",
        None,
    );
    assert_eq!(hits.len(), 1, "{hits:?}");
    let e = work(&hits[0]);
    assert!(e.iteration_bound.is_none() && e.work_bound.is_none());
}

#[test]
fn stale_global_summaries_do_not_leak_into_same_size_edits() {
    let path = "lookup.py";
    let changed = ORDERS.replace("not in", "is not");
    assert_eq!(changed.len(), ORDERS.len());
    for (old, current, count) in [(ORDERS, changed.as_str(), 0), (changed.as_str(), ORDERS, 1)] {
        let (summaries, ..) =
            extract_all_summaries_from_bytes(old.as_bytes(), Path::new(path), &full(), None)
                .unwrap();
        assert!(summaries[0].performance.is_some());
        let global = merge_summaries(summaries, None);
        let hits = scan(path, current, Some(&global));
        assert_eq!(hits.len(), count, "{hits:?}");
    }
}

#[test]
fn equality_scans_with_an_early_exit_record_a_single_search() {
    let hits = scan(
        "orders.py",
        "def find(rows: list[int], keys: list[int]):
    for row in rows:
        hit = any(key == row for key in keys)
        first = next((key for key in keys if row == key), None)
        for key in keys:
            if key == row:
                found = key
                break
        subset = any(key > row for key in keys)
        for key in keys:
            total = key + row
",
        None,
    );
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [3, 4, 5],
        "{hits:?}"
    );
    assert!(
        hits.iter()
            .all(|d| work(d).work_bound.as_deref() == Some("len(rows) × len(keys)"))
    );
    assert!(work(&hits[1]).suggestion.contains("first match"));
    let hits = scan(
        "orders.rs",
        "fn find(rows: &[u32], keys: &[u32]) {
    for row in rows {
        let mut found = false;
        for key in keys {
            if key == row { found = true; break; }
        }
    }
}",
        None,
    );
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].line, 4);
    assert_eq!(work(&hits[0]).loop_span.line, 2);
}

#[test]
fn short_circuit_search_does_not_charge_traversal_twice() {
    use nyx_scanner::performance::{Bound, Value};
    for expr in ["row in keys", "any(key == row for key in keys)"] {
        let code = format!(
            "def lookup(rows: list[int], keys: list[int]):\n    for row in rows:\n        hit = {expr}\n"
        );
        let (summaries, ..) =
            extract_all_summaries_from_bytes(code.as_bytes(), Path::new("app.py"), &full(), None)
                .unwrap();
        let facts = summaries[0].performance.as_deref().unwrap();
        let work = facts.cost.cpu.evaluate(&|term| match term {
            Bound::Length(Value::Param(0)) => Some(4),
            Bound::Length(Value::Param(1)) => Some(9),
            _ => None,
        });
        assert_eq!(work, Some(4 + 4 * 9), "{expr} {facts:?}");
    }
}

#[test]
fn triage_follows_the_function_but_changes_when_the_probe_changes() {
    let path = "app.py";
    let original = scan(path, ORDERS, None);
    let shifted = scan(path, &format!("def unrelated(): pass\n\n{ORDERS}"), None);
    let edited = scan(path, &ORDERS.replace("order not in", "order in"), None);
    let key = &original[0].finding_id;
    assert!(key.starts_with("perf-"));
    assert_eq!(key, &shifted[0].finding_id);
    assert_ne!(key, &edited[0].finding_id);
}

#[test]
fn custom_key_equality_and_properties_in_scan_predicates_may_have_effects() {
    for code in [
        "def check(rows: list[SpecialProbe], numbers: list[int]):
    return [row in numbers for row in rows]
",
        "def check(rows: list[int], numbers: list[int], key: SpecialProbe):
    return [key in numbers for row in rows]
",
        "def check(rows: list[Order], numbers: list[int]):
    return [any(key == row.property for key in numbers) for row in rows]
",
        "def check(rows: list[int], strings: list[str]):
    return [f'{row}' in strings for row in rows]
",
    ] {
        assert!(scan("lookup.py", code, None).is_empty(), "{code}");
    }
}

#[test]
fn fixed_probes_need_only_one_result_and_methods_keep_their_container() {
    for (path, source, name) in [
        (
            "lookup.py",
            "class Worker:
    def process(self, orders: list[int], customers: list[int]):
        return [42 in customers for order in orders]
",
            "Worker.process",
        ),
        (
            "lib.rs",
            "struct Worker;
impl Worker {
    fn process(&self, orders: &[i32], customers: &[i32]) {
        for order in orders {
            let hit = customers.contains(&42);
        }
    }
}",
            "Worker::process",
        ),
    ] {
        let hits = scan(path, source, None);
        assert_eq!(hits.len(), 1, "{hits:?}");
        let e = work(&hits[0]);
        assert_eq!(e.function, name);
        assert!(e.suggestion.contains("first use") && !e.suggestion.contains("set"));
        assert_eq!(
            e.work_bound.as_deref(),
            Some("len(orders) × len(customers)")
        );
    }
}
