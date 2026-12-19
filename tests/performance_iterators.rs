//! Verify consumption, callback multiplicity and loop ownership independently.
use nyx_scanner::ast::extract_all_summaries_from_bytes;
use nyx_scanner::performance::{Bound, Count, FunctionFacts, LoopKind, OperationKind as Op, Value};
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

fn facts(path: &str, source: &str) -> std::sync::Arc<FunctionFacts> {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    extract_all_summaries_from_bytes(source.as_bytes(), Path::new(path), &cfg, None)
        .unwrap()
        .0
        .into_iter()
        .find(|summary| summary.name == "work")
        .unwrap()
        .performance
        .expect("work should contain modeled operations")
}

fn at(count: &Count, sizes: &[u64]) -> Option<u64> {
    count.evaluate(&|bound| match bound {
        Bound::Length(Value::Param(i)) => sizes.get(i as usize).copied(),
        _ => None,
    })
}

#[test]
fn generator_setup_runs_once_even_if_its_body_is_deferred() {
    let f = facts(
        "app.py",
        "def work(rows: list, data: list):
    delayed = (data.count(x) for x in rows.copy())
    return sum(data.count(x) for x in rows.copy())
",
    );
    assert_eq!(f.loops.len(), 1, "{f:#?}");
    let copies: Vec<_> = f
        .operations
        .iter()
        .filter(|op| op.kind == Op::Copy)
        .collect();
    assert_eq!(copies.len(), 2);
    assert!(copies.iter().all(|op| op.enclosing_loop.is_none()));
    assert_eq!(at(&f.cost.allocation, &[5, 8]), Some(10));
    let scans: Vec<_> = f
        .operations
        .iter()
        .filter(|op| op.kind == Op::LinearScan)
        .collect();
    assert_eq!(scans.len(), 1);
    assert_eq!(scans[0].span.line, 3);
    assert_eq!(scans[0].enclosing_loop, Some(0));
}

#[test]
fn reducers_consume_inline_adapters_once_per_input() {
    let f = facts(
        "app.py",
        "def work(rows: list, data: list):
    later = map(lambda x: data.count(x), rows)
    return sum(map(lambda x: data.count(x), rows))
",
    );
    assert_eq!(f.loops.len(), 1, "{f:#?}");
    assert_eq!(f.loops[0].kind, LoopKind::Iterator);
    let scan = f
        .operations
        .iter()
        .find(|op| op.subject == Value::Param(1))
        .unwrap();
    assert_eq!(scan.arguments, [Value::Item(0)]);
    assert_eq!(scan.enclosing_loop, Some(0));
    assert_eq!(scan.span.line, 3);
    assert_eq!(at(&f.cost.cpu, &[3, 7]), Some(24));
    assert_eq!(at(&f.cost.cpu, &[0, 7]), Some(0));
}

#[test]
fn next_checks_many_candidates_but_produces_at_most_one_item() {
    let f = facts(
        "app.py",
        "def work(rows: list, keys: list, data: list):
    return next((data.count(x) for x in rows if x in keys), None)
",
    );
    assert_eq!(f.loops[0].bound, Bound::Length(Value::Param(0)));
    assert!(f.loops[0].early_exit);
    let result = f
        .operations
        .iter()
        .find(|op| op.subject == Value::Param(2))
        .unwrap();
    assert_eq!(result.enclosing_loop, Some(0));
    assert_eq!(result.repeated_by, None);
    assert_eq!(at(&f.cost.cpu, &[4, 3, 8]), Some(4 * (1 + 3) + 8));
    let f = facts(
        "app.py",
        "def work(rows: list, data: list):
    return next((data.count(x) for x in rows), None)
",
    );
    assert_eq!(f.loops[0].bound, Bound::Fixed(1));
    assert!(f.loops[0].early_exit);
    assert_eq!(at(&f.cost.cpu, &[9, 4]), Some(5));
}

#[test]
fn no_callback_work_on_known_empty_iterators() {
    for f in [
        facts(
            "app.py",
            "def work(data: list):\n    return sum(map(lambda x: data.count(x), range(0)))\n",
        ),
        facts(
            "lib.rs",
            "fn work(data: &[u8]) {
            data.iter().filter(|x| data.contains(*x)).take(0).any(|x| data.contains(x));
        }",
        ),
    ] {
        assert_eq!(f.loops[0].bound, Bound::Fixed(0), "{f:#?}");
        assert!(f.operations.iter().all(|op| op.enclosing_loop.is_none()));
        assert_eq!(at(&f.cost.cpu, &[7]), Some(0));
    }
}

#[test]
fn take_only_caps_work_downstream_of_a_filter() {
    let f = facts(
        "lib.rs",
        "fn work(rows: &[u8], data: &[u8], other: &[u8]) {
        rows.iter().filter(|x| data.contains(*x)).take(1).for_each(|x| { other.contains(x); });
    }",
    );
    for (param, bound) in [(1, Bound::Length(Value::Param(0))), (2, Bound::Fixed(1))] {
        let op = f
            .operations
            .iter()
            .find(|op| op.subject == Value::Param(param))
            .unwrap_or_else(|| panic!("missing input {param} in {f:#?}"));
        let nest: Vec<_> = f.loop_nest(op).map(|lp| lp.bound).collect();
        assert_eq!(nest, [bound], "{f:#?}");
    }
    assert!(
        f.operations
            .iter()
            .any(|op| op.subject == Value::Param(2) && op.conditional)
    );
    assert_eq!(at(&f.cost.cpu, &[5, 8, 4]), Some(5 * (8 + 1) + 4 + 1));
}

#[test]
fn rust_range_callbacks_and_short_circuiting_keep_their_bounds() {
    let f = facts(
        "lib.rs",
        "fn work(data: &[u8]) {
        (0..4).map(|x| data.contains(&x)).any(|x| x);
    }",
    );
    assert_eq!(f.loops.len(), 1, "{f:#?}");
    assert_eq!(f.loops[0].bound, Bound::Fixed(4));
    assert!(f.loops[0].early_exit);
    assert_eq!(at(&f.cost.cpu, &[6]), Some(28));
}

#[test]
fn return_in_an_inner_closure_does_not_end_the_iteration() {
    let f = facts(
        "lib.rs",
        "fn work(rows: &[u8], data: &[u8]) {
            rows.iter().for_each(|x| {
                if *x == 0 { return; }
                data.contains(x);
                if false { data.contains(&9); }
            });
        }",
    );
    assert!(!f.loops[0].early_exit);
    let scans: Vec<_> = f
        .operations
        .iter()
        .filter(|op| op.subject == Value::Param(1))
        .collect();
    assert_eq!(scans.len(), 1, "{f:#?}");
    assert!(scans[0].conditional);
    assert_eq!(scans[0].repeated_by, Some(0));
    assert_eq!(at(&f.cost.cpu, &[4, 8]), Some(36));
}

#[test]
fn for_loop_drives_its_generator_in_parallel_with_the_loop_body() {
    let f = facts(
        "app.py",
        "def work(rows: list, data: list, keys: list):
    for item in (data.count(x) for x in rows):
        keys.count(item)
",
    );
    assert_eq!(at(&f.cost.cpu, &[4, 3, 5]), Some(4 * (1 + 3) + 4 * (1 + 5)));
    assert_eq!(f.loops.len(), 2, "{f:#?}");
    assert!(f.loops.iter().all(|lp| lp.parent.is_none()));
}

#[test]
fn mutations_in_consumed_callbacks_and_comprehensions_invalidate_alias_sizes() {
    for expr in [
        "[alias.append(x) for x in rows]",
        "list(map(lambda x: alias.append(x), rows))",
    ] {
        let f = facts(
            "app.py",
            &format!(
                "def work(rows: list, target: list):
    alias = target
    {expr}
    return target.count(0)
"
            ),
        );
        assert!(f.mutated.contains(&Value::Param(1)), "{f:#?}");
        let scan = f.operations.last().unwrap();
        assert_eq!(scan.kind, Op::LinearScan);
        assert_eq!(scan.subject, Value::Param(1));
        assert_eq!(scan.units, Bound::Unknown);
    }
}
