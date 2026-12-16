//! Structural costs describe modeled work. None means no supported bound.
use nyx_scanner::ast::extract_all_summaries_from_bytes;
use nyx_scanner::performance::{
    Bound, Collection, Count, FunctionFacts, LoopKind, OperationKind as Op, Value,
};
use nyx_scanner::utils::Config;
use std::path::Path;

fn analyze(path: &str, code: &str) -> Option<std::sync::Arc<FunctionFacts>> {
    let (summaries, ..) = extract_all_summaries_from_bytes(
        code.as_bytes(),
        Path::new(path),
        &Config::default(),
        None,
    )
    .unwrap();
    summaries
        .into_iter()
        .find(|s| s.name == "work")
        .unwrap()
        .performance
}
fn python(code: &str) -> std::sync::Arc<FunctionFacts> {
    analyze("app.py", code).expect("Python work")
}
fn rust(code: &str) -> std::sync::Arc<FunctionFacts> {
    analyze("lib.rs", code).expect("Rust work")
}
fn at(count: &Count, sizes: &[u64]) -> Option<u64> {
    count.evaluate(&|bound| match bound {
        Bound::Length(Value::Param(i)) => sizes.get(i as usize).copied(),
        _ => None,
    })
}
#[test]
fn loops_keep_input_sizes_and_argument_dependencies_independent() {
    let f = python(
        "def work(orders: list, customers: list):
    alias = customers
    for order in orders:
        alias.index(order)
",
    );
    let scan = f
        .operations
        .iter()
        .find(|o| o.kind == Op::LinearScan)
        .unwrap();
    assert_eq!(scan.subject, Value::Param(1));
    assert!(scan.dependencies.contains(&Value::Item(0)), "{scan:?}");
    assert!(scan.dependencies.contains(&Value::Param(1)));
    assert_eq!(scan.arguments, [Value::Item(0)]);
    assert_eq!(scan.units, Bound::Length(Value::Param(1)));
    assert_eq!(at(&f.cost.cpu, &[3, 4]), Some(15));
    assert_eq!(at(&f.cost.cpu, &[3, 10]), Some(33));
    assert_eq!(at(&f.cost.cpu, &[0, 10]), Some(0));
    assert_eq!(at(&f.cost.allocation, &[]), Some(0));
    assert_eq!(at(&f.cost.io, &[]), Some(0));
    assert!(serde_json::to_vec(f.as_ref()).unwrap().len() < 2048);
}

#[test]
fn sequential_and_exclusive_costs_use_addition_and_maximum() {
    let f = python(
        "def work(a: list, b: list, choose):
    a.index(0)
    if choose:
        b.index(1)
    else:
        a.index(2)
",
    );
    assert_eq!(f.operations.len(), 3, "{f:?}");
    assert!(!f.operations[0].conditional);
    assert!(f.operations[1..].iter().all(|o| o.conditional));
    assert_eq!(at(&f.cost.cpu, &[2, 9]), Some(11));
    assert_eq!(at(&f.cost.cpu, &[7, 1]), Some(14));
    assert_eq!(at(&f.cost.cpu, &[7]), None);
    assert_eq!(at(&f.cost.cpu, &[u64::MAX, 2]), None);
}

#[test]
fn fixed_empty_single_and_descending_ranges_respect_exits_and_dead_code() {
    let f = python(
        "def work(data: list):
    count = 0
    for i in range(count):
        data.index(i)
    for i in range(1):
        data.index(i)
    for i in range(8, 1, -3):
        data.index(i)
    for i in range(10):
        data.index(i)
        break
    if False:
        data.index(42)
    return 0
    data.index(43)
",
    );
    assert_eq!(
        f.loops.iter().map(|l| l.bound).collect::<Vec<_>>(),
        [0, 1, 3, 1].map(Bound::Fixed),
        "{f:#?}"
    );
    assert_eq!(
        f.operations.iter().map(|o| o.span.line).collect::<Vec<_>>(),
        [6, 8, 10]
    );
    assert!(f.loops[3].early_exit);
    assert_eq!(at(&f.cost.cpu, &[4]), Some(25));
}

#[test]
fn unknown_while_never_uses_an_exploration_limit() {
    let f = rust(
        "fn work(data: &[u8], flag: bool) {
        while flag { data.contains(&0); }
    }",
    );
    assert_eq!(f.loops[0].bound, Bound::Unknown);
    assert_eq!(f.loops[0].kind, LoopKind::While);
    assert_eq!(f.operations[0].kind, Op::LinearScan);
    assert_eq!(f.cost.cpu.evaluate(&|_| Some(1)), None);
    assert_eq!(at(&f.cost.io, &[]), Some(0));
}

#[test]
fn scalar_upper_limit_is_distinct_from_a_collection_length() {
    for f in [
        rust("fn work(n: usize, data: &[u8]) { for i in 0..n { data.contains(&0); } }"),
        python("def work(n: int, data: list):\n    for i in range(n):\n        data.index(i)\n"),
    ] {
        assert_eq!(f.loops[0].bound, Bound::Scalar(Value::Param(0)), "{f:?}");
        assert_eq!(at(&f.cost.cpu, &[7, 8]), None);
        assert_eq!(
            f.cost.cpu.evaluate(&|b| match b {
                Bound::Scalar(Value::Param(0)) => Some(7),
                Bound::Length(Value::Param(1)) => Some(8),
                _ => None,
            }),
            Some(63)
        );
    }
}

#[test]
fn mutations_follow_aliases_and_hash_lookups_are_not_linear_searches() {
    let f = python(
        "def work(rows: list, by_id: dict, seen: set):
    alias = rows
    for key in by_id:
        alias.append(key)
        if key in seen:
            by_id.get(key)
",
    );
    assert_eq!(f.mutated, [Value::Param(0)], "{f:?}");
    assert_eq!(
        f.operations
            .iter()
            .filter(|o| o.kind == Op::KeyLookup)
            .count(),
        2
    );
    assert!(!f.operations.iter().any(|o| o.kind == Op::LinearScan));
    assert_eq!(f.operations[0].collection, Collection::Sequence);
}

#[test]
fn copying_io_and_sleep_remain_separate() {
    let f = python(
        "import requests
import time

def work(rows: list, data: list):
    for row in rows:
        data.copy()
        requests.get(row)
        time.sleep(1)
",
    );
    assert_eq!(
        f.operations.iter().map(|o| o.kind).collect::<Vec<_>>(),
        [Op::Copy, Op::Io, Op::Blocking],
        "{f:?}"
    );
    assert_eq!(at(&f.cost.allocation, &[5, 8]), Some(40));
    assert_eq!(at(&f.cost.io, &[5, 8]), Some(5));
    assert!(f.operations.iter().all(|o| o.enclosing_loop == Some(0)));
}

#[test]
fn eager_comprehensions_and_consumed_generators_count_but_deferred_ones_do_not() {
    let f = python(
        "def work(rows: list, data: list):
    delayed = (data.index(x) for x in rows)
    eager = [data.index(x) for x in rows if x]
    return sum(data.index(x) for x in rows)
",
    );
    assert_eq!(f.loops.len(), 2, "{f:?}");
    assert!(f.loops.iter().all(|l| l.kind == LoopKind::Comprehension));
    let scans: Vec<_> = f
        .operations
        .iter()
        .filter(|o| o.kind == Op::LinearScan)
        .collect();
    assert_eq!(scans.len(), 2);
    assert!(scans[0].conditional);
    assert_eq!(at(&f.cost.allocation, &[7, 12]), Some(7));
}

#[test]
fn rust_adapter_callbacks_are_charged_only_when_consumed() {
    let f = rust(
        "fn work(rows: &[u8], data: &[u8]) {
        let _later = rows.iter().map(|x| data.contains(x));
        let _now = rows.iter().map(|x| data.contains(x)).count();
    }",
    );
    assert_eq!(f.loops.len(), 1, "{f:?}");
    assert_eq!(f.loops[0].kind, LoopKind::Iterator);
    assert_eq!(
        f.operations
            .iter()
            .filter(|o| o.enclosing_loop.is_some())
            .count(),
        1
    );
    assert_eq!(at(&f.cost.cpu, &[5, 6]), Some(35));
}

#[test]
fn unknown_callbacks_preserve_call_arguments_and_have_no_invented_bound() {
    let f = python(
        "def work(rows: list, action):
    for row in rows:
        action(row)
",
    );
    let op = &f.operations[0];
    assert_eq!(op.kind, Op::Callback);
    assert_eq!(op.subject, Value::Param(1));
    assert_eq!(op.arguments, [Value::Item(0)]);
    assert_eq!(at(&f.cost.cpu, &[3]), None);
    assert_eq!(at(&f.cost.io, &[3]), None);
}

#[test]
fn excessive_work_is_bounded_and_explicitly_incomplete() {
    let f = python(&format!(
        "def work(rows: list):\n{}",
        "    rows.index(1)\n".repeat(280)
    ));
    assert!(f.incomplete);
    assert!(f.operations.len() <= 256);
    assert_eq!(at(&f.cost.cpu, &[17]), None);
}

#[test]
fn early_exit_bills_the_terminating_branch_once_and_continue_can_bypass_a_break() {
    let f = python(
        "import requests
def work(rows: list):
    for row in rows:
        if row:
            requests.get(row)
            break
",
    );
    assert!(f.loops[0].early_exit);
    assert_eq!(f.operations[0].repeated_by, None);
    assert_eq!(at(&f.cost.io, &[200]), Some(1));
    let f = python(
        "import requests
def work(rows: list):
    for row in rows:
        requests.get(row)
        if row:
            continue
        break
",
    );
    assert_eq!(f.loops[0].bound, Bound::Length(Value::Param(0)), "{f:?}");
    assert_eq!(f.operations[0].repeated_by, Some(0), "{f:?}");
    assert_eq!(at(&f.cost.io, &[200]), Some(200));
}

#[test]
fn while_conditions_are_repeated_and_a_definite_continue_hides_its_tail() {
    let f = python(
        "def work(data: list):
    while data.count(0):
        data.pop()
        continue
        data.index(1)
",
    );
    assert_eq!(f.operations.len(), 2, "{f:?}");
    assert_eq!(f.operations[0].repeated_by, Some(0), "{f:?}");
    assert_eq!(at(&f.cost.cpu, &[20]), None);
}

#[test]
fn rust_shadowing_is_lexical_and_conditional_aliases_are_conservative() {
    let f = rust(
        "fn work(a: &[u8], b: &[u8]) {
        { let a=b; a.contains(&0); }
        a.contains(&1);
    }",
    );
    assert_eq!(
        f.operations.iter().map(|op| op.subject).collect::<Vec<_>>(),
        [Value::Param(1), Value::Param(0)]
    );
    let f = python(
        "def work(a: list, b: list, flag):
    alias = a if flag else b
    alias.append(1)
",
    );
    assert!(
        f.incomplete
            || f.mutated.contains(&Value::Param(0)) && f.mutated.contains(&Value::Param(1)),
        "{f:?}"
    );
}

#[test]
fn a_loop_carried_write_invalidates_the_next_size_even_if_it_follows_the_read() {
    let f = python(
        "def work(orders: list, data: list):
    alias = data
    for order in orders:
        data.copy()
        alias.append(order)
",
    );
    assert_eq!(f.operations[0].units, Bound::Unknown);
    assert_eq!(at(&f.cost.allocation, &[10, 3]), None);
    assert_eq!(at(&f.cost.io, &[10, 3]), Some(0));
}

#[test]
fn return_only_helpers_keep_parameter_alias_evidence() {
    let f = python("def work(items: list):\n    return items\n");
    assert_eq!(f.returned_aliases, [0], "{f:?}");
}

#[test]
fn same_line_calls_keep_their_original_summary_ordinals() {
    for (file, source) in [
        (
            "app.py",
            "def work(xs: list):\n    for x in xs:\n        visit(x); visit(xs)\n",
        ),
        (
            "lib.rs",
            "fn work(xs: &[u8]) { for x in xs { visit(x); visit(xs); } }",
        ),
    ] {
        let (summaries, ..) = extract_all_summaries_from_bytes(
            source.as_bytes(),
            Path::new(file),
            &Config::default(),
            None,
        )
        .unwrap();
        let s = summaries.iter().find(|s| s.name == "work").unwrap();
        let f = s.performance.as_deref().unwrap();
        let calls: Vec<_> = f.operations.iter().filter(|o| o.kind == Op::Call).collect();
        assert_eq!(calls.len(), 2);
        for op in &calls {
            let site = s
                .callees
                .iter()
                .find(|c| c.span == Some((op.span.line, op.span.col)))
                .unwrap_or_else(|| panic!("{file} {op:?} {:?}", s.callees));
            assert_eq!(op.ordinal, Some(site.ordinal));
            assert_eq!(op.repeated_by, Some(0));
        }
        assert_ne!(calls[0].ordinal, calls[1].ordinal);
        assert_eq!(calls[0].arguments, [Value::Item(0)]);
        assert_eq!(calls[1].arguments, [Value::Param(0)]);
    }
}

#[test]
fn returning_from_one_branch_excludes_the_suffix() {
    for f in [
        python(
            "def work(a: list, b: list, flag):\n    if flag:\n        return a.copy()\n    return b.copy()\n",
        ),
        rust(
            "fn work(a: &[u8], b: &[u8], flag: bool) -> Vec<u8> { if flag { return a.to_vec(); } b.to_vec() }",
        ),
    ] {
        assert_eq!(at(&f.cost.allocation, &[5, 8]), Some(8), "{f:?}");
        assert_eq!(at(&f.cost.allocation, &[10, 2]), Some(10));
        assert!(f.operations.iter().all(|op| op.conditional));
    }
}

#[test]
fn a_terminating_branch_is_never_charged_for_zero_input() {
    let f = python(
        "import requests\ndef work(rows: list):\n    for row in rows:\n        if row:\n            requests.get(row)\n            break\n",
    );
    assert_eq!(at(&f.cost.io, &[0]), Some(0));
    assert_eq!(at(&f.cost.io, &[1]), Some(1));
}

#[test]
fn rust_capacity_constructors_preserve_input_units() {
    for path in ["Vec", "Vec::<u8>", "std::vec::Vec::<u8>", "String"] {
        let f = rust(&format!(
            "fn work(n: usize) {{ let buf = {path}::with_capacity(n); }}"
        ));
        assert_eq!(f.operations[0].kind, Op::Allocate, "{path} {f:?}");
        assert_eq!(
            f.cost.allocation,
            Count::Units(Bound::Scalar(Value::Param(0)))
        );
    }
}

#[test]
fn scanning_and_indexed_lookup_have_different_growth_on_the_same_inputs() {
    for (scan, indexed) in [
        (
            python("def work(ids: list, data: list):\n    for key in ids:\n        key in data\n"),
            python("def work(ids: list, data: dict):\n    for key in ids:\n        key in data\n"),
        ),
        (
            rust("fn work(ids: &[u8], data: &[u8]) { for key in ids { data.contains(key); } }"),
            rust(
                "fn work(ids: &[u8], data: &std::collections::HashMap<u8, bool>) { for key in ids { data.contains_key(key); } }",
            ),
        ),
    ] {
        assert_eq!(scan.operations[0].kind, Op::LinearScan);
        assert_eq!(indexed.operations[0].kind, Op::KeyLookup);
        for m in [1, 10, 1000] {
            assert_eq!(at(&scan.cost.cpu, &[7, m]), Some(7 * (m + 1)));
            assert_eq!(at(&indexed.cost.cpu, &[7, m]), Some(14));
        }
    }
}

#[test]
fn explicit_nesting_composes_bounds_and_never_repeats_a_singleton() {
    let f = python(
        "def work(a: list, b: list, data: list):
    for i in a:
        for j in b:
            for k in range(1):
                data.count(i)
",
    );
    let op = &f.operations[0];
    assert_eq!(op.repeated_by, Some(1), "{f:?}");
    assert_eq!(op.enclosing_loop, Some(2));
    assert_eq!(
        f.loop_nest(op).map(|lp| lp.bound).collect::<Vec<_>>(),
        [
            Bound::Fixed(1),
            Bound::Length(Value::Param(1)),
            Bound::Length(Value::Param(0))
        ]
    );
    assert_eq!(
        at(&f.cost.cpu, &[3, 10, 5]),
        Some(3 * (1 + 10 * (1 + 1 + 5)))
    );
}

#[test]
fn simple_returns_and_parameters_do_not_require_work_summaries() {
    for (file, source) in [
        ("app.py", "def work(x: int):\n    return 42\n"),
        ("lib.rs", "fn work(x: usize) -> usize { 42 }"),
        (
            "app.js",
            "function work(data) { for (const key of data) { visit(key); } }",
        ),
    ] {
        let result = analyze(file, source);
        assert!(result.is_none(), "{file} {result:?}");
    }
}

#[test]
fn new_empty_containers_do_not_repeat_their_bodies() {
    for f in [
        python("def work(data: list):\n    for item in list():\n        data.index(item)\n"),
        rust(
            "fn work(data: &[u8]) { let empty = Vec::<u8>::with_capacity(1024); for item in empty { data.contains(&item); } }",
        ),
    ] {
        assert_eq!(f.loops[0].bound, Bound::Fixed(0), "{f:?}");
        assert!(!f.operations.iter().any(|op| op.kind == Op::LinearScan));
    }
}

#[test]
fn match_arms_cannot_leave_stale_aliases() {
    let f = python(
        "def work(a: list, b: list, choice):
    alias = a
    match choice:
        case 1:
            alias = b
        case _:
            pass
    alias.append(1)
",
    );
    assert!(
        f.incomplete
            || f.mutated.contains(&Value::Param(0)) && f.mutated.contains(&Value::Param(1)),
        "{f:?}"
    );
}
