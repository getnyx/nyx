//! Function facts must be identical before and after crossing the index boundary.

use nyx_scanner::ast::{
    analyse_file_fused, build_cfg_for_file, extract_all_summaries_from_bytes,
    extract_summaries_from_bytes_with_root,
};
use nyx_scanner::commands::index::build_index;
use nyx_scanner::commands::scan::scan_with_index_parallel_observer;
use nyx_scanner::database::index::Indexer;
use nyx_scanner::patterns::Severity;
use nyx_scanner::performance::{Bound, Collection, FunctionFacts, LoopKind, OperationKind, Value};
use nyx_scanner::server::progress::ScanMetrics;
use nyx_scanner::ssa::{lower_to_ssa_with_params, optimize_ssa};
use nyx_scanner::summary::FuncSummary;
use nyx_scanner::symbol::FuncKey;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::sync::Arc;

const PYTHON: &str = "def lookup(orders: list, customers: list):
    for order in orders:
        customers.index(order)
";

const RUST: &str = "fn lookup(orders: &[i32], customers: &[i32]) {
    for x in orders { customers.contains(x); }
}
";

type Facts = HashMap<FuncKey, Option<Arc<FunctionFacts>>>;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn by_key(summaries: Vec<FuncSummary>) -> Facts {
    let mut facts = Facts::new();
    for summary in summaries {
        let key = summary.func_key(None);
        assert!(
            facts.insert(key, summary.performance).is_none(),
            "duplicate summary"
        );
    }
    facts
}

fn compare_paths(path: &Path, source: &str, cfg: &Config) -> Facts {
    let bytes = source.as_bytes();
    let root = path.parent();
    let fused = analyse_file_fused(bytes, path, cfg, None, root).unwrap();
    let indexed = extract_all_summaries_from_bytes(bytes, path, cfg, root).unwrap();
    let coarse = extract_summaries_from_bytes_with_root(bytes, path, cfg, root).unwrap();
    let facts = by_key(fused.summaries);
    for summary in &indexed.0 {
        let bytes = rmp_serde::to_vec_named(summary).unwrap();
        let replayed: FuncSummary = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(replayed.performance, summary.performance);
    }
    assert_eq!(by_key(indexed.0), facts, "indexed pass for {path:?}");
    assert_eq!(by_key(coarse), facts, "summary extraction for {path:?}");
    facts
}

fn assert_scan(facts: &FunctionFacts, input: u32, subject: u32) {
    assert!(facts.is_current());
    assert_eq!(facts.natural_loops, 1);
    let [outer] = facts.loops.as_slice() else {
        panic!("expected one loop in {facts:#?}");
    };
    assert_eq!(outer.kind, LoopKind::For);
    assert_eq!(outer.input, Value::Param(input));
    assert_eq!(outer.bound, Bound::Length(Value::Param(input)));
    let scan = facts
        .operations
        .iter()
        .find(|op| op.kind == OperationKind::LinearScan)
        .unwrap_or_else(|| panic!("missing linear scan in {facts:#?}"));
    assert_eq!(scan.collection, Collection::Sequence);
    assert_eq!(scan.subject, Value::Param(subject));
    assert_eq!(scan.units, Bound::Length(Value::Param(subject)));
    assert_eq!(facts.loop_nest(scan).collect::<Vec<_>>(), [outer]);
    assert!(outer.span.start <= scan.span.start && scan.span.end <= outer.span.end);
}

#[test]
fn full_extracts_facts_while_auto_off_and_ast_skip_them() {
    for (name, source) in [("lookup.py", PYTHON), ("lookup.rs", RUST)] {
        let path = Path::new(name);
        let mut cfg = full();
        let expected = compare_paths(path, source, &cfg);
        assert_eq!(expected.len(), 1);
        let (key, facts) = expected.iter().next().unwrap();
        assert_scan(facts.as_deref().expect(name), 0, 1);

        for mode in [AnalysisMode::Full, AnalysisMode::Cfg, AnalysisMode::Taint] {
            cfg.scanner.mode = mode;
            assert_eq!(compare_paths(path, source, &cfg), expected);
        }

        // Automatic mode has no reader for stored facts. Each one carries a
        // hash of the whole file, so storing them would dirty callers on any edit.
        cfg.scanner.mode = AnalysisMode::Full;
        let disabled = Facts::from([(key.clone(), None)]);
        for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
            cfg.advisory.performance = mode;
            assert_eq!(compare_paths(path, source, &cfg), disabled);
        }

        cfg.advisory.performance = PerformanceMode::Full;
        cfg.scanner.min_severity = Severity::Medium;
        assert_eq!(compare_paths(path, source, &cfg), disabled);
        cfg.scanner.min_severity = Severity::Low;
        cfg.scanner.mode = AnalysisMode::Ast;
        assert_eq!(compare_paths(path, source, &cfg), disabled);
    }
}

#[test]
fn same_name_methods_keep_distinct_inputs_and_locations() {
    let source = "class Forward:
    def lookup(self, orders: list, customers: list):
        for order in orders:
            customers.index(order)

class Reverse:
    def lookup(self, customers: list, orders: list):
        for order in orders:
            customers.index(order)
";
    let facts = compare_paths(Path::new("methods.py"), source, &full());
    assert_eq!(facts.len(), 2);
    for (container, line, input, subject) in [("Forward", 2, 1, 2), ("Reverse", 7, 2, 1)] {
        let (_, facts) = facts
            .iter()
            .find(|(key, _)| key.name == "lookup" && key.container == container)
            .unwrap();
        let facts = facts.as_deref().expect(container);
        assert_eq!(facts.span.line, line);
        assert_scan(facts, input, subject);
    }
}

#[test]
fn reachable_loop_survives_the_cross_file_body_export_limit() {
    let mut source = String::from("def lookup(orders: list, customers: list, code: int):\n");
    for i in 0..105 {
        writeln!(source, "    if code == {i}:\n        return").unwrap();
    }
    source.push_str("    for order in orders:\n        customers.index(order)\n");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.py");
    fs::write(&path, &source).unwrap();
    let cfg = full();

    // Check the fixture against the SSA block limit even when body export is disabled.
    let (file, lang) = build_cfg_for_file(&path, &cfg).unwrap().unwrap();
    let body = file.first_body();
    let mut ssa = lower_to_ssa_with_params(
        &body.graph,
        body.entry,
        body.meta.name.as_deref(),
        false,
        &body.meta.params,
    )
    .unwrap();
    optimize_ssa(&mut ssa, &body.graph, Some(lang));
    assert!(ssa.blocks.len() > 100);

    let bytes = source.as_bytes();
    let fused = analyse_file_fused(bytes, &path, &cfg, None, Some(dir.path())).unwrap();
    let indexed = extract_all_summaries_from_bytes(bytes, &path, &cfg, Some(dir.path())).unwrap();
    assert!(fused.ssa_bodies.is_empty() && indexed.2.is_empty());
    let facts = by_key(fused.summaries);
    assert_eq!(by_key(indexed.0), facts);
    let facts = facts
        .values()
        .next()
        .unwrap()
        .as_deref()
        .expect("large function");
    assert_scan(facts, 0, 1);
    assert_eq!(
        facts.loops[0].span.start as usize,
        source.find("for order").unwrap()
    );
}

#[test]
fn sqlite_preserves_facts_across_prebuilt_index_warm_edit_and_mode_switches() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    let py = root.join("lookup.py");
    let rs = root.join("lookup.rs");
    fs::write(&py, PYTHON).unwrap();
    fs::write(&rs, RUST).unwrap();
    let mut cfg = full();
    let mut expected = compare_paths(&py, PYTHON, &cfg);
    expected.extend(compare_paths(&rs, RUST, &cfg));
    assert_eq!(expected.len(), 2);
    assert!(expected.values().all(Option::is_some));

    let db = dir.path().join("index.sqlite");
    build_index("facts", &root, &db, &cfg, false).unwrap();
    let pool = Indexer::init(&db).unwrap();
    let load = || {
        let idx = Indexer::from_pool("facts", &pool).unwrap();
        by_key(idx.load_all_summaries().unwrap())
    };
    let scan = |cfg: &Config, reused: u64| {
        let metrics = Arc::new(ScanMetrics::new());
        scan_with_index_parallel_observer(
            "facts",
            pool.clone(),
            cfg,
            false,
            &root,
            None,
            Some(&metrics),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(metrics.snapshot().summaries_reused, reused);
        load()
    };
    assert_eq!(load(), expected);
    assert_eq!(scan(&cfg, 2), expected);

    // Swap the formals while preserving the key, file length and call span.
    let edited = PYTHON.replace(
        "orders: list, customers: list",
        "customers: list, orders: list",
    );
    fs::write(&py, &edited).unwrap();
    let updated = compare_paths(&py, &edited, &cfg);
    assert_scan(updated.values().next().unwrap().as_deref().unwrap(), 1, 0);
    expected.extend(updated);
    assert_eq!(scan(&cfg, 1), expected);
    assert_eq!(scan(&cfg, 2), expected);

    cfg.advisory.performance = PerformanceMode::Off;
    let disabled: Facts = expected.keys().cloned().map(|key| (key, None)).collect();
    assert_eq!(scan(&cfg, 0), disabled);
    cfg.advisory.performance = PerformanceMode::Full;
    assert_eq!(scan(&cfg, 0), expected);
    cfg.scanner.mode = AnalysisMode::Ast;
    assert!(scan(&cfg, 0).is_empty());
    assert_eq!(scan(&Config::default(), 0), disabled);
}

#[test]
fn nested_costs_never_make_the_containing_summary_unreadable() {
    let code = format!(
        "def work(rows: list):\n    return [x{}]\n",
        " for x in rows".repeat(40)
    );
    let (summaries, ..) =
        extract_all_summaries_from_bytes(code.as_bytes(), Path::new("app.py"), &full(), None)
            .unwrap();
    let s = summaries.iter().find(|s| s.name == "work").unwrap();
    let facts = s.performance.as_ref().unwrap();
    assert!(facts.incomplete);
    let json = serde_json::to_string(s).unwrap();
    let round_trip: FuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(round_trip.performance, s.performance);
}
