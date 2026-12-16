use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::performance::WorkBoundKind;
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

fn growth(code: &str) -> Vec<Diag> {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    run_rules_on_bytes(code.as_bytes(), Path::new("orders.py"), &cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "perf.python.growing_concatenation")
        .collect()
}

fn collect(initial: &str, update: &str) -> String {
    format!(
        "def collect(rows: list[int]):\n    out = {initial}\n    for x in rows:\n        {update}\n    return out\n"
    )
}

#[test]
fn bound_for_constant_width_concatenation_counts_every_prefix_only_once() {
    for (init, update, prefix, advice) in [
        ("[]", "out = out + [x]", "", "append"),
        ("list()", "out = (out + [x, 2])", "2 × ", "extend"),
        ("()", "out = out + (x,)", "", "tuple"),
        ("tuple()", "out += (x, x, x)", "3 × ", "tuple"),
    ] {
        let source = collect(init, update);
        let found = growth(&source);
        assert_eq!(found.len(), 1, "{source}");
        let d = &found[0];
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(d.line, 4);
        assert_eq!(w.loop_span.line, 3);
        assert_eq!(w.function, "collect");
        assert_eq!(w.work_unit.as_deref(), Some("elements copied"));
        assert_eq!(
            w.work_bound,
            Some(format!("{prefix}len(rows) × (len(rows) + 1) / 2"))
        );
        assert_eq!(w.bound_kind, WorkBoundKind::InputProduct);
        assert!(w.suggestion.contains(advice), "{w:?}");
        assert_eq!(
            &source[w.operation_span.start as usize..w.operation_span.end as usize],
            update
        );
    }
}

#[test]
fn changing_widths_only_claim_rebuild_counts() {
    for (ty, init, update) in [
        ("list[int]", "[]", "out = out + x"),
        ("int", "[0]", "out = out + [x]"),
        ("bytes", "b\"\"", "out = out + x"),
        ("bytes", "bytes()", "out += x"),
        ("str", "\"\"", "out = f\"{out}:{x}\""),
        ("str", "\"\"", "out = out + x"),
        ("int", "[]", "out = out + [x] + [x]"),
    ] {
        let source = collect(init, update).replace("rows: list[int]", &format!("rows: list[{ty}]"));
        let found = growth(&source);
        assert_eq!(found.len(), 1, "{source}");
        let w = found[0]
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_ref()
            .unwrap();
        assert_eq!(w.work_unit.as_deref(), Some("rebuilds"));
        assert_eq!(w.work_bound.as_deref(), Some("len(rows)"));
        assert_eq!(w.bound_kind, WorkBoundKind::Input);
    }
}

#[test]
fn skipped_visits_and_unknown_trip_counts_are_not_exact_totals() {
    let source = collect("[]", "if x > 0:\n            out = out + [x]");
    let found = growth(&source);
    let w = found[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert!(w.conditional);
    assert_eq!(w.work_unit.as_deref(), Some("elements copied"));
    let source = "def build(n: int):\n    out = []\n    while n > 0:\n        out = out + [n]\n        n -= 1\n    return out";
    let found = growth(source);
    let w = found[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert!(w.work_bound.is_none() && w.iteration_bound.is_none());
    assert_eq!(w.bound_kind, WorkBoundKind::Unknown);
}

#[test]
fn skip_resets_snapshot_aliases_in_place_updates_and_uncertain_types() {
    for (init, update) in [
        ("[]", "out.append(x)"),
        ("[]", "out.extend([x])"),
        ("[]", "out += [x]"),
        ("[]", "out = out + []"),
        ("[]", "out = out + [*range(70)]"),
        ("()", "out = out + (*range(70),)"),
        ("[]", "out = out + out"),
        ("[]", "out = out + x"),
        ("0", "out = out + x"),
        ("make_list()", "out = out + [x]"),
        ("[]", "out = []\n        out = out + [x]"),
        ("[]", "snapshots.append(out)\n        out = out + [x]"),
        ("[]", "out = out + [x]\n        publish(out)"),
        ("[]", "out = out + [x]\n        save = lambda: out"),
        ("[]", "out = out + [x]\n        break"),
        (
            "[]",
            "if x:\n            out = out + [x]\n            return out",
        ),
        ("[]", "out = [x] + [2]"),
        ("\"\"", "out += str(x)"),
        ("\"\"", "out = f\"{out:.6s}!\""),
        ("\"\"", "out = f\"{out=}{x}\""),
        ("\"\"", "out = f\"{out = }{x}\""),
        ("\"\"", "out = f\"{out}\""),
        ("b\"\"", "out = out + b\"\""),
    ] {
        let source = collect(init, update);
        assert!(growth(&source).is_empty(), "{source}");
    }
    for source in [
        collect("[]", "out = out + [x]").replace("in rows:", "in range(8):"),
        collect("[]", "out = out + [x]").replace("in rows:", "in []:"),
        collect("[]", "if False:\n            out = out + [x]"),
        collect("list()", "out = out + [x]")
            .replace("out = list()", "list = custom\n    out = list()"),
    ] {
        assert!(growth(&source).is_empty(), "{source}");
    }
}
