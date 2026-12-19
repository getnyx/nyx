//! Local array costs through the same public entry points as indexed scans.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{Bound, OperationKind, Value, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn hits(file: &str, source: &str, cfg: &Config) -> Vec<Diag> {
    run_rules_on_bytes(source.as_bytes(), Path::new(file), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf."))
        .collect()
}

const TS: &str = "export function filter(rows: Row[], ids: readonly number[]) {
    const keys = ids;
    const out: Row[] = [];
    for (const row of rows) {
        if (keys.includes(row.id)) out.push(row);
    }
    return out;
}";
const JS: &str = "/** @param {Row[]} rows */
export const filter = (rows, ids) => {
    if (!Array.isArray(ids)) return [];
    return rows.filter(row => ids.includes(row.id));
};";

#[test]
fn array_aliases_and_eager_callbacks_have_a_driver_and_two_input_dimensions() {
    for (file, lang, source, line) in [
        ("test.ts", "typescript", TS, 5),
        ("test.tsx", "typescript", TS, 5),
        ("test.js", "javascript", JS, 4),
        ("test.jsx", "javascript", JS, 4),
    ] {
        let found = hits(file, source, &full());
        let [d] = found.as_slice() else {
            panic!("{file}: {found:?}")
        };
        assert_eq!(d.id, format!("perf.{lang}.repeated_linear_search"));
        assert_eq!(d.line, line);
        assert!(!d.finding_id.is_empty());
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, "filter");
        assert_eq!(work.work_bound.as_deref(), Some("rows.length × ids.length"));
        assert_eq!(work.bound_kind, WorkBoundKind::InputProduct);
        assert_eq!(work.loop_span.line, 4);
        assert!(hits(file, source, &Config::default()).is_empty());
        let mut disabled = full();
        disabled.analysis.disabled_rules.push(d.id.clone());
        assert!(hits(file, source, &disabled).is_empty());
        assert!(hits(file, &source.replace(".includes(", ".has("), &full()).is_empty());
    }
}

#[test]
fn positional_search_has_different_semantics_and_uses_the_existing_cost_model() {
    let source = "function match(rows: number[], keys: Array<number>) {
        for (let i = 0; i < rows.length; i++) { keys.indexOf(rows[i]); }
    }";
    let found = hits("lookup.ts", source, &full());
    let [d] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert!(d.message.as_deref().unwrap().contains("first positions"));
    assert!(d.message.as_deref().unwrap().contains("NaN"));
    let a = analyse_file_fused(
        source.as_bytes(),
        Path::new("lookup.ts"),
        &full(),
        None,
        None,
    )
    .unwrap();
    let f = a
        .summaries
        .iter()
        .find(|f| f.name == "match")
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert_eq!(f.operations[0].kind, OperationKind::LinearScan);
    assert_eq!(f.operations[0].subject, Value::Param(1));
    assert_eq!(
        f.cost.cpu.evaluate(&|b| match b {
            Bound::Length(Value::Param(0)) => Some(12),
            Bound::Length(Value::Param(1)) => Some(30),
            _ => None,
        }),
        Some(360)
    );
}

#[test]
fn sum_and_temporary_copies_require_known_array_semantics() {
    for (expr, rule) in [
        (
            "values.reduce((sum, n) => sum + n, 0)",
            "invariant_computation",
        ),
        ("values.slice().length", "repeated_allocation"),
        ("[...values][0]", "repeated_allocation"),
    ] {
        for (file, lang, signature) in [
            (
                "item.js",
                "javascript",
                "/** @param {number[]} values */\nfunction item(rows,values)",
            ),
            (
                "item.ts",
                "typescript",
                "function item(rows: number[],values: ReadonlyArray<number>)",
            ),
        ] {
            let source = format!("{signature} {{for(const row of rows) {{const size = {expr};}}}}");
            let found = hits(file, &source, &full());
            let [d] = found.as_slice() else {
                panic!("{source}: {found:?}")
            };
            assert_eq!(d.id, format!("perf.{lang}.{rule}"));
        }
    }
}

#[test]
fn private_growth_counts_elements_copied_including_the_new_items() {
    for (expr, width) in [("[...out, row]", ""), ("out.concat([row, row])", "2 × ")] {
        for (file, signature) in [
            (
                "a.js",
                "/** @param {number[]} rows */\nfunction build(rows)",
            ),
            ("a.ts", "function build(rows: number[])"),
        ] {
            let source = format!(
                "{signature} {{ let out = []; for (const row of rows) {{ out = {expr}; }} return out; }}"
            );
            let found = hits(file, &source, &full());
            let [d] = found.as_slice() else {
                panic!("{source} {found:?}")
            };
            assert!(d.id.ends_with(".growing_concatenation"));
            let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
            assert_eq!(
                work.work_bound.as_deref().unwrap(),
                format!("{width}rows.length × (rows.length + 1) / 2")
            );
            assert!(
                hits(
                    file,
                    &source.replace("let out = [];", "let out = []; const first = out;"),
                    &full()
                )
                .is_empty()
            );
        }
    }
}

#[test]
fn no_reuse_for_mutation_escape_exit_only_or_unproven_receiver() {
    for body in [
        "for (const row of rows) { keys.push(row); keys.includes(row); }",
        "for (const row of rows) { keys[0] = row; keys.includes(row); }",
        "const same = keys; for (const row of rows) { same.pop(); keys.includes(row); }",
        "for (const row of rows) { change(keys); keys.includes(row); }",
        "for (const row of rows) { const keys=other; keys.includes(row); }",
        "for (const row of rows) { return keys.includes(row); }",
        "for (const row of rows) { if (false) keys.includes(row); }",
        "for (const row of [1, 2, 3]) { keys.includes(row); }",
        "for (const row of rows) { keys.includes(row, 8); }",
        "for (const row of rows) { out.push(keys.slice()); }",
        "for (const row of rows) { keys.slice()[0] = row; }",
        "for (const row of rows) { keys.reduce((s, x) => s + row, 0); }",
        "for (const row of rows) { const f=()=>keys.includes(row); }",
        "rows.map(async row => keys.includes(row));",
        "rows.filter(keys => keys.includes(1));",
        "const set = new Set(keys); for(const row of rows) set.has(row);",
    ] {
        let source = format!("function filter(rows: number[], keys: number[]) {{ {body} }}");
        assert!(hits("a.ts", &source, &full()).is_empty(), "{body}");
    }
    for source in [
        "function filter(rows, keys) {for(const row of rows) keys.includes(row)}",
        "function filter(Array,rows,keys) {if(Array.isArray(keys)) for(const row of rows) keys.includes(row)}",
        "function filter(rows,keys) {if(!Array.isArray(keys)) log(); for(const row of rows) keys.includes(row)}",
        "function filter(rows, keys) {for(const row of rows) keys.slice().length}",
    ] {
        assert!(hits("a.js", source, &full()).is_empty(), "{source}");
    }
}

#[test]
fn cached_results_and_changes_through_other_scopes_are_not_invariant() {
    for body in [
        "let total; for(const x of rows) { total ??= keys.reduce((s,n)=>s+n,0); }",
        "let total; for(const x of rows) { if (!total) total = keys.reduce((s,n)=>s+n,0); }",
        "for(const x of rows) {while(keys.length>x) keys.pop(); keys.includes(x)}",
        "const pop=()=>keys.pop(); for(const x of rows){pop(); keys.includes(x)}",
        "let other=keys; for(const x of rows) {other.pop(); keys.includes(x)}",
        "for (const x of rows) {keys.forEach((v,i,a)=>a[i]++); keys.reduce((s,n)=>s+n,0)}",
        "const mutate=()=>change(keys); for (const x of rows) {mutate(); keys.includes(x)}",
        "keys.map((x,i,a)=>{a[i]++; return keys.reduce((s,n)=>s+n,0)})",
        "for(const x of rows) {if(!cache.has(x)) cache.set(x, keys.includes(x))}",
    ] {
        let source = format!("function check(rows: number[], keys: number[]) {{ {body} }}");
        assert!(hits("check.ts", &source, &full()).is_empty(), "{body}");
    }
}

#[test]
fn zero_argument_callbacks_repeat_and_an_extended_literal_has_unknown_length() {
    let source = "function match(rows: number[], keys: number[]) {return rows.filter(x => keys.includes(x) || x < 0)}";
    assert_eq!(hits("check.ts", source, &full()).len(), 1);
    let source = "function check(rows: number[], keys: number[]) {return rows.map(()=>keys.reduce((s,x)=>s+x,0))}";
    let found = hits("check.ts", source, &full());
    assert_eq!(found.len(), 1);
    let source = "function check(input: number[], keys: number[]) {const rows:number[]=[]; rows.push(...input); for(const x of rows) keys.includes(x)}";
    let found = hits("check.ts", source, &full());
    assert_eq!(found.len(), 1);
    let work = found[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert!(work.iteration_bound.is_none());
}
