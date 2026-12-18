//! Slices, ranges, setup costs, and goroutine drivers in full Go review.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{AsyncPattern, Bound, Value, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn scan(source: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(source.as_bytes(), Path::new("report.go"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf.go."))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

const MISSING: &str = r#"package report
import seq "slices"

func Missing(rows, keys []int) []int {
    var out []int
    alias := keys
    for _, row := range rows {
        if !seq.Contains(alias, row) {
            out = append(out, row)
        }
    }
    return out
}
"#;

#[test]
fn grouped_inputs_keep_positions_costs_and_site_identity() {
    let cfg = full();
    let found = scan(MISSING, &cfg);
    let [d] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(d.id, "perf.go.repeated_linear_search");
    assert_eq!(d.line, 8);
    assert!(!d.finding_id.is_empty());
    let ev = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(ev.function, "Missing");
    assert_eq!(ev.loop_span.line, 7);
    assert_eq!(ev.work_bound.as_deref(), Some("len(rows) × len(keys)"));
    assert_eq!(ev.bound_kind, WorkBoundKind::InputProduct);
    assert!(scan(MISSING, &Config::default()).is_empty());
    let mut disabled = full();
    disabled.analysis.disabled_rules.push(d.id.clone());
    assert!(scan(MISSING, &disabled).is_empty());
    let src = "package demo\nimport \"slices\"\nfunc Test(rows, keys []int, extra string){ for _, x := range rows { _ = slices.Index(keys,x) } }";
    let a = analyse_file_fused(src.as_bytes(), Path::new("test.go"), &cfg, None, None).unwrap();
    let f = a.summaries.iter().find(|f| f.name == "Test").unwrap();
    assert_eq!(f.param_names, ["rows", "keys", "extra"]);
    assert_eq!(f.param_count, 3);
    let facts = f.performance.as_ref().unwrap();
    assert_eq!(facts.operations[0].subject, Value::Param(1));
    assert_eq!(
        facts.operations[0].arguments,
        [Value::Param(1), Value::Item(0)]
    );
    assert_eq!(
        facts.cost.cpu.evaluate(&|b| match b {
            Bound::Length(Value::Param(0)) => Some(3),
            Bound::Length(Value::Param(1)) => Some(12),
            _ => None,
        }),
        Some(36)
    );
}

#[test]
fn searches_preserve_position_and_byte_semantics() {
    for (source, advice) in [
        (
            r#"import "slices"
func find(rows []int, keys []int){ for i:=0;i<len(rows);i++ { _ = slices.Index(keys,rows[i]) } }"#,
            "first position",
        ),
        (
            r#"import "bytes"
func find(rows, keys []byte){ for _, x := range rows { _ = bytes.IndexByte(keys,x) } }"#,
            "byte offsets",
        ),
        (
            r#"import "strings"
func find(rows []byte, keys string){ for _, x := range rows { _ = strings.IndexByte(keys,x) } }"#,
            "byte offsets",
        ),
        (
            "func find(rows, keys []int)int{ hits:=0; for _, x := range rows { for _, key:=range keys {if key==x {hits++;break}} };return hits }",
            "membership map",
        ),
    ] {
        let hits = scan(&format!("package search\n{source}"), &full());
        let [d] = hits.as_slice() else {
            panic!("{source} {hits:?}")
        };
        assert_eq!(d.id, "perf.go.repeated_linear_search");
        assert!(d.message.as_deref().unwrap().contains(advice));
        assert_eq!(
            d.evidence
                .as_ref()
                .unwrap()
                .performance
                .as_ref()
                .unwrap()
                .work_bound
                .as_deref(),
            Some("len(rows) × len(keys)")
        );
    }
}

#[test]
fn hoisting_reductions_patterns_and_temporary_clones_needs_no_ownership_transfer() {
    let source = r#"package p
import ("slices"; "bytes"; re "regexp")
func check(rows []string, values []int, data []byte) {
    for _, row:=range rows {
        _ = slices.Min(values)
        _ = slices.Max(values)
        _, _ = re.MatchString("prefix",row)
        _ = re.MustCompile("abc").MatchString(row)
        _ = len(slices.Clone(values))
        _ = bytes.Clone(data)[0]
    }
}
"#;
    let found = scan(source, &full());
    assert_eq!(
        found.iter().map(|d| d.line).collect::<Vec<_>>(),
        [5, 6, 7, 8, 9, 10],
        "{found:?}"
    );
    for (i, d) in found.iter().enumerate() {
        let ev = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        if i < 4 {
            assert_eq!(d.id, "perf.go.invariant_computation")
        } else {
            assert_eq!(d.id, "perf.go.repeated_allocation")
        }
        if matches!(i, 2 | 3) {
            assert_eq!(
                ev.work_unit.as_deref(),
                Some("regular expression compilations")
            );
            assert_eq!(ev.work_bound.as_deref(), Some("len(rows)"));
        }
    }
}

#[test]
fn private_string_growth_counts_known_width_and_limits_unknown_chunks_to_rebuilds() {
    for (init, header, expr, bound, unit) in [
        (
            "var out string",
            "range parts",
            "out += \"ok\"",
            "2 × len(parts) × (len(parts) + 1) / 2",
            "bytes in rebuilt strings",
        ),
        (
            "out:=\"\"",
            "_, part:= range parts",
            "out = out + part",
            "len(parts)",
            "rebuilds",
        ),
    ] {
        let source = format!(
            "package p\nfunc join(parts []string) string {{ {init}; for {header} {{ {expr} }};return out }}"
        );
        let found = scan(&source, &full());
        let [d] = found.as_slice() else {
            panic!("{source}: {found:?}")
        };
        assert_eq!(d.id, "perf.go.growing_concatenation");
        let ev = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(ev.work_bound.as_deref(), Some(bound));
        assert_eq!(ev.work_unit.as_deref(), Some(unit));
    }
}

#[test]
fn goroutine_counts_are_launches_and_never_an_estimate_of_parallelism() {
    let source = "package p\nfunc run(jobs []string){ for _,job:=range jobs {go work(job)} }";
    let found = scan(source, &full());
    let [d] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(d.id, "perf.go.unbounded_goroutines");
    let ev = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(ev.async_pattern, Some(AsyncPattern::GoroutineLaunch));
    assert_eq!(ev.work_bound.as_deref(), Some("len(jobs)"));
    assert_eq!(ev.work_unit.as_deref(), Some("goroutine launches"));
    for replacement in [
        "work(job)",
        "sem <- true; go work(job)",
        "go work(<-jobs)",
        "go work(fixed)",
        "go work(job); wait()",
    ] {
        assert!(
            scan(&source.replace("go work(job)", replacement), &full()).is_empty(),
            "{replacement}"
        );
    }
}

#[test]
fn changing_escaped_shadowed_cached_or_bounded_inputs_have_no_reuse_proof() {
    for body in [
        "box:=[][]int{keys}; for _,x:= range rows {box[0][0]=x; _=slices.Min(keys)}",
        "box:=struct{Keys []int}{Keys:keys}; for _,x:=range rows {box.Keys[0]=x; _=slices.Min(keys)}",
        "for _, keys[0] = range rows { _ = slices.Min(keys) }",
        "var a []int; a = keys; for _, x := range rows { a[0] = x; _ = slices.Min(keys) }",
        "alias:=keys;for _,x:=range rows {alias[0]=x; _=slices.Min(keys)};alias=rows",
        "for range rows {alter(keys...); _=slices.Min(keys)}",
        "keys, y := change(); for range rows { _ = slices.Min(keys) };_ = y",
        "for range rows {for i,k:=range keys {if k==i {hits++;break}}}",
        "for i:=0;i<010;i++ { _=slices.Contains(keys,rows[i]) }",
        "for _,x:=range rows {keys[0]=x; _=slices.Contains(keys,x)}",
        "alias:=keys;for _,x:=range rows {alias[0]++; _=slices.Contains(keys,x)}",
        "for _,x:=range rows {alter(keys); _=slices.Contains(keys,x)}",
        "for _,x:=range rows {keys=append(keys,x); _=slices.Contains(keys,x)}",
        "for _,x:=range rows {slices.Sort(keys); _=slices.Contains(keys,x)}",
        "for _,x:=range rows {if !cache[x] {cache[x]=slices.Contains(keys,x)}}",
        "for _,x:=range rows {slices:=other; _=slices.Contains(keys,x)}",
        "for _,x:=range rows {if false { _=slices.Contains(keys,x)}}",
        "for _,x:=range rows {known:=make(map[int]bool); _=known[x]}",
        "for _,x:=range rows { _=slices.Contains(keys,x);break }",
        "for i:=0;i<3;i++ { _=slices.Contains(keys,rows[i]) }",
        "for range rows { keep(slices.Clone(keys)) }",
        "for range rows { slices.Clone(keys)[0]=1 }",
        "for range rows { go use(slices.Clone(keys)) }",
        "for range rows { _=cap(slices.Clone(keys)) }",
        "for _,x:=range rows { defer lookup(keys,x) }",
        "for _,x:=range rows { for _,k:=range keys { if k==x { emit(k);break } } }",
        "for _,x:=range rows { for _,k:=range keys { if k==x {total++} } }",
    ] {
        let src =
            format!("package test\nimport \"slices\"\nfunc check(rows, keys []int){{ {body} }}");
        let found = scan(&src, &full());
        assert!(found.is_empty(), "{body}: {found:?}");
    }
}

#[test]
fn bounded_launches_and_overwritten_accumulators_are_silent() {
    for source in [
        "func join(parts []string) string { var out string; for _, out = range parts { out += \"!\" }; return out }",
        "func run(jobs []string) { jobs = jobs[:4]; for _, job := range jobs { go work(job) } }",
        "func run(jobs []string) { if len(jobs) <= 4 { for _, job := range jobs { go work(job) } } }",
        "func run(jobs []string) { if len(jobs) > 4 {return}; for _, job := range jobs { go work(job) } }",
        "func run(rows [010]string) { var out string; for range rows {out+=\"abc\"} }",
        "func run(rows chan string) { var out string; for range rows {out+=\"abc\"} }",
    ] {
        assert!(
            scan(&format!("package test\n{source}"), &full()).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn variadic_inputs_are_slices_of_the_declared_element_type() {
    for typ in ["[12]int", "uint"] {
        let source = format!(
            "package test\nimport \"slices\"\nfunc f(keys []int, rows ...{typ}) {{ for range rows {{ _ = slices.Min(keys) }} }}"
        );
        let found = scan(&source, &full());
        let [d] = found.as_slice() else {
            panic!("{typ}: {found:?}")
        };
        let e = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(e.work_bound.as_deref(), Some("len(rows) × len(keys)"));
    }
}
