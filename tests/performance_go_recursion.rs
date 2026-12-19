//! Direct Go recursion must reach the same arguments on one eager path.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const RULE: &str = "perf.go.overlapping_recursion";
const STAIRS: &str = "package steps
func Stairs(n int) int {
    if n <= 1 { return n }
    return Stairs(n - 1) + Stairs(n - 2)
}
";

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn review(src: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("steps.go"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn reports_both_source_spans_and_obeys_review_settings() {
    let mut cfg = full();
    for mode in [AnalysisMode::Cfg, AnalysisMode::Taint, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let hits = review(STAIRS, &cfg);
        assert_eq!(hits.len(), 1, "{mode:?}");
        let d = &hits[0];
        assert_eq!(d.id, RULE);
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, "Stairs");
        assert!(work.conditional && work.work_bound.is_none() && work.trace.is_empty());
        let proof = work.recursion.as_ref().unwrap();
        assert_eq!(proof.parameters, ["n"]);
        assert_eq!(proof.shared_arguments, ["n - 3"]);
        assert_eq!(proof.paths, [vec![0, 1], vec![1, 0]]);
        assert_eq!(proof.branches.len(), 2);
        assert_eq!(work.operation_span, proof.branches[0].span);
        for (i, branch) in proof.branches.iter().enumerate() {
            assert_eq!(branch.decrements, [(i + 1) as u32]);
            assert_eq!(
                &STAIRS[branch.span.start as usize..branch.span.end as usize],
                format!("Stairs(n - {})", i + 1)
            );
        }
    }
    cfg.scanner.mode = AnalysisMode::Ast;
    assert!(review(STAIRS, &cfg).is_empty());
    cfg.scanner.mode = AnalysisMode::Full;
    cfg.analysis.disabled_rules.push(RULE.to_owned());
    assert!(review(STAIRS, &cfg).is_empty());
    for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
        let mut cfg = Config::default();
        cfg.advisory.database = true;
        cfg.advisory.performance = mode;
        assert!(review(STAIRS, &cfg).is_empty());
    }
}

#[test]
fn grouped_inputs_switch_guards_and_eager_locals() {
    let src = r#"package steps
func grid(x, y uint) int {
    if x == 0 || y == 0 { return 1 }
    return grid(x-1, y) + grid(x, y-1)
}
func choose(n, k int) int {
    if k != 0 && k != n {
        return choose(n-1, k-1) + choose(n-1, k)
    } else { return 1 }
}
func duplicate(n int) int {
    if 1 > n { return 1 }
    a, b := duplicate(n-1), duplicate(n-1)
    return a*b
}
func cases(n uint32) int {
    switch n {
    case 0, 1: return 1
    default:
        var a int = cases(n-1)
        b := cases(n-2)
        return a + b
    }
}
func split(n int) int {
    switch {
    case n == 0: return 0
    case n == 1: return 1
    }
    return split(n-1) + split(n-2)
}
"#;
    let hits = review(src, &full());
    let expected = [
        ("grid", vec!["x - 1", "y - 1"]),
        ("choose", vec!["n - 2", "k - 1"]),
        ("duplicate", vec!["n - 1"]),
        ("cases", vec!["n - 3"]),
        ("split", vec!["n - 3"]),
    ];
    assert_eq!(hits.len(), expected.len(), "{hits:?}");
    for (d, (name, common)) in hits.iter().zip(expected) {
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, name);
        let proof = work.recursion.as_ref().unwrap();
        assert_eq!(proof.shared_arguments, common);
        assert_ne!(proof.paths[0][0], proof.paths[1][0]);
        for route in &proof.paths {
            assert_eq!(route.len(), if name == "duplicate" { 1 } else { 2 });
            for (i, param) in proof.parameters.iter().enumerate() {
                let steps: u32 = route.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                assert_eq!(common[i], format!("{param} - {steps}"));
            }
        }
    }
}

#[test]
fn reject_ambiguous_bindings_non_integral_types_and_hidden_writes() {
    for src in [
        format!("{STAIRS}\ntype int float64\n"),
        format!("{STAIRS}\nfunc Stairs(n int) int {{ return n }}\n"),
        STAIRS.replace("int", "float64"),
        STAIRS.replace("if n <=", "if n := 3; n <="),
        STAIRS.replace("if n <=", "if n++; n <="),
        STAIRS.replace(
            "return Stairs",
            "Stairs := func(x int) int { return x }; return Stairs",
        ),
        STAIRS.replace("return Stairs", "n--; return Stairs"),
        STAIRS.replace("return Stairs", "defer Stairs(n-1); return Stairs"),
        STAIRS.replace("return Stairs", "go Stairs(n-1); return Stairs"),
        STAIRS
            .replace(
                "package steps",
                "package steps\nimport \"example.org/other\"",
            )
            .replace(" + Stairs", " + other.Stairs"),
        STAIRS.replace("n - 2", "n - 010"),
        STAIRS.replace(
            "func Stairs",
            "func Stairs(x int) int { return x }\ntype Counter struct{}\nfunc (c Counter) Stairs",
        ),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_memo_tables_disjoint_calls_and_incomplete_or_tiny_domains() {
    let src = r#"package steps
var cache = map[int]int{}
func memo(n int) int {
    if n < 2 { return n }
    if value, ok := cache[n]; ok { return value }
    cache[n] = memo(n-1) + memo(n-2)
    return cache[n]
}
func separate(n int) int {
    if n < 2 { return n }
    if n == 2 { return separate(n-1) } else { return separate(n-2) }
}
func shifted(n int) int {
    switch n++; n {
    case 0, 1: return n
    default: return shifted(n-1) + shifted(n-2)
    }
}
func tree(n, i int) int {
    if n < 2 { return i }
    return tree(n-1, 2*i) + tree(n-1, 2*i+1)
}
func gap(n uint) uint { if n == 0 { return 1 }; return gap(n-1) + gap(n-2) }
func tiny(n byte) byte { if n < 32 { return n }; return tiny(n-31) + tiny(n-32) }
func cap(n int) int { if n < 2 || n > 4 { return n }; return cap(n-1) + cap(n-2) }
func unguarded(n int) int { return unguarded(n-1) + unguarded(n-2) }
"#;
    assert!(review(src, &full()).is_empty());
}
