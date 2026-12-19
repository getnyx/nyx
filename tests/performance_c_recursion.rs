//! C witnesses require direct self-calls on an eager integer path.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const RULE: &str = "perf.c.overlapping_recursion";
const STAIRS: &str = r#"int stairs(int n) {
    if (n <= 1) return n;
    return stairs(n - 1) + stairs(n - 2);
}
"#;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn review(src: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("steps.c"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn both_call_spans_and_the_common_argument_survive_in_full_review() {
    let mut cfg = full();
    for mode in [AnalysisMode::Cfg, AnalysisMode::Taint, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let hits = review(STAIRS, &cfg);
        assert_eq!(hits.len(), 1, "{mode:?}");
        let d = &hits[0];
        assert_eq!(d.id, RULE);
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, "stairs");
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
                format!("stairs(n - {})", i + 1)
            );
        }
    }
    cfg.scanner.mode = AnalysisMode::Ast;
    assert!(review(STAIRS, &cfg).is_empty());
    cfg.scanner.mode = AnalysisMode::Full;
    cfg.analysis.disabled_rules.push(RULE.into());
    assert!(review(STAIRS, &cfg).is_empty());
    for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
        let mut cfg = Config::default();
        cfg.advisory.database = true;
        cfg.advisory.performance = mode;
        assert!(review(STAIRS, &cfg).is_empty());
    }
}

#[test]
fn ternaries_early_returns_switches_and_eager_locals_preserve_coordinates() {
    let src = r#"static unsigned grid(unsigned x, unsigned y) {
    return !x || !y ? 1 : grid(x-1,y) + grid(x,y-1);
}
long choose(int n, int k) {
    if (k != 0 && k != n) {
        return choose(n-1,k-1) + choose(n-1,k);
    } else return 1;
}
int duplicate(const int n) {
    if (1 > n) return 1;
    const int a = duplicate(n-1), b = duplicate(n-1);
    return a + b;
}
unsigned long cases(unsigned int n) {
    switch (n) {
        case 0: case 1: return n;
        default: return cases(n-1) + cases(n-2);
    }
}
long long split(long n) {
    switch (n) { case 0: return 0; case 1: return 1; }
    return split(n-1) + split(n-2);
}
int steps(int n) {
    if (n < 3) return n;
    return steps(n-1) + steps(n-2) + steps(n-3);
}
"#;
    let hits = review(src, &full());
    let expected = [
        ("grid", vec!["x - 1", "y - 1"]),
        ("choose", vec!["n - 2", "k - 1"]),
        ("duplicate", vec!["n - 1"]),
        ("cases", vec!["n - 3"]),
        ("split", vec!["n - 3"]),
        ("steps", vec!["n - 3"]),
    ];
    assert_eq!(hits.len(), expected.len(), "{hits:?}");
    for (d, (name, common)) in hits.iter().zip(expected) {
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, name);
        let proof = work.recursion.as_ref().unwrap();
        assert_eq!(proof.shared_arguments, common);
        assert_eq!(proof.branches.len(), if name == "steps" { 3 } else { 2 });
        assert_ne!(proof.paths[0][0], proof.paths[1][0]);
        for path in &proof.paths {
            assert_eq!(path.len(), if name == "duplicate" { 1 } else { 2 });
            for (i, param) in proof.parameters.iter().enumerate() {
                let steps: u32 = path.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                assert_eq!(common[i], format!("{param} - {steps}"));
            }
        }
    }
}

#[test]
fn skip_macros_indirection_uncertain_types_and_effects() {
    for src in [
        format!("#define stairs(x) different(x)\n{STAIRS}"),
        format!("#define n counter\n{STAIRS}"),
        format!(
            "#define unsigned double\n{}",
            STAIRS.replace("int n", "unsigned n")
        ),
        format!("#ifdef FEATURE\n{STAIRS}#endif\n"),
        format!("{STAIRS}{STAIRS}"),
        STAIRS.replace(
            "return stairs",
            "int other(int); int (*stairs)(int) = other; return stairs",
        ),
        STAIRS.replace("stairs(n -", "(*stairs)(n -"),
        STAIRS.replace("int n", "int n, ..."),
        STAIRS.replace("int n", "double n"),
        STAIRS.replace("int n", "short n"),
        STAIRS.replace("int n", "volatile int n"),
        STAIRS.replace("int n", "_Atomic int n"),
        STAIRS.replace("int n", "int *n"),
        STAIRS.replace("int stairs", "double stairs"),
        format!(
            "typedef int counter_t;\n{}",
            STAIRS.replace("int n", "counter_t n")
        ),
        STAIRS.replace("return stairs", "n--; return stairs"),
        STAIRS.replace(
            "return stairs",
            "void log_step(int); log_step(n); return stairs",
        ),
        STAIRS
            .replace("return stairs", "volatile int a = stairs")
            .replace(" + stairs", "; return a + stairs"),
        STAIRS.replace(
            "return stairs",
            "static int memo[64]; if (memo[n]) return memo[n]; return memo[n] = stairs",
        ),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_non_integral_or_wrapping_steps_and_incomplete_boundaries() {
    for step in ["0", "33", "010", "0x10", "1.0", "-1", "one", "1u", "1L"] {
        let src = STAIRS.replace("n - 1", &format!("n - {step}"));
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
    for src in [
        STAIRS.replace("n <= 1", "n <= 1u"),
        STAIRS.replace("n <= 1", "n == 0"),
        STAIRS.replace("n <= 1", "n == 0 || n == 2"),
        STAIRS.replace("n <= 1", "n < 2 || n > 4"),
        STAIRS.replace("if (n <= 1) return n;", ""),
        STAIRS
            .replace("int n", "unsigned n")
            .replace("n <= 1", "n < 1"),
        STAIRS.replace(
            "if (n <= 1) return n;",
            "switch (n) { case 0: return 0; case 1: break; }",
        ),
        "int f(int n) { switch (n) { case 0: return 0; case 1: default: return f(n-1)+f(n-2); } }"
            .into(),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn distinct_paths_and_non_commuting_arguments_have_no_witness() {
    for src in [
        STAIRS.replace(" + ", " && "),
        STAIRS.replace("stairs(n - 1) +", "n == 3 ? stairs(n - 1) :"),
        STAIRS.replace("n - 1", "n / 2"),
        STAIRS.replace("n - 1", "n--"),
        STAIRS.replace("n - 1", "n"),
        "int tree(int n, int i) { return n < 2 ? i : tree(n-1,2*i) + tree(n-1,2*i+1); }".into(),
        "int flip(int x, int y) { return x == 0 || y == 0 ? 0 : flip(y,x-1) + flip(x,y-1); }"
            .into(),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}
