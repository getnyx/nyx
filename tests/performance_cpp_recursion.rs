//! C++ witnesses are limited to eager integer arithmetic in a unique free function.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const RULE: &str = "perf.cpp.overlapping_recursion";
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
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("steps.cpp"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn full_review_records_both_eager_calls_and_their_common_argument() {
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
fn scalar_conditions_switches_and_locals_preserve_each_coordinate() {
    let src = r#"static unsigned grid(unsigned x, unsigned y) {
    if (!x or !y) return 1;
    return grid(x-1,y) + grid(x,y-1);
}
inline long choose(int n, int k) {
    if (k != 0 && k != n) return choose(n-1,k-1) + choose(n-1,k);
    else return 1;
}
int twice(const int n) {
    if (!n) return 1;
    const int a = twice(n-1), b = twice(n-1);
    return a + b;
}
long long cases(int n) {
    switch (n) {
        case 0: case 1: return n;
        default: return cases(n-1) + cases(n-2);
    }
}
unsigned steps(unsigned n) {
    return n < 3 ? 1 : steps(n-3) + steps(n-1) + steps(n-2);
}
"#;
    let hits = review(src, &full());
    let expected = [
        ("grid", vec!["x - 1", "y - 1"]),
        ("choose", vec!["n - 2", "k - 1"]),
        ("twice", vec!["n - 1"]),
        ("cases", vec!["n - 3"]),
        ("steps", vec!["n - 4"]),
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
            assert_eq!(path.len(), if name == "twice" { 1 } else { 2 });
            for (i, param) in proof.parameters.iter().enumerate() {
                let steps: u32 = path.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                assert_eq!(common[i], format!("{param} - {steps}"));
            }
        }
    }
}

#[test]
fn namespace_scopes_keep_unrelated_signatures_separate() {
    let src = format!("int stairs(long); namespace steps {{ {STAIRS} }}");
    let hits = review(&src, &full());
    assert_eq!(hits.len(), 1);
    let work = hits[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert_eq!(work.function, "steps::stairs");
}

#[test]
fn skip_overloads_templates_methods_and_indirect_or_hidden_targets() {
    for src in [
        format!("int stairs(long);\n{STAIRS}"),
        format!("template<class T> int stairs(T);\n{STAIRS}"),
        format!("template<int K=1> {STAIRS}"),
        format!("struct Steps {{ static {STAIRS} }};"),
        format!("namespace steps {{ int stairs(long); {STAIRS} }}"),
        format!("namespace {{ {STAIRS} }}"),
        format!("#define stairs(n) other(n)\n{STAIRS}"),
        format!("#define n counter\n{STAIRS}"),
        format!("#include \"opaque.hpp\"\n{STAIRS}"),
        format!("#ifdef FEATURE\n{STAIRS}#endif\n"),
        STAIRS.replace("stairs(n -", "(*stairs)(n -"),
        STAIRS.replace("stairs(n -", "::stairs(n -"),
        STAIRS.replace(
            "return stairs",
            "auto stairs = [](int x) { return x; }; return stairs",
        ),
        STAIRS.replace("int n", "int n, ..."),
        STAIRS.replace("int n", "int n = 8"),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_user_defined_operators_conversions_and_unsupported_steps() {
    for src in [
        "struct N { N(int); }; N operator+(N, N);
         N stairs(int n) { if (n <= 1) return n; return stairs(n-1) + stairs(n-2); }",
        "struct N {}; bool operator<=(N, int); N operator-(N, int);
         int stairs(N n) { if (n <= 1) return 1; return stairs(n-1) + stairs(n-2); }",
        "int operator\"\"_step(unsigned long long);
         int stairs(int n) { if (n <= 1) return n; return stairs(n-1_step) + stairs(n-2); }",
    ] {
        assert!(review(src, &full()).is_empty(), "{src}");
    }
    for param in ["short", "double", "const int&", "volatile int"] {
        let src = STAIRS.replace("int n", &format!("{param} n"));
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
    for step in ["0", "33", "010", "1.0", "-1", "1u", "1L", "n"] {
        let src = STAIRS.replace("n - 1", &format!("n - {step}"));
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_initializers_caches_effects_and_paths_without_a_witness() {
    for src in [
        STAIRS.replace("if (n", "if (int n = 0; n"),
        STAIRS.replace(
            "if (n <= 1) return n;",
            "switch (int n = 0; n) { case 0: case 1: return n; }",
        ),
        STAIRS.replace(
            "if (n <= 1) return n;",
            "switch (n) { case 0: return 0; case 1: break; }",
        ),
        STAIRS.replace(
            "return stairs",
            "static int memo[64]; if (memo[n]) return memo[n]; return memo[n] = stairs",
        ),
        STAIRS.replace(
            "return stairs(n - 1) +",
            "static const int x = stairs(n - 1); return x +",
        ),
        STAIRS.replace("return stairs", "n--; return stairs"),
        STAIRS.replace(" + ", " and "),
        STAIRS.replace("stairs(n - 1) +", "n == 3 ? stairs(n - 1) :"),
        STAIRS.replace("n <= 1", "n <= 1u"),
        STAIRS.replace("n <= 1", "n == 0"),
        STAIRS.replace("n <= 1", "n <= 1 || n > 4"),
        STAIRS
            .replace("int n", "unsigned n")
            .replace("n <= 1", "n < 1"),
        "int tree(int n, int i) { return n < 2 ? i : tree(n-1,2*i) + tree(n-1,2*i+1); }".into(),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}
