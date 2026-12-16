//! Only eager Java calls with a known target can prove repeated arguments.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const RULE: &str = "perf.java.overlapping_recursion";
const STAIRS: &str = "class Steps {
    static long stairs(int n) {
        if (n <= 1) return 1L;
        return stairs(n - 1) + Steps.stairs(n - 2);
    }
}";

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn review(src: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("Steps.java"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn static_calls_preserve_qualified_spans_and_obey_review_settings() {
    let mut cfg = full();
    for mode in [AnalysisMode::Cfg, AnalysisMode::Taint, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let hits = review(STAIRS, &cfg);
        assert_eq!(hits.len(), 1, "{mode:?}");
        let d = &hits[0];
        assert_eq!(d.id, RULE);
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, "Steps.stairs");
        assert!(work.conditional && work.work_bound.is_none() && work.trace.is_empty());
        let proof = work.recursion.as_ref().unwrap();
        assert_eq!(proof.parameters, ["n"]);
        assert_eq!(proof.shared_arguments, ["n - 3"]);
        assert_eq!(proof.paths, [vec![0, 1], vec![1, 0]]);
        assert_eq!(proof.branches.len(), 2);
        assert_eq!(work.operation_span, proof.branches[0].span);
        for (i, expected) in ["stairs(n - 1)", "Steps.stairs(n - 2)"].iter().enumerate() {
            let branch = &proof.branches[i];
            assert_eq!(branch.decrements, [(i + 1) as u32]);
            assert_eq!(
                &STAIRS[branch.span.start as usize..branch.span.end as usize],
                *expected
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
fn non_overridable_methods_locals_and_switch_boundaries() {
    let src = r#"
class Steps {
    private long grid(int x, final int y) {
        return x == 0 || y == 0 ? 1 : this.grid(x-1,y) + grid(x,y-1);
    }
    final int choose(int n, int k) {
        if (k != 0 && k != n) {
            return choose(n-1,k-1) + this.choose(n-1,k);
        } else return 1;
    }
    static long duplicate(long n) {
        if (1L > n) return 1L;
        final long a = duplicate(n-1L), b = duplicate(n-1);
        return a + b;
    }
    static int cases(int n) {
        return switch (n) {
            case 0, 1 -> n;
            default -> cases(n-1) + cases(n-2);
        };
    }
    static int split(int n) {
        switch (n) { case 0: case 1: return n; }
        return split(n-1) + split(n-2);
    }
}
final class Fib {
    int fib(int n) {
        if (n == 0) return 0;
        if (n == 1) return 1;
        var first = fib(n-1);
        return first + fib(n-2);
    }
}
"#;
    let hits = review(src, &full());
    let expected = [
        ("Steps.grid", vec!["x - 1", "y - 1"]),
        ("Steps.choose", vec!["n - 2", "k - 1"]),
        ("Steps.duplicate", vec!["n - 1"]),
        ("Steps.cases", vec!["n - 3"]),
        ("Steps.split", vec!["n - 3"]),
        ("Fib.fib", vec!["n - 3"]),
    ];
    assert_eq!(hits.len(), expected.len(), "{hits:?}");
    for (d, (name, shared)) in hits.iter().zip(expected) {
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, name);
        let proof = work.recursion.as_ref().unwrap();
        assert_eq!(proof.shared_arguments, shared);
        assert_ne!(proof.paths[0][0], proof.paths[1][0]);
        for route in &proof.paths {
            assert_eq!(route.len(), if name == "Steps.duplicate" { 1 } else { 2 });
            for (i, param) in proof.parameters.iter().enumerate() {
                let steps: u32 = route.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                assert_eq!(shared[i], format!("{param} - {steps}"));
            }
        }
    }
}

#[test]
fn skip_virtual_dispatch_overloads_shadowing_and_type_changes() {
    for src in [
        STAIRS.replace("static ", "").replace("Steps.", "this."),
        STAIRS.replace("Steps.", "Other."),
        format!("import static other.Shadows.Steps;\n{STAIRS}"),
        STAIRS.replace("static long", "static Other Steps; static long"),
        STAIRS.replace("return stairs", "Other Steps = other; return stairs"),
        STAIRS.replace(
            "static long",
            "static int stairs(long n) { return 1; } static long",
        ),
        STAIRS.replace("static long", "@Memoized static long"),
        STAIRS.replace("int n", "Integer n"),
        STAIRS.replace("int n", "double n"),
        STAIRS.replace("int n", "short n"),
        STAIRS.replace("n - 2", "n - 2L"),
        STAIRS.replace("n - 2", "n - 010"),
        STAIRS.replace("n - 2", "n--"),
        STAIRS.replace("return stairs", "else n = 3; return stairs"),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_cached_disjoint_and_insufficiently_guarded_calls() {
    let src = r#"
class Steps {
    static int[] cache;
    static int memo(int n) {
        if (n < 2) return n;
        if (cache[n] != 0) return cache[n];
        return cache[n] = memo(n-1) + memo(n-2);
    }
    static int either(int n) {
        if (n < 2) return n;
        return n % 2 == 0 ? either(n-1) : either(n-2);
    }
    static int once(int n) {
        if (n < 2) return 1;
        int first = once(n-1);
        return first + first;
    }
    static int tree(int n, int i) { return n < 2 ? i : tree(n-1,2*i) + tree(n-1,2*i+1); }
    static int gap(int n) { return n == 0 ? n : gap(n-1) + gap(n-2); }
    static int cap(int n) { return n < 2 || n > 4 ? n : cap(n-1) + cap(n-2); }
    static int missing(int n) { return missing(n-1) + missing(n-2); }
    static int fallthrough(int n) {
        switch (n) {
            case 0: return 0;
            case 1:
            default: return fallthrough(n-1) + fallthrough(n-2);
        }
    }
}
"#;
    assert!(review(src, &full()).is_empty());
}
