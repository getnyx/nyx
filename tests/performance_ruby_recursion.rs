//! Ruby witnesses need direct calls and Integer checks on the whole tuple.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const RULE: &str = "perf.ruby.overlapping_recursion";
const STAIRS: &str = r#"def stairs(n)
  raise ArgumentError unless n.is_a?(Integer)
  return n if n < 2
  stairs(n - 1) + self.stairs(n - 2)
end
"#;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn review(src: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("steps.rb"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn type_guards_are_outside_the_two_recursive_paths() {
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
        for (i, expected) in ["stairs(n - 1)", "self.stairs(n - 2)"].iter().enumerate() {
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
fn singleton_calls_locals_and_integer_base_cases_preserve_argument_positions() {
    let src = r#"module Paths
  def self.grid(x, y)
    return unless x.is_a?(Integer) && y.is_a?(Integer)
    x == 0 || y == 0 ? 1 : grid(x-1, y) + self.grid(x, y-1)
  end
end
def choose(n, k)
  return nil unless n.kind_of?(Integer)
  return nil unless k.kind_of?(Integer)
  if k == 0 || k == n
    return 1
  end
  choose(n-1, k-1) + choose(n-1, k)
end
def twice(n)
  return 0 if !n.instance_of?(Integer)
  unless n > 0
    1
  else
    a = twice(n-1)
    b = twice(n-1)
    return a + b
  end
end
def split(n)
  return unless ::Integer === n
  case n
  when 0, 1 then n
  else split(n-1) + split(n-2)
  end
end
def steps(n)
  return unless n.is_a?(Integer)
  return 1 unless n >= 3
  steps(n-1) + steps(n-2) + steps(n-3)
end
"#;
    let hits = review(src, &full());
    let expected = [
        ("Paths.grid", vec!["x - 1", "y - 1"]),
        ("choose", vec!["n - 2", "k - 1"]),
        ("twice", vec!["n - 1"]),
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
        for route in &proof.paths {
            assert_eq!(route.len(), if name == "twice" { 1 } else { 2 });
            for (i, param) in proof.parameters.iter().enumerate() {
                let steps: u32 = route.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                assert_eq!(common[i], format!("{param} - {steps}"));
            }
        }
    }
}

#[test]
fn reject_ambiguous_dispatch_wrappers_and_memoization() {
    for src in [
        format!("{STAIRS}\nclass Object; def stairs(n); 1; end; end"),
        STAIRS.replace("self.", "other."),
        STAIRS.replace("self.", "self&."),
        STAIRS.replace("self.", "Other."),
        STAIRS.replace("self.stairs(n - 2)", "send(:stairs, n - 2)"),
        STAIRS.replace("self.stairs(n - 2)", "stairs(n - 2) { 1 }"),
        STAIRS.replace("stairs(n - 1)", "@cache[n] ||= stairs(n - 1)"),
        STAIRS.replace("return n if", "return @cache[n] if @cache[n]; return n if"),
        format!("{STAIRS}memoize :stairs"),
        format!("{STAIRS}def stairs(n); 0; end"),
        format!("{STAIRS}alias stairs cached"),
        format!("{STAIRS}define_method(:stairs) {{ |n| n }}"),
        format!("class Paths\n{STAIRS}end"),
        format!(
            "class Paths < Base\n{}end",
            STAIRS.replace("def stairs", "def self.stairs")
        ),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn reject_unchecked_parameters_and_non_integral_or_unbounded_steps() {
    for src in [
        STAIRS.replace("raise ArgumentError unless n.is_a?(Integer)", ""),
        STAIRS.replace("is_a?(Integer)", "is_a?(Numeric)"),
        STAIRS.replace("n.is_a?", "other.is_a?"),
        STAIRS.replace("n.is_a?(Integer)", "n === Integer"),
        STAIRS.replace("unless n", "if n"),
        STAIRS.replace("raise ArgumentError", "warn"),
        STAIRS.replace("n.is_a?(Integer)", "n.is_a?(Integer) || n < 1"),
        STAIRS.replace("n.is_a?(Integer)", "n.is_a?(Integer) { true }"),
        format!("Integer = Numeric\n{STAIRS}"),
        format!("def is_a?(type); true; end\n{STAIRS}"),
        format!("def raise(e); nil; end\n{STAIRS}"),
        STAIRS.replace("def stairs(n)", "def stairs(n = 3)"),
        STAIRS.replace("def stairs(n)", "def stairs(*n)"),
        STAIRS.replace("n - 1", "n: n - 1"),
        STAIRS.replace("n - 1", "*[n - 1]"),
        STAIRS.replace("n - 1", "n - 1.0"),
        STAIRS.replace("n - 1", "n - 010"),
        STAIRS.replace("n - 1", "n - 33"),
        STAIRS.replace("n - 1", "n - 0"),
        STAIRS.replace("n - 1", "n / 2"),
        STAIRS.replace("n - 1", "n -= 1"),
        STAIRS.replace("n - 1", "n - step"),
        STAIRS.replace("n < 2", "n < 2.5"),
        STAIRS.replace("return n if", "return 1.0 if"),
        "def grid(x,y); return unless x.is_a?(Integer); return 0 if x < 2 || y < 2; grid(x-1,y) + grid(x,y-1); end".into(),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn no_witness_for_disjoint_paths_missing_boundaries_or_effects() {
    for src in [
        STAIRS.replace("return n if n < 2", ""),
        STAIRS.replace("return n if", "n if"),
        STAIRS.replace("n < 2", "n == 0"),
        STAIRS.replace("n < 2", "n == 0 || n == 2"),
        STAIRS.replace("n < 2", "n < 2 || n > 4"),
        STAIRS.replace(" + ", " || "),
        STAIRS.replace("stairs(n - 1) +", "n == 3 ? stairs(n - 1) :"),
        STAIRS.replace("stairs(n - 1)", "puts n; stairs(n - 1)"),
        STAIRS.replace("stairs(n - 1)", "n = 3; stairs(n - 1)"),
        STAIRS.replace("end", "rescue; 0; end"),
        STAIRS.replace("end", "ensure; puts n; end"),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn returning_the_integer_base_case_through_a_ternary_preserves_the_witness() {
    let src =
        "def count(n); return unless n.is_a?(Integer); n < 2 ? n : count(n-1) + count(n-2); end";
    let hits = review(src, &full());
    let [hit] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    let evidence = hit.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(
        evidence.recursion.as_ref().unwrap().shared_arguments,
        ["n - 3"]
    );
}
