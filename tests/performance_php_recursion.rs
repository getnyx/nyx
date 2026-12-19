//! PHP recurrence witnesses must survive name resolution and integer checks.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const RULE: &str = "perf.php.overlapping_recursion";
const STAIRS: &str = r#"<?php
namespace Example;
function stairs(int $n): int {
    if ($n <= 1) return 1;
    return Stairs($n - 1) + \Example\STAIRS($n - 2);
}
"#;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn review(src: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("steps.php"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn qualified_case_insensitive_calls_preserve_spans_and_obey_review_settings() {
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
        assert_eq!(proof.parameters, ["$n"]);
        assert_eq!(proof.shared_arguments, ["$n - 3"]);
        assert_eq!(proof.paths, [vec![0, 1], vec![1, 0]]);
        assert_eq!(proof.branches.len(), 2);
        assert_eq!(work.operation_span, proof.branches[0].span);
        for (i, expected) in ["Stairs($n - 1)", r"\Example\STAIRS($n - 2)"]
            .iter()
            .enumerate()
        {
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
fn eager_locals_match_and_fixed_method_dispatch_yield_concrete_arguments() {
    let src = r#"<?php
class Paths {
    private function grid(int $x, int $y): int {
        return $x === 0 || $y === 0 ? 1 : $this->grid($x-1,$y) + $this->grid($x,$y-1);
    }
    final public function choose(int $n, int $k): int {
        if ($k !== 0 && $k !== $n) {
            return $this->choose($n-1,$k-1) + $this->choose($n-1,$k);
        } else return 1;
    }
    public static function duplicate(int $n): int {
        if (1 > $n) return 1;
        $a = self::duplicate($n-1);
        $b = Paths::duplicate($n-1);
        return $a + $b;
    }
}
final class Steps {
    function count(int $n): int {
        return match ($n) {
            0, 1 => $n,
            default => $this->count($n-1) + $this->count($n-2),
        };
    }
}
function split(int $n): int {
    if ($n === 0) { return 0; }
    if ($n === 1) { return 1; }
    return split($n-1) + split($n-2);
}
"#;
    let hits = review(src, &full());
    let expected = [
        ("Paths::grid", vec!["$x - 1", "$y - 1"]),
        ("Paths::choose", vec!["$n - 2", "$k - 1"]),
        ("Paths::duplicate", vec!["$n - 1"]),
        ("Steps::count", vec!["$n - 3"]),
        ("split", vec!["$n - 3"]),
    ];
    assert_eq!(hits.len(), expected.len(), "{hits:?}");
    for (d, (name, common)) in hits.iter().zip(expected) {
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, name);
        let proof = work.recursion.as_ref().unwrap();
        assert_eq!(proof.shared_arguments, common);
        assert_ne!(proof.paths[0][0], proof.paths[1][0]);
        for route in &proof.paths {
            assert_eq!(route.len(), if name == "Paths::duplicate" { 1 } else { 2 });
            for (i, param) in proof.parameters.iter().enumerate() {
                let steps: u32 = route.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                assert_eq!(common[i], format!("{param} - {steps}"));
            }
        }
    }
}

#[test]
fn skip_unproven_targets_and_incompatible_signatures_or_arguments() {
    for src in [
        STAIRS.replace(r"\Example\STAIRS", r"\stairs"),
        STAIRS.replace(r"\Example\STAIRS", r"\Other\stairs"),
        STAIRS.replace("return Stairs", "return $stairs"),
        STAIRS.replace("return Stairs", "return Other::stairs"),
        STAIRS.replace("function stairs", "#[Memoized] function stairs"),
        STAIRS.replace("function stairs", "function &stairs"),
        STAIRS.replace("int $n", "int &$n"),
        STAIRS.replace("int $n", "$n"),
        STAIRS.replace("int $n", "?int $n"),
        STAIRS.replace("int $n", "int|float $n"),
        STAIRS.replace(": int", ": float"),
        STAIRS.replace("int $n", "int ...$n"),
        STAIRS.replace("$n - 1", "n: $n - 1"),
        STAIRS.replace("$n - 1", "...[$n - 1]"),
        STAIRS.replace("$n - 1", "$n - 010"),
        STAIRS.replace("$n - 1", "$N - 1"),
        STAIRS.replace("$n - 1", "$n--"),
        STAIRS.replace("return Stairs", "else $n = 3; return Stairs"),
        format!("{STAIRS} function STAIRS(int $n): int {{ return 0; }}"),
    ] {
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_virtual_late_static_and_dynamic_method_calls() {
    for (modifier, receiver) in [
        ("public", "$this->"),
        ("private", "$other->"),
        ("private", ""),
        ("private", "$this->$"),
        ("public static", "static::"),
        ("public static", "parent::"),
        ("public static", "Other::"),
        ("public static", "$class::"),
    ] {
        let src = format!(
            "<?php class Steps {{ {modifier} function fib(int $n): int {{
            if ($n < 2) return 1;
            return {receiver}fib($n-1) + {receiver}fib($n-2);
        }} }}"
        );
        assert!(review(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_memoization_disjoint_paths_and_incomplete_boundaries() {
    let src = r#"<?php
function memo(int $n): int {
    static $cache = [];
    if ($n < 2) return $n;
    return $cache[$n] ??= memo($n-1) + memo($n-2);
}
function either(int $n): int {
    if ($n < 2) return $n;
    return $n % 2 === 0 ? either($n-1) : either($n-2);
}
function split(int $n): int {
    if ($n < 2) return $n;
    return match ($n) { 2 => split($n-1), default => split($n-2) };
}
function shorted(int $n): int {
    if ($n < 2) return $n;
    return shorted($n-1) && shorted($n-2);
}
function tree(int $n, int $i): int {
    return $n < 2 ? $i : tree($n-1,2*$i) + tree($n-1,2*$i+1);
}
function gap(int $n): int { return $n === 0 ? $n : gap($n-1) + gap($n-2); }
function cap(int $n): int { return $n < 2 || $n > 4 ? $n : cap($n-1) + cap($n-2); }
function missing(int $n): int { return missing($n-1) + missing($n-2); }
"#;
    assert!(review(src, &full()).is_empty());
}
