//! Direct, eager recursion in JavaScript and TypeScript.
use nyx_scanner::ast::run_rules_on_bytes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config, PerformanceMode};
use std::path::Path;

const JS: &str = "perf.javascript.overlapping_recursion";
const TS: &str = "perf.typescript.overlapping_recursion";
const DECL: &str = "export default function stairs(n) {
    if (n <= 1) return 1;
    return stairs(n - 1) + stairs(n - 2);
}";
const ARROW: &str = "export const stairs = (n: number): number =>
    n < 2 ? 1 : stairs(n - 1) + stairs(n - 2);";

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn review(path: &str, src: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new(path), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.ends_with(".overlapping_recursion"))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

#[test]
fn exported_declaration_and_arrow_prove_the_same_overlap_in_full_review() {
    for (path, src, id) in [("stairs.js", DECL, JS), ("stairs.ts", ARROW, TS)] {
        let mut cfg = full();
        for mode in [AnalysisMode::Cfg, AnalysisMode::Taint, AnalysisMode::Full] {
            cfg.scanner.mode = mode;
            let hits = review(path, src, &cfg);
            assert_eq!(hits.len(), 1, "{path} {mode:?}");
            let d = &hits[0];
            assert_eq!(d.id, id);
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
                    &src[branch.span.start as usize..branch.span.end as usize],
                    format!("stairs(n - {})", i + 1)
                );
            }
        }
        cfg.scanner.mode = AnalysisMode::Ast;
        assert!(review(path, src, &cfg).is_empty());
        cfg.scanner.mode = AnalysisMode::Full;
        cfg.analysis.disabled_rules.push(id.to_owned());
        assert!(review(path, src, &cfg).is_empty());
        for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
            let mut cfg = Config::default();
            cfg.advisory.database = true;
            cfg.advisory.performance = mode;
            assert!(review(path, src, &cfg).is_empty());
        }
    }
}

#[test]
fn strict_comparisons_grid_pascal_and_immediate_duplicates() {
    let src = r#"
const grid = (x, y) => x === 0 || y === 0 ? 1 : grid(x-1, y) + grid(x, y-1);
function choose(n, k) {
    if (k !== 0 && k !== n) { return choose(n-1, k-1) + choose(n-1, k); }
    else return 1;
}
const duplicate = n => {
    if (n < 1) { return 1; }
    const a = duplicate(n-1), b = duplicate(n-1);
    return a + b;
};
const split = n => (n === 0 ? 0 : n === 1 ? 1 : split(n-1) + split(n-2));
"#;
    for path in ["series.jsx", "series.tsx"] {
        let hits = review(path, src, &full());
        let expected = [
            ("grid", vec!["x - 1", "y - 1"]),
            ("choose", vec!["n - 2", "k - 1"]),
            ("duplicate", vec!["n - 1"]),
            ("split", vec!["n - 3"]),
        ];
        assert_eq!(hits.len(), expected.len(), "{path} {hits:?}");
        for (d, (name, common)) in hits.iter().zip(expected) {
            let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
            assert_eq!(work.function, name);
            let proof = work.recursion.as_ref().unwrap();
            assert_eq!(proof.shared_arguments, common);
            for route in &proof.paths {
                assert_eq!(route.len(), if name == "duplicate" { 1 } else { 2 });
                for (i, param) in proof.parameters.iter().enumerate() {
                    let steps: u32 = route.iter().map(|&j| proof.branches[j].decrements[i]).sum();
                    assert_eq!(common[i], format!("{param} - {steps}"));
                }
            }
        }
    }
}

#[test]
fn reject_shadowed_wrapped_and_reassigned_bindings() {
    for src in [
        format!("{DECL}\nstairs = memoize(stairs);"),
        format!("{DECL}\nif (enabled) {{ stairs = other; }}"),
        format!("{DECL}\nfunction stairs(n) {{ return n; }}"),
        format!("import {{ other as stairs }} from './other';\n{DECL}"),
        "function f(f) { if (f <= 1) return f; return f(f-1) + f(f-2); }".into(),
        DECL.replace("return stairs", "const stairs = other; return stairs"),
        "function f(n) { if (n <= 1) return n; else { const n = 3; return f(n-1) + f(n-2); } }"
            .into(),
        "const f = memoize(n => n <= 1 ? n : f(n-1) + f(n-2));".into(),
        "let f = n => n < 2 ? n : f(n-1) + f(n-2);".into(),
        "const f = async n => n < 2 ? n : f(n-1) + f(n-2);".into(),
        "function* f(n) { if(n < 2) return n; return f(n-1) + f(n-2); }".into(),
        "function f(n) { if (n < 2) return n; return f?.(n-1) + f?.(n-2); }".into(),
    ] {
        for path in ["binding.js", "binding.ts"] {
            assert!(review(path, &src, &full()).is_empty(), "{path} {src}");
        }
    }
}

#[test]
fn respect_explicit_jsdoc_types_in_javascript() {
    let src = r#"
/** @param {number} n */
export function steps(n) { return n < 2 ? n : steps(n-1) + steps(n-2); }
/** @param {string} n */
export function str(n) { return n < 2 ? n : str(n-1) + str(n-2); }
/** @param {number[]} n */
const list = n => n < 2 ? n : list(n-1) + list(n-2);
"#;
    let hits = review("docs.js", src, &full());
    assert_eq!(hits.len(), 1, "{hits:?}");
    let work = hits[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert_eq!(work.function, "steps");
}

#[test]
fn reject_cache_disjoint_arguments_short_circuit_and_small_domains() {
    let src = r#"
function memo(n) {
    if (n < 2) return 1;
    if (cache[n] !== undefined) return cache[n];
    return cache[n] = memo(n-1) + memo(n-2);
}
function tree(n, p) {
    if (n === 0) return 1;
    return tree(n-1, 2*p) + tree(n-1, 2*p+1);
}
const gap = n => n === 0 ? 1 : gap(n-1) + gap(n-2);
const cap = n => n < 2 || n > 4 ? n : cap(n-1) + cap(n-2);
const lazy = n => n < 2 ? n : lazy(n-1) || lazy(n-2);
const missing = n => missing(n-1) + missing(n-2);
const either = n => n < 2 ? n : n % 2 ? either(n-1) : either(n-2);
const fractional = n => n <= 1 ? n : fractional(n-0.5) + fractional(n-1);
const octal = n => n <= 1 ? n : octal(n-010) + octal(n-1);
function once(n) { if (n < 2) return n; const a = once(n-1); return a + a; }
"#;
    for path in ["limits.js", "limits.ts"] {
        assert!(review(path, src, &full()).is_empty(), "{path}");
    }
}

#[test]
fn typescript_requires_numeric_annotations_and_simple_parameters() {
    let src = r#"
export function valid(n: number): number {
    if (n === 0) return 0;
    if (n === 1) return 1;
    const first: number = valid(n-1);
    return first + valid(n-2);
}
const typed: (value: number) => number = n => n < 2 ? n : typed(n-1) + typed(n-2);
function narrow(n: 0 | 1 | 2) { return n <= 1 ? n : narrow(n-1) + narrow(n-2); }
function text(n: string) { return n <= 1 ? n : text(n-1) + text(n-2); }
function result(n: number): string { return n < 2 ? n : result(n-1) + result(n-2); }
function opaque(n: any) { return n < 2 ? n : opaque(n-1) + opaque(n-2); }
function defaults(n: number = 4) { return n <= 1 ? n : defaults(n-1) + defaults(n-2); }
function optional(n?: number) { return n <= 1 ? n : optional(n-1) + optional(n-2); }
function overloaded(n: 0 | 1 | 2): number;
function overloaded(n: number): number { return n < 2 ? n : overloaded(n-1) + overloaded(n-2); }
const bounded: (n: 0 | 1 | 2) => number = n => n < 2 ? n : bounded(n-1) + bounded(n-2);
"#;
    let hits = review("numbers.ts", src, &full());
    assert_eq!(hits.len(), 2, "{hits:?}");
    for (d, name) in hits.iter().zip(["valid", "typed"]) {
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(work.function, name);
    }
}
