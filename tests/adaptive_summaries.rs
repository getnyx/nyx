//! Synthetic color propagation through pure selectors. The process-wide
//! analysis options are changed only within this one sequential test.
use nyx_scanner::{
    ast::extract_all_summaries_from_bytes,
    commands::scan::{Diag, scan_with_index_parallel},
    database::index::Indexer,
    scan_no_index,
    utils::{
        analysis_options::{self, AnalysisOptions},
        config::{AnalysisMode, CapName, Config, ConfigLabelRule, RuleKind},
    },
};
use std::{collections::BTreeSet, fs};

fn config() -> Config {
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Taint;
    cfg.scanner.read_vcsignore = false;
    cfg.performance.worker_threads = Some(1);
    for lang in [
        "python",
        "javascript",
        "typescript",
        "rust",
        "go",
        "java",
        "c",
        "cpp",
        "ruby",
        "php",
    ] {
        let rules = &mut cfg.analysis.languages.entry(lang.into()).or_default().rules;
        for (name, kind) in [("paint", RuleKind::Source), ("observe", RuleKind::Sink)] {
            rules.push(ConfigLabelRule {
                matchers: vec![name.into()],
                kind,
                cap: CapName::HtmlEscape,
                case_sensitive: true,
            });
        }
    }
    cfg
}

fn observations(diags: Vec<Diag>) -> BTreeSet<usize> {
    diags
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| d.line)
        .collect()
}

fn enable(adaptive_summaries: bool) {
    analysis_options::reinstall(AnalysisOptions {
        adaptive_summaries,
        ..Default::default()
    });
}

#[test]
fn selector_returns_follow_caller_arguments_and_indexed_edits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let db = temp.path().join("index.sqlite");
    let cfg = config();
    enable(true);
    all_languages(&cfg);
    let fresh = || observations(scan_no_index(&root, &cfg).unwrap());
    let indexed = || {
        observations(
            scan_with_index_parallel("adaptive", Indexer::init(&db).unwrap(), &cfg, false, &root)
                .unwrap(),
        )
    };
    let js = r#"function choose(a, b, x, y) {
    if (a) {
        if (b) { return y; } else { return x; }
    } else {
        if (b) { return x; } else { return y; }
    }
}
function trial(p, q) {
    const x = paint();
    const y = 'grey';
    const a = choose(p, p, x, y);
    observe(a);
    const b = choose(p, q, x, y);
    observe(b);
    const c = choose(true, false, x, y);
    observe(c);
    const d = choose(false, false, x, y);
    observe(d);
    const e = choose(p, p, y, x);
    observe(e);
    observe(x);
    observe(y);
}"#;
    let path = root.join("colors.js");
    fs::write(&path, js).unwrap();
    enable(false);
    let baseline = fresh();
    assert_eq!(baseline, BTreeSet::from([12, 14, 16, 18, 20, 21]));
    assert_eq!(indexed(), baseline);
    enable(true);
    let expected = BTreeSet::from([14, 16, 20, 21]);
    let (_, summaries, ..) =
        extract_all_summaries_from_bytes(js.as_bytes(), &path, &cfg, None).unwrap();
    let (_, helper) = summaries
        .iter()
        .find(|(key, _)| key.name == "choose")
        .unwrap();
    assert!(helper.selector.is_some());
    assert_eq!(fresh(), expected);
    assert_eq!(indexed(), expected);
    assert_eq!(indexed(), expected);
    fs::write(
        &path,
        js.replace("choose(p, p, x, y)", "choose(p, q, x, y)"),
    )
    .unwrap();
    assert_eq!(indexed(), BTreeSet::from([12, 14, 16, 20, 21]));
    assert_eq!(indexed(), fresh());
    enable(false);
    assert_eq!(indexed(), baseline);
    fs::remove_file(&path).unwrap();

    enable(true);
    // Type annotations preserve the selector.
    let typed = js.replace(
        "a, b, x, y) {",
        "a: boolean, b: boolean, x: string, y: string) {",
    );
    let typed_path = root.join("colors.ts");
    fs::write(&typed_path, &typed).unwrap();
    assert_eq!(fresh(), expected);
    fs::remove_file(typed_path).unwrap();
    // A parameter can shadow a module-level selector.
    let shadowed = root.join("shadow.py");
    fs::write(
        &shadowed,
        r#"def choose(a, x, y):
    if a:
        return x
    return y
def trial(choose):
    x = paint()
    y = 'grey'
    value = choose(False, x, y)
    observe(value)
"#,
    )
    .unwrap();
    assert_eq!(fresh(), BTreeSet::from([9]));
    fs::remove_file(shadowed).unwrap();

    // A warm index must see a change to a guard in another file.
    let palette = root.join("palette.py");
    let reader = root.join("reader.py");
    let helper = "def choose(a, x, y):\n    if a:\n        return x\n    return y\n";
    fs::write(&palette, helper).unwrap();
    fs::write(
        &reader,
        r#"from palette import choose
def trial():
    x = paint()
    y = 'grey'
    a = choose(False, x, y)
    observe(a)
    b = choose(True, x, y)
    observe(b)
"#,
    )
    .unwrap();
    assert_eq!(fresh(), BTreeSet::from([8]));
    assert_eq!(indexed(), fresh());
    fs::write(&palette, helper.replace("if a", "if not a")).unwrap();
    assert_eq!(indexed(), BTreeSet::from([6]));
    assert_eq!(indexed(), fresh());
    fs::remove_file(palette).unwrap();
    fs::remove_file(reader).unwrap();

    let py = r#"def choose(a, b, x, y):
    if a:
        if b:
            return y
        else:
            return x
    else:
        if b:
            return x
        else:
            return y

def trial(p):
    x = paint()
    y = 'grey'
    f = False
    a = choose(p, p, x, y)
    observe(a)
    b = choose(f, False, x, y)
    observe(b)
    c = choose(True, f, x, y)
    observe(c)
"#;
    fs::write(root.join("colors.py"), py).unwrap();
    // Unknown Python objects may have a stateful __bool__ method.
    assert_eq!(fresh(), BTreeSet::from([18, 22]));
    // Even a capped recursive batch can use the local selector's exact return edges.
    let cycle = py.split("def trial").next().unwrap().to_owned()
        + r#"def trial(p):
    x = paint()
    y = 'grey'
    a = choose(False, False, x, y)
    observe(a)
    b = choose(False, True, x, y)
    observe(b)
    c = choose(True, False, x, y)
    observe(c)
    d = choose(True, True, x, y)
    observe(d)
    return again(p)
"#;
    fs::write(
        root.join("colors.py"),
        "from peer import again\n".to_string() + &cycle,
    )
    .unwrap();
    fs::write(
        root.join("peer.py"),
        "from colors import trial\ndef again(p):\n    return trial(p)\n",
    )
    .unwrap();
    nyx_scanner::commands::scan::set_scc_fixpoint_cap_override(1);
    let capped = fresh();
    nyx_scanner::commands::scan::set_scc_fixpoint_cap_override(0);
    let expected = BTreeSet::from([20, 22]);
    assert_eq!(capped, expected);
    assert_eq!(fresh(), expected);
    assert!(nyx_scanner::commands::scan::last_scc_max_iterations() > 0);
    assert_eq!(indexed(), expected);
    assert_eq!(indexed(), expected);
}

// One inert marker and two control calls. Inverting the guard and
// swapping the leaves must preserve the answer. Swapping only the
// leaves is a one-decision change that must reverse both call results.
fn all_languages(cfg: &Config) {
    let cases = [
        (
            "py",
            "def choose(a, x, y):\n    BODY\ndef trial():\n    x = paint()\n    y = 'grey'\n    first = choose(False, x, y)\n    observe(first)\n    second = choose(True, x, y)\n    observe(second)\n",
        ),
        (
            "js",
            "function choose(a, x, y) { BODY }\nfunction trial() {\nconst x = paint();\nconst y = 'grey';\nconst first = choose(false, x, y);\nobserve(first);\nconst second = choose(true, x, y);\nobserve(second);\n}",
        ),
        (
            "ts",
            "function choose(a: boolean, x: string, y: string) { BODY }\nfunction trial() {\nconst x = paint();\nconst y = 'grey';\nconst first = choose(false, x, y);\nobserve(first);\nconst second = choose(true, x, y);\nobserve(second);\n}",
        ),
        (
            "java",
            r#"class Colors {
static String choose(boolean a, String x, String y) { BODY }
static void trial() {
String x = paint();
String y = "grey";
String first = choose(false, x, y);
observe(first);
String second = choose(true, x, y);
observe(second);
}
}"#,
        ),
        (
            "rs",
            r#"fn choose(a: bool, x: String, y: String) -> String { BODY }
fn trial() {
let x = paint();
let y = String::new();
let first = choose(false, x, y);
observe(first);
let z = paint();
let w = String::new();
let second = choose(true, z, w);
observe(second);
}"#,
        ),
        (
            "go",
            r#"package colors
func choose(a bool, x string, y string) string { BODY }
func trial() {
x := paint()
y := "grey"
first := choose(10 == 20, x, y)
observe(first)
second := choose(10 == 10, x, y)
observe(second)
}"#,
        ),
        (
            "c",
            r#"const char *choose(int a, const char *x, const char *y) { BODY }
void trial(void) {
const char *x = paint();
const char *y = "grey";
const char *first = choose(0, x, y);
observe(first);
const char *second = choose(1, x, y);
observe(second);
}"#,
        ),
        (
            "cpp",
            r#"const char *choose(bool a, const char *x, const char *y) { BODY }
void trial() {
const char *x = paint();
const char *y = "grey";
const char *first = choose(false, x, y);
observe(first);
const char *second = choose(true, x, y);
observe(second);
}"#,
        ),
        (
            "rb",
            r#"def choose(a, x, y)
  BODY
end
def trial()
  x = paint()
  y = "grey"
  first = choose(false, x, y)
  observe(first)
  second = choose(true, x, y)
  observe(second)
end"#,
        ),
        (
            "php",
            r#"<?php
function choose($a, $x, $y) { BODY }
function trial() {
$x = paint();
$y = "grey";
$first = choose(false, $x, $y);
observe($first);
$second = choose(true, $x, $y);
observe($second);
}"#,
        ),
    ];
    let mut failures = Vec::new();
    for (ext, src) in cases {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(format!("colors.{ext}"));
        let forms: &[&str] = match ext {
            "py" => &[
                "if A:\n        return X\n    return Y",
                "return X if A else Y",
            ],
            "rb" => &[
                "if A\n    return X\n  end\n  return Y",
                "A ? X : Y",
                "if A\n    X\n  else\n    Y\n  end",
            ],
            "rs" => &[
                "if A { return X; } return Y;",
                "if A { X } else { Y }",
                "return if A { X } else { Y };",
            ],
            "go" => &[
                "if A { return X }; return Y",
                "if A { return X } else { return Y }",
            ],
            _ => &["if (A) { return X; } return Y;", "return A ? X : Y;"],
        };
        let (guard, negated, x, y) = match ext {
            "py" => ("a", "not a", "x", "y"),
            "php" => ("$a", "!$a", "$x", "$y"),
            _ => ("a", "!a", "x", "y"),
        };

        // All forms use the same single guard and parameter order.
        let mut original = None;
        let mut reversed = None;
        for form in forms {
            for (kind, test, yes, no, wanted) in [
                ("base", guard, x, y, "second"),
                ("equivalent", negated, y, x, "second"),
                ("neighbor", guard, y, x, "first"),
            ] {
                let body = form.replace('A', test).replace('X', yes).replace('Y', no);
                let code = src.replace("BODY", &body);
                fs::write(&path, &code).unwrap();
                let (_, summaries, ..) =
                    extract_all_summaries_from_bytes(code.as_bytes(), &path, cfg, None).unwrap();
                let selector = summaries
                    .iter()
                    .find(|(k, _)| k.name == "choose")
                    .and_then(|(_, s)| s.selector.as_ref());
                let expected = code
                    .lines()
                    .position(|line| line.contains("observe(") && line.contains(wanted))
                    .unwrap()
                    + 1;
                let observed = observations(scan_no_index(root.path(), cfg).unwrap());
                let reference = if wanted == "second" {
                    &mut original
                } else {
                    &mut reversed
                };
                let matches =
                    selector.is_some_and(|s| reference.get_or_insert_with(|| s.clone()) == s);
                if !matches || observed != BTreeSet::from([expected]) {
                    failures.push(format!(
                        "{ext} {kind} {body:?}: selector {selector:?} expected {expected} observed {observed:?}"
                    ));
                }
            }
        }
        if original == reversed {
            failures.push(format!(
                "{ext}: swapping leaves did not change {original:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
