//! A value and a separate boolean are selected by the same branch.
use nyx_scanner::{
    scan_no_index,
    utils::config::{AnalysisMode, CapName, Config, ConfigLabelRule, RuleKind},
};
use std::{collections::BTreeSet, fs};

const LANGUAGES: [(&str, &str); 10] = [
    ("py", "python"),
    ("js", "javascript"),
    ("ts", "typescript"),
    ("java", "java"),
    ("rs", "rust"),
    ("go", "go"),
    ("c", "c"),
    ("cpp", "cpp"),
    ("rb", "ruby"),
    ("php", "php"),
];

#[derive(Debug, Clone, Copy)]
enum Case {
    Original,
    Equivalent,
    Negated,
    Overwritten,
    Indirect,
    InvertedAfterJoin,
}

fn fixture(ext: &str, case: Case) -> String {
    let start = match ext {
        "py" => "def trial(flag, other):\n    ink = paint()\n    grey = 'grey'",
        "rb" => "def trial(flag, other)\n    ink = paint()\n    grey = 'grey'",
        "php" => "<?php\nfunction trial($flag, $other) {\n    $ink = paint(); $grey = 'grey';",
        "js" | "ts" => {
            "function trial(flag, other) {\n    const ink = paint(); const grey = 'grey';\n    let color; let chosen;"
        }
        "java" => {
            "class Colors { static void trial(boolean flag, boolean other) {\n    String ink = paint(); String grey = \"grey\";\n    String color; boolean chosen;"
        }
        "go" => {
            "package colors\nfunc trial(flag, other bool) {\n    ink := paint(); grey := \"grey\"\n    var color string; var chosen bool"
        }
        "rs" => {
            "fn trial(flag: bool, other: bool) {\n    let ink = paint(); let grey = \"grey\";\n    let color; let mut chosen;"
        }
        "c" => {
            "void trial(int flag, int other) {\n    int ink = paint(); int grey = 0;\n    int color; int chosen;"
        }
        "cpp" => {
            "void trial(bool flag, bool other) {\n    int ink = paint(); int grey = 0;\n    int color; bool chosen;"
        }
        _ => unreachable!(),
    };
    let (yes, no) = match ext {
        "py" => ("True", "False"),
        "c" => ("1", "0"),
        _ => ("true", "false"),
    };
    let prefix = if ext == "php" { "$" } else { "" };
    let negate = if ext == "py" { "not " } else { "!" };
    let semi = if matches!(ext, "py" | "rb" | "go") {
        ""
    } else {
        ";"
    };
    let branch = |test: &str, left: &str, right: &str| match ext {
        "py" => format!("    if {test}:\n        {left}\n    else:\n        {right}\n"),
        "rb" => format!("    if {test}\n        {left}\n    else\n        {right}\n    end\n"),
        "go" | "rs" => {
            format!("    if {test} {{\n        {left}\n    }} else {{\n        {right}\n    }}\n")
        }
        _ => {
            format!("    if ({test}) {{\n        {left}\n    }} else {{\n        {right}\n    }}\n")
        }
    };
    let arm = |color: &str, chosen: &str| {
        format!("{prefix}color = {prefix}{color}{semi}\n        {prefix}chosen = {chosen}{semi}")
    };
    let painted = arm("ink", yes);
    let clean = arm("grey", no);
    let mut code = format!("{start}\n");
    code += &match case {
        Case::Equivalent => branch(&format!("{negate}{prefix}flag"), &clean, &painted),
        _ => branch(&format!("{prefix}flag"), &painted, &clean),
    };
    match case {
        Case::Overwritten => code += &format!("    {prefix}chosen = {prefix}other{semi}\n"),
        Case::InvertedAfterJoin => {
            code += &format!("    {prefix}chosen = {negate}{prefix}chosen{semi}\n")
        }
        _ => {}
    }
    let guard = match case {
        Case::Negated => format!("{negate}{prefix}chosen"),
        Case::Indirect => format!("check({prefix}chosen)"),
        _ => format!("{prefix}chosen"),
    };
    let observe = format!("observe({prefix}color){semi}");
    code += &branch(&guard, &observe, &observe);
    code += match ext {
        "py" => "",
        "rb" => "end\n",
        "java" => "} }\n",
        _ => "}\n",
    };
    code
}

#[test]
fn chosen_flag_selects_the_matching_color() {
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Taint;
    cfg.scanner.read_vcsignore = false;
    cfg.performance.worker_threads = Some(1);
    for (_, lang) in LANGUAGES {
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

    let mut failures = Vec::new();
    for (ext, lang) in LANGUAGES {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(format!("colors.{ext}"));
        for case in [
            Case::Original,
            Case::Equivalent,
            Case::Negated,
            Case::Overwritten,
            Case::Indirect,
            Case::InvertedAfterJoin,
        ] {
            let code = fixture(ext, case);
            let mut calls = code
                .lines()
                .enumerate()
                .filter_map(|(i, line)| line.contains("observe(").then_some(i + 1));
            let first = calls.next().unwrap();
            let second = calls.next().unwrap();
            let expected = match case {
                Case::Original | Case::Equivalent => BTreeSet::from([first]),
                Case::Negated => BTreeSet::from([second]),
                Case::Overwritten | Case::Indirect => BTreeSet::from([first, second]),
                Case::InvertedAfterJoin => BTreeSet::from([second]),
            };
            fs::write(&path, code).unwrap();
            let observed: BTreeSet<_> = scan_no_index(root.path(), &cfg)
                .unwrap()
                .into_iter()
                .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
                .map(|d| d.line)
                .collect();
            // An optimizer may recover the inversion or lose the relationship.
            // Either way the second use must remain possible.
            let matches = if matches!(case, Case::InvertedAfterJoin) {
                observed.contains(&second)
            } else {
                observed == expected
            };
            if !matches {
                failures.push(format!(
                    "{lang} {case:?}: expected {expected:?}, observed {observed:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
