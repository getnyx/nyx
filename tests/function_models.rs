#![cfg(unix)]

use assert_cmd::{Command, cargo::cargo_bin_cmd};
use serde_json::Value;
use std::{fs, path::Path};

const CASES: [(&str, &str, &str); 10] = [
    (
        "python",
        "py",
        "def colors():\n    x = paint()\n    y = 'grey'\n    a = blend(x,y)\n    observe(a)\n    b = blend(y,x)\n    observe(b)\n",
    ),
    (
        "ruby",
        "rb",
        "def colors()\n    x = paint()\n    y = 'grey'\n    a = blend(x,y)\n    observe(a)\n    b = blend(y,x)\n    observe(b)\nend",
    ),
    (
        "php",
        "php",
        "<?php function colors(){\n$x = paint();\n$y = 'grey';\n$a = blend($x,$y);\nobserve($a);\n$b = blend($y,$x);\nobserve($b);\n}",
    ),
    (
        "javascript",
        "js",
        "function colors(){\nconst x = paint();\nconst y = 'grey';\nconst a = blend(x,y);\nobserve(a);\nconst b = blend(y,x);\nobserve(b);\n}",
    ),
    (
        "typescript",
        "ts",
        "function colors(){\nconst x = paint();\nconst y = 'grey';\nconst a = blend(x,y);\nobserve(a);\nconst b = blend(y,x);\nobserve(b);\n}",
    ),
    (
        "java",
        "java",
        "class Colors { static void colors(){\nString x = paint();\nString y = \"grey\";\nString a = blend(x,y);\nobserve(a);\nString b = blend(y,x);\nobserve(b);\n}}",
    ),
    (
        "go",
        "go",
        "package colors; func colors(){\nx := paint()\ny := \"grey\"\na := blend(x,y)\nobserve(a)\nb := blend(y,x)\nobserve(b)\n}",
    ),
    (
        "c",
        "c",
        "void colors(void){\nint x = paint();\nint y = 0;\nint a = blend(x,y);\nobserve(a);\nint b = blend(y,x);\nobserve(b);\n}",
    ),
    (
        "cpp",
        "cpp",
        "void colors(){\nint x = paint();\nint y = 0;\nint a = blend(x,y);\nobserve(a);\nint b = blend(y,x);\nobserve(b);\n}",
    ),
    (
        "rust",
        "rs",
        "fn colors(){\nlet x = paint();\nlet y = 0;\nlet a = blend(x,y);\nobserve(a);\nlet b = blend(y,x);\nobserve(b);\n}",
    ),
];

fn nyx(home: &Path) -> Command {
    let mut cmd = cargo_bin_cmd!("nyx");
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG");
    cmd
}

fn write_local_rules(home: &Path) {
    let mut rules = String::new();
    for (lang, _, _) in CASES {
        for (name, kind) in [("paint", "source"), ("observe", "sink")] {
            rules += &format!(
                "[[analysis.languages.{lang}.rules]]\nmatchers=['{name}']\nkind='{kind}'\ncap='html_escape'\n"
            );
        }
    }
    let output = nyx(home).args(["config", "path"]).assert().success();
    let dir = std::str::from_utf8(&output.get_output().stdout)
        .unwrap()
        .trim();
    fs::write(Path::new(dir).join("nyx.local"), rules).unwrap();
}

fn scan(home: &Path, root: &Path, index: &str, trust_project: bool) -> (Value, Value) {
    let report_dir = tempfile::tempdir_in(home).unwrap();
    let report = report_dir.path().join("gaps.json");
    let mut command = nyx(home);
    command.arg("scan").arg(root);
    if trust_project {
        command.arg("--trust-project-config");
    }
    let result = command
        .args([
            "--index",
            index,
            "--no-verify",
            "--format",
            "json",
            "--all",
            "--model-gaps",
        ])
        .arg(&report)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let findings: Value = serde_json::from_slice(&result.stdout).unwrap();
    let gaps = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    (findings, gaps)
}

fn finding_lines(findings: &Value, extension: &str) -> Vec<u64> {
    let mut lines: Vec<_> = findings["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| {
            Path::new(d["path"].as_str().unwrap())
                .extension()
                .is_some_and(|ext| ext == extension)
                && d["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("taint-unsanitised-flow")
        })
        .map(|d| d["line"].as_u64().unwrap())
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn models(positions: &str) -> String {
    CASES
        .iter()
        .map(|(lang, _, _)| format!(
            "[[analysis.languages.{lang}.models]]\nfunction='blend'\nreturns_from=[{positions}]\n"
        ))
        .collect()
}

#[test]
fn models_and_gaps_agree_across_languages_and_index_edits() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    write_local_rules(home.path());
    for (_, ext, code) in CASES {
        fs::write(root.join(format!("Colors.{ext}")), code).unwrap();
    }

    for (positions, expected, expect_gap) in [
        (None, &[5, 7][..], true),
        (Some("0"), &[5][..], false),
        (Some("1"), &[7][..], false),
        (Some("0,1"), &[5, 7][..], false),
        (Some("2"), &[5, 7][..], true),
    ] {
        fs::write(
            root.join("nyx.toml"),
            positions.map_or_else(String::new, models),
        )
        .unwrap();
        for index in ["off", "auto", "auto"] {
            let (findings, gaps) = scan(home.path(), &root, index, true);
            let mut differences = Vec::new();
            for (lang, ext, _) in CASES {
                let got = finding_lines(&findings, ext);
                let gap = gaps
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["language"] == lang && row["callee"] == "blend");
                if got != expected || gap != expect_gap {
                    differences.push((lang, got, gap));
                }
            }
            assert!(
                differences.is_empty(),
                "{positions:?} {index} expected lines {expected:?} and gaps {expect_gap}, observed {differences:?}"
            );
        }
    }
    fs::write(root.join("nyx.toml"), models("0")).unwrap();
    let (trusted, _) = scan(home.path(), &root, "auto", true);
    assert_eq!(finding_lines(&trusted, "py"), [5]);
    let (untrusted, gaps) = scan(home.path(), &root, "auto", false);
    assert_eq!(finding_lines(&untrusted, "py"), [5, 7]);
    assert!(
        gaps.as_array()
            .unwrap()
            .iter()
            .any(|row| row["language"] == "python" && row["callee"] == "blend")
    );
}

#[test]
fn unresolved_gaps_include_only_callers_with_uncovered_sites() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("nyx.toml"), models("1")).unwrap();
    fs::write(
        root.join("colors.py"),
        r"
def modeled(x, y):
    return blend(x, y)

def wrong_arity(x):
    return blend(x)

def keywords(x, y):
    return blend(x, tone=y)

def spread(x, y):
    parts = (x, y)
    return blend(*parts)

def composite(x, y):
    return blend(x, y) + x
",
    )
    .unwrap();
    for index in ["off", "auto", "auto"] {
        let (_, gaps) = scan(home.path(), &root, index, true);
        assert_eq!(
            gaps,
            serde_json::json!([{"language":"python","callee":"blend","callers":4,"files":1}])
        );
    }
}

#[test]
fn project_model_inheritance_overrides_same_name_and_rejects_bad_entries() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    let section = "[[analysis.languages.python.models]]";
    let base = format!("{section}\nfunction='blend'\nreturns_from=[1]\n");
    fs::write(root.join("shared.toml"), &base).unwrap();
    let config = root.join("nyx.toml");
    fs::write(
        &config,
        format!("extends=['shared.toml']\n{section}\nfunction='blend'\nreturns_from=[0]\n"),
    )
    .unwrap();
    let output = nyx(home.path())
        .arg("scan")
        .arg(&root)
        .args(["--trust-project-config", "--explain-config"])
        .assert()
        .success();
    let cfg: toml::Table =
        toml::from_str(std::str::from_utf8(&output.get_output().stdout).unwrap()).unwrap();
    let entries = cfg["analysis"]["languages"]["python"]["models"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["returns_from"].as_array().unwrap(), &[0.into()]);
    for (text, message) in [
        (format!("{base}{base}"), "unique function"),
        (
            format!("{section}\nfunction='blend'\nreturns_from=[]"),
            "nonempty",
        ),
        (
            format!("{section}\nfunction='blend'\nreturns_from=[0,0]"),
            "distinct positions",
        ),
        (
            format!("{section}\nfunction='blend()'\nreturns_from=[0]"),
            "function name",
        ),
        (
            format!("{section}\nfunction='blend'\nreturns_from=[-1]"),
            "invalid value",
        ),
        (base.replace(".python.", ".text."), "language slug"),
    ] {
        fs::write(&config, text).unwrap();
        nyx(home.path())
            .args(["config", "check"])
            .arg(&root)
            .assert()
            .failure()
            .stderr(predicates::str::contains(message));
    }
}

#[test]
fn locally_resolved_function_takes_precedence() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    write_local_rules(home.path());
    let (_, _, colors) = CASES[0];
    fs::write(
        root.join("colors.py"),
        format!("{colors}\ndef blend(a, b):\n    return b\n"),
    )
    .unwrap();
    fs::write(root.join("nyx.toml"), models("0")).unwrap();
    let (findings, gaps) = scan(home.path(), &root, "auto", true);
    assert_eq!(finding_lines(&findings, "py"), [7]);
    assert!(
        !gaps
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["callee"] == "blend"),
        "{gaps}"
    );
}

#[test]
fn models_and_gaps_agree_on_qualified_names() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("project");
    fs::create_dir(&root).unwrap();
    write_local_rules(home.path());
    fs::write(
        root.join("colors.py"),
        "def colors(palette):\n    x = paint()\n    y = 'grey'\n    a = palette.blend(x,y)\n    observe(a)\n    b = blend(x,y)\n    observe(b)\n",
    ).unwrap();
    fs::write(
        root.join("nyx.toml"),
        "[[analysis.languages.python.models]]\nfunction='palette.blend'\nreturns_from=[1]\n",
    )
    .unwrap();
    let (findings, gaps) = scan(home.path(), &root, "auto", true);
    assert_eq!(finding_lines(&findings, "py"), [7]);
    assert_eq!(
        gaps,
        serde_json::json!([{"language":"python","callee":"blend","callers":1,"files":1}])
    );
}
