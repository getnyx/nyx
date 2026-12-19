//! Direct C++ free-function calls across translation units and index replays.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const HEADERS: &str = "#include <vector>\n#include <algorithm>\n";
const HELPER: &str = r#"int contains(const std::vector<int>& keys, int ch) {
    return std::find(keys.begin(), keys.end(), ch) != keys.end();
}
"#;
const PROTOTYPE: &str = "int contains(const std::vector<int>& keys, int ch);";
const CALLER: &str = r#"int report(const std::vector<int>& rows, const std::vector<int>& keys) {
    int hits = 0;
    for (int row : rows) hits += contains(keys, row);
    return hits;
}
"#;

struct App(TempDir);

impl App {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn write(&self, file: &str, source: &str) {
        let path = self.0.path().join("app").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }

    fn scan(&self, index: &str) -> Vec<Value> {
        let home = self.0.path();
        let output = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--performance",
                "--all",
                "--quiet",
                "--no-verify",
                "--format",
                "json",
                "--index",
                index,
            ])
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"] == "perf.cpp.repeated_linear_search")
            .cloned()
            .collect()
    }
}

#[test]
fn prototype_follows_helper_edits_and_competing_definitions() {
    let app = App::new();
    app.write(
        "jobs/run.cpp",
        &format!("#include <vector>\n{PROTOTYPE}\n{CALLER}"),
    );
    assert!(app.scan("rebuild").is_empty());
    let source = format!("{HEADERS}{HELPER}");
    app.write("lib/lookup.cpp", &source);
    let clean = app.scan("off");
    let [hit] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(hit["line"], 5);
    let work = &hit["evidence"]["performance"];
    assert_eq!(work["work_bound"], "rows.size() × keys.size()");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "jobs/run.cpp");
    assert_eq!(trace[0]["function"], "report");
    assert_eq!(trace[1]["path"], "lib/lookup.cpp");
    assert_eq!(trace[1]["function"], "contains");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(trace[1]["span"]["line"], 4);
    for index in ["auto", "rebuild", "auto"] {
        assert_eq!(app.scan(index), clean);
    }

    for edit in [
        source.replace("std::find(keys.begin(), keys.end(), ch)", "keys.begin()"),
        source.replace("int contains", "static int contains"),
        source.replace("int ch", "long ch"),
        source.replace("int contains", "long contains"),
        source.replace("const std::vector<int>&", "std::vector<int>"),
        source.replace("#include <algorithm>", ""),
        source.replace("#include <algorithm>", "#include \"algorithm\""),
        format!("#include \"unknown.hpp\"\n{source}"),
        format!("#define find(a,b,x) (b)\n{source}"),
        format!("#define return if (0) return\n{source}"),
        format!("{HEADERS}#if ENABLED\n{HELPER}#endif\n"),
        format!("{HEADERS}template<class T> {HELPER}"),
        format!("{source}int contains(int ch) {{ return 0; }}"),
        format!("{source}bool operator!=(Iterator a, Iterator b);"),
    ] {
        app.write("lib/lookup.cpp", &edit);
        assert!(app.scan("auto").is_empty(), "{edit}");
    }
    app.write("lib/lookup.cpp", &source);
    assert_eq!(app.scan("auto"), clean);

    // Trivial overloads compete even when they export no performance facts.
    let cheap = "int contains(int ch) { return 0; }";
    app.write("other.cc", cheap);
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());
    app.write("other.cc", &format!("static {cheap}"));
    assert_eq!(app.scan("auto"), clean);
    fs::remove_file(app.0.path().join("app/lib/lookup.cpp")).unwrap();
    assert!(app.scan("auto").is_empty());
}

#[test]
fn a_local_wrapper_reorders_the_arguments_of_an_external_helper() {
    let app = App::new();
    app.write("lookup.cpp", &format!("{HEADERS}{HELPER}"));
    let wrapper = "static inline int accepts(int ch, const std::vector<int>& values) { return contains(values, ch); }";
    let caller = CALLER.replace("contains(keys, row)", "accepts(row, keys)");
    let code = format!("#include <vector>\n{PROTOTYPE}\n{wrapper}\n{caller}");
    app.write("run.cpp", &code);
    let findings = app.scan("rebuild");
    let [hit] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let work = &hit["evidence"]["performance"];
    assert_eq!(work["work_bound"], "rows.size() × keys.size()");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 3);
    assert_eq!(trace[0]["function"], "report");
    assert_eq!(trace[1]["function"], "accepts");
    assert_eq!(trace[2]["function"], "contains");
    assert_eq!(app.scan("auto"), findings);
    app.write("run.cpp", &code.replace("contains(values, ch)", "0"));
    assert!(app.scan("auto").is_empty());
}

#[test]
fn named_namespace_is_part_of_the_identity_even_for_cheap_overloads() {
    let app = App::new();
    let prototype = "int contains(const std::vector<int>&, int);";
    let source = format!("{HEADERS}namespace lookup {{ {HELPER} }}");
    app.write("lookup.cxx", &source);
    app.write("other.cpp", &format!("{HEADERS}{HELPER}"));
    let qualified = CALLER.replace("contains(", "lookup::contains(");
    let caller = format!("#include <vector>\nnamespace lookup {{ {prototype} }}\n{qualified}");
    for code in [
        caller.clone(),
        format!("#include <vector>\nnamespace lookup {{ {prototype}\n{CALLER} }}"),
    ] {
        app.write("run.cpp", &code);
        let findings = app.scan("auto");
        let [hit] = findings.as_slice() else {
            panic!("{code}: {findings:?}")
        };
        let trace = &hit["evidence"]["performance"]["trace"];
        assert_eq!(trace[1]["path"], "lookup.cxx");
        assert_eq!(app.scan("off"), findings);
    }
    app.write("run.cpp", &caller);
    app.write(
        "lookup.cxx",
        &source.replace("namespace lookup", "namespace other"),
    );
    assert!(app.scan("auto").is_empty());
    app.write("lookup.cxx", &source);
    assert_eq!(app.scan("auto").len(), 1);
    app.write(
        "other.cpp",
        "namespace lookup { int contains(int ch) { return 0; } }",
    );
    assert!(app.scan("auto").is_empty());
    app.write(
        "other.cpp",
        "namespace other { int contains(int ch) { return 0; } }",
    );
    assert_eq!(app.scan("auto").len(), 1);
}

#[test]
fn static_forward_declarations_preserve_local_linkage() {
    let app = App::new();
    app.write("external.cpp", &format!("{HEADERS}{HELPER}"));
    let forward = "static int contains(std::vector<int> const&, int);";
    for code in [
        format!("{HEADERS}static {HELPER}{CALLER}"),
        format!("{HEADERS}{forward}\n{CALLER}{HELPER}"),
    ] {
        app.write("run.cpp", &code);
        let findings = app.scan("auto");
        let [hit] = findings.as_slice() else {
            panic!("{code}: {findings:?}")
        };
        assert_eq!(
            hit["evidence"]["performance"]["trace"][1]["path"],
            "run.cpp"
        );
    }
    for code in [
        format!("{HEADERS}{CALLER}static {HELPER}"),
        format!("{HEADERS}{forward}\n{CALLER}"),
        format!(
            "{HEADERS}{forward}\n{CALLER}{}",
            HELPER.replace("int ch", "long ch")
        ),
    ] {
        app.write("run.cpp", &code);
        assert!(app.scan("auto").is_empty(), "{code}");
    }
}

#[test]
fn ambiguous_unbound_and_shadowed_calls_cannot_inherit_a_cached_trace() {
    let app = App::new();
    app.write("lookup.cpp", &format!("{HEADERS}{HELPER}"));
    let valid = format!("#include <vector>\n{PROTOTYPE}\n{CALLER}");
    app.write("run.cpp", &valid);
    assert_eq!(app.scan("rebuild").len(), 1);
    for code in [
        valid.replace(PROTOTYPE, ""),
        valid.replace(
            PROTOTYPE,
            "int contains(const std::vector<int>&, int, ...);",
        ),
        valid.replace(PROTOTYPE, "int (*contains)(const std::vector<int>&, int);"),
        valid.replace(PROTOTYPE, &format!("#if ON\n{PROTOTYPE}\n#endif")),
        valid.replace(PROTOTYPE, &format!("{PROTOTYPE}\nint contains(long);")),
        valid.replace(
            PROTOTYPE,
            &format!("{PROTOTYPE}\ntemplate<class T> int contains(T, int);"),
        ),
        valid.replace(PROTOTYPE, &format!("{PROTOTYPE}\n#define contains(k,ch) 0")),
        valid.replace(PROTOTYPE, &format!("{PROTOTYPE}\n#define keys fallback")),
        valid.replace("int hits", "auto contains = lookup; int hits"),
        valid.replace("int hits", "using other::contains; int hits"),
        valid.replace("contains(keys, row)", "ops.contains(keys, row)"),
        valid.replace("contains(keys, row)", "other::contains(keys, row)"),
        valid.replace("contains(keys, row)", "contains(keys)"),
    ] {
        app.write("run.cpp", &code);
        assert!(app.scan("auto").is_empty(), "{code}");
    }
    app.write("run.cpp", &format!("// #define contains(k,ch) 0\n{valid}"));
    assert_eq!(app.scan("auto").len(), 1);
}

#[test]
fn argument_dependent_lookup_can_prefer_a_different_overload() {
    let app = App::new();
    let source = r#"#include <vector>
#include <string>
void swap(const std::string& row, const std::string& other) {
    other.find('a');
}
void report(std::vector<std::string>& rows, std::string& other) {
    for (auto& row : rows) swap(row, other);
}
"#;
    app.write("run.cpp", &source.replace("swap(row", "::swap(row"));
    assert_eq!(app.scan("rebuild").len(), 1);
    app.write("run.cpp", source);
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());

    let other = "namespace other { enum Flag { yes, no };
        int contains(const std::vector<int>&, Flag) { return 0; } }";
    let caller = CALLER.replace("keys, row", "keys, row ? other::yes : other::no");
    app.write("run.cpp", &format!("{HEADERS}{HELPER}{other}\n{caller}"));
    assert!(app.scan("auto").is_empty());
}

#[test]
fn macro_expansions_can_introduce_competing_overloads() {
    let app = App::new();
    let helper = HELPER.replace("int ch", "long ch");
    let prototype = PROTOTYPE.replace("int ch", "long ch");
    let overload = "#define OTHER contains\nint OTHER(const std::vector<int>&, int)";
    app.write("lookup.cpp", &format!("{HEADERS}{helper}"));
    let valid = format!("{HEADERS}{prototype}\n{CALLER}");
    app.write("run.cpp", &valid);
    assert_eq!(app.scan("rebuild").len(), 1);
    app.write(
        "run.cpp",
        &format!("{HEADERS}{prototype}\n{overload};\n{CALLER}"),
    );
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());

    app.write("run.cpp", &valid);
    app.write(
        "lookup.cpp",
        &format!("{HEADERS}{helper}{overload} {{ return 0; }}"),
    );
    assert!(app.scan("auto").is_empty());
    app.write("lookup.cpp", "");
    app.write(
        "run.cpp",
        &format!("{HEADERS}{helper}{overload} {{ return 0; }}\n{CALLER}"),
    );
    assert!(app.scan("off").is_empty());
}

#[test]
fn nested_namespace_spelling_does_not_hide_overloads() {
    let app = App::new();
    let helper = HELPER.replace("int ch", "long ch");
    let prototype = PROTOTYPE.replace("int ch", "long ch");
    let caller = CALLER.replace("contains(", "one::two::contains(");
    let source = format!("{HEADERS}namespace one::two {{ {prototype} }}\n");
    app.write("run.cpp", &format!("{source}{caller}"));
    app.write(
        "lookup.cpp",
        &format!("{HEADERS}namespace one::two {{ {helper} }}"),
    );
    assert_eq!(app.scan("rebuild").len(), 1);
    for ns in ["one :: two", "one/*a*/::two", "one:: // a\ntwo"] {
        let overload = format!("namespace {ns} {{ {PROTOTYPE} }}");
        app.write("run.cpp", &format!("{source}{overload}\n{caller}"));
        assert!(app.scan("auto").is_empty(), "{ns}");
    }
    app.write("run.cpp", &format!("{source}{caller}"));
    app.write(
        "lookup.cpp",
        &format!("{HEADERS}namespace one /*a*/ :: two {{ {helper} }}"),
    );
    assert_eq!(app.scan("auto").len(), 1);
    app.write(
        "cheap.cpp",
        "namespace one :: two { int contains(int ch) { return 0; } }",
    );
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());
}

#[test]
fn type_word_boundaries_survive_signature_matching() {
    let app = App::new();
    let helper = HELPER.replace("vector<int>", "vector<unsigned int>");
    app.write("lookup.cpp", &format!("{HEADERS}{helper}"));
    let prototype = PROTOTYPE.replace("vector<int>", "vector< unsigned /*a*/ int >");
    let caller = CALLER.replace("vector<int>& keys", "vector<unsigned int>& keys");
    app.write("run.cpp", &format!("{HEADERS}{prototype}\n{caller}"));
    assert_eq!(app.scan("rebuild").len(), 1);

    let alias = PROTOTYPE.replace("vector<int>", "vector<unsignedint>");
    app.write(
        "run.cpp",
        &format!("{HEADERS}using unsignedint = int;\n{alias}\n{CALLER}"),
    );
    assert!(app.scan("auto").is_empty());
}
