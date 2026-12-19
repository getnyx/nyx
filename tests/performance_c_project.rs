//! Direct C helpers and incremental replay through the public scanner.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const HELPER: &str = r#"#include <string.h>
int contains(const char *keys, int ch) {
    return strchr(keys, ch) != NULL;
}
"#;
const PROTOTYPE: &str = "extern int contains(const char *, int);";
const CALLER: &str = r#"int report(const char *rows, size_t n, const char *keys) {
    int hits = 0;
    for (size_t i = 0; i < n; ++i) hits += contains(keys, rows[i]);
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
            .filter(|d| d["id"] == "perf.c.repeated_linear_search")
            .cloned()
            .collect()
    }
}

#[test]
fn an_external_prototype_tracks_helper_only_edits_and_competing_definitions() {
    let app = App::new();
    app.write(
        "jobs/run.c",
        &format!("#include <stddef.h>\n{PROTOTYPE}\n{CALLER}"),
    );
    assert!(app.scan("rebuild").is_empty());
    app.write("lib/lookup.c", HELPER);
    let clean = app.scan("off");
    let [hit] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(hit["line"], 5);
    let work = &hit["evidence"]["performance"];
    assert_eq!(work["work_bound"], "n × (strlen(keys) + 1)");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "jobs/run.c");
    assert_eq!(trace[0]["function"], "report");
    assert_eq!(trace[1]["path"], "lib/lookup.c");
    assert_eq!(trace[1]["function"], "contains");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(trace[1]["span"]["line"], 3);
    assert_eq!(app.scan("auto"), clean);
    assert_eq!(app.scan("rebuild"), clean);
    assert_eq!(app.scan("auto"), clean);

    for edit in [
        HELPER.replace("strchr(keys, ch) != NULL", "0"),
        HELPER.replace("int contains", "static int contains"),
        HELPER.replace("int ch", "long ch"),
        HELPER.replace("int contains", "long contains"),
        HELPER.replace("#include <string.h>", ""),
        HELPER.replace("#include <string.h>", "#include \"string.h\""),
        HELPER.replace("#include <string.h>", "#if ON\n#include <string.h>\n#endif"),
        format!("#include \"local.h\"\n{HELPER}"),
        format!("#define strchr(s,c) 0\n{HELPER}"),
        format!("#define return if (0) return\n{HELPER}"),
        format!("{HELPER}char *strchr(const char *p, int key) {{ return NULL; }}"),
        format!("#if ENABLED\n{HELPER}#endif\n"),
        format!("{HELPER}int contains(int ch) {{ return 0; }}"),
    ] {
        app.write("lib/lookup.c", &edit);
        assert!(app.scan("auto").is_empty(), "{edit}");
    }
    app.write("lib/lookup.c", HELPER);
    assert_eq!(app.scan("auto"), clean);
    // A cheap competing body has no exported work of its own.
    let cheap = "int contains(int ch) { return 0; }";
    app.write("other.c", cheap);
    assert!(app.scan("auto").is_empty());
    assert!(app.scan("off").is_empty());
    app.write("other.c", &format!("static {cheap}"));
    assert_eq!(app.scan("auto"), clean);
    fs::remove_file(app.0.path().join("app/lib/lookup.c")).unwrap();
    assert!(app.scan("auto").is_empty());
}

#[test]
fn a_static_wrapper_forwards_the_search_input_by_position() {
    let app = App::new();
    app.write("lookup.c", HELPER);
    let wrapper =
        "static inline int accepts(int ch, const char *values) { return contains(values, ch); }";
    let caller = CALLER.replace("contains(keys, rows[i])", "accepts(rows[i], keys)");
    let code = format!("#include <stddef.h>\n{PROTOTYPE}\n{wrapper}\n{caller}");
    app.write("run.c", &code);
    let findings = app.scan("rebuild");
    let [hit] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let work = &hit["evidence"]["performance"];
    assert_eq!(work["work_bound"], "n × (strlen(keys) + 1)");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 3);
    assert_eq!(trace[0]["function"], "report");
    assert_eq!(trace[1]["function"], "accepts");
    assert_eq!(trace[2]["function"], "contains");
    assert_eq!(app.scan("auto"), findings);
    // Matching the return type is insufficient to pick one of two workers.
    let other = "long contains(const char *keys, int ch) { return 0; }";
    app.write("other.c", other);
    assert!(app.scan("auto").is_empty());
    app.write("other.c", &format!("static {other}"));
    assert_eq!(app.scan("auto"), findings);
    app.write("run.c", &code.replace("contains(values, ch)", "0"));
    assert!(app.scan("auto").is_empty());
}

#[test]
fn static_forward_declarations_and_direct_calls_stay_in_their_translation_unit() {
    let app = App::new();
    app.write("other.c", HELPER);
    app.write(
        "private.c",
        &HELPER.replace("int contains", "static int contains"),
    );
    let forward = "static int contains(const char keys[], int value);";
    let local = HELPER.replace("int contains", "static int contains");
    for code in [
        format!("{local}{CALLER}"),
        format!("#include <stddef.h>\n{forward}\n{CALLER}{HELPER}"),
        format!("#include <stddef.h>\n{forward}\n{forward}\n{CALLER}{local}"),
    ] {
        app.write("run.c", &code);
        let findings = app.scan("auto");
        let [hit] = findings.as_slice() else {
            panic!("{code}: {findings:?}")
        };
        let trace = &hit["evidence"]["performance"]["trace"];
        assert_eq!(trace[1]["function"], "contains");
        assert_eq!(trace[1]["path"], "run.c");
    }
    for code in [
        format!("{CALLER}{local}"),
        format!("{forward}\n{CALLER}"),
        format!("{forward}\n{CALLER}{}", local.replace("int ch", "long ch")),
    ] {
        app.write("run.c", &format!("#include <stddef.h>\n{code}"));
        assert!(app.scan("auto").is_empty(), "{code}");
    }
}

#[test]
fn ambiguous_prototypes_macros_and_pointer_calls_cannot_reuse_a_warm_trace() {
    let app = App::new();
    app.write("lookup.c", HELPER);
    let valid = format!("#include <stddef.h>\n{PROTOTYPE}\n{CALLER}");
    app.write("run.c", &valid);
    assert_eq!(app.scan("rebuild").len(), 1);
    for code in [
        valid.replace(PROTOTYPE, ""),
        valid.replace(PROTOTYPE, "int contains();"),
        valid.replace(PROTOTYPE, "int contains(const char *, ...);"),
        valid.replace(PROTOTYPE, "int (*contains)(const char *, int);"),
        valid.replace(PROTOTYPE, "extern int contains(int, const char *);"),
        valid.replace(PROTOTYPE, &format!("#if ON\n{PROTOTYPE}\n#endif")),
        valid.replace(
            PROTOTYPE,
            &format!("{PROTOTYPE}\nlong contains(const char *, int);"),
        ),
        valid.replace(PROTOTYPE, &format!("{PROTOTYPE}\n#define contains(k,ch) 0")),
        valid.replace(PROTOTYPE, &format!("{PROTOTYPE}\n#define keys fallback")),
        valid.replace(
            "int hits",
            "int (*contains)(const char *, int) = lookup; int hits",
        ),
        valid.replace("contains(keys, rows[i])", "ops.contains(keys, rows[i])"),
        valid.replace("contains(keys, rows[i])", "contains(keys)"),
    ] {
        app.write("run.c", &code);
        assert!(app.scan("auto").is_empty(), "{code}");
    }
    app.write("run.c", &format!("// #define contains(k,ch) 0\n{valid}"));
    assert_eq!(app.scan("auto").len(), 1);
}
