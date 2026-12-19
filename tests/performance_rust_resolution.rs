//! A performance trace must follow Rust's module declaration, including
//! when a change to the file inventory leaves both functions untouched.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const RULE: &str = "perf.rust.repeated_linear_search";
const CALLER: &str = "fn work(rows: &[u32], keys: &[u32]) {
    for row in rows { helpers::has(keys, row); }
}";
const HELPER: &str = "pub fn has(keys: &[u32], key: &u32) -> bool { keys.contains(key) }";
const CHEAP: &str = "pub fn has(_: &[u32], _: &u32) -> bool { true }";

struct Project(TempDir);

impl Project {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn write(&self, name: &str, contents: &str) {
        let path = self.0.path().join("app/src").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn scan(&self, index: &str) -> Vec<Value> {
        let home = self.0.path();
        let result = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--no-verify",
                "--performance",
                "--all",
                "--quiet",
                "--format",
                "json",
                "--index",
                index,
            ])
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"] == RULE)
            .cloned()
            .collect()
    }

    fn check(&self, target: Option<&str>) {
        let warm = self.scan("auto");
        assert_eq!(warm, self.scan("off"));
        if let Some(target) = target {
            assert_eq!(warm.len(), 1, "{warm:?}");
            let trace = &warm[0]["evidence"]["performance"]["trace"];
            assert_eq!(trace[1]["path"], target);
            assert_eq!(trace[1]["function"], "has");
        } else {
            assert!(warm.is_empty(), "{warm:?}");
        }
    }
}

#[test]
fn module_attributes_and_inline_definitions_override_the_filename_guess() {
    let app = Project::new();
    app.write("helpers.rs", HELPER);
    app.write("other.rs", CHEAP);
    let aliased = CALLER.replace("helpers::has", "find");
    for declaration in [
        "mod helpers;",
        "#[path = \"other.rs\"]\n// keep the attribute\n#[allow(dead_code)]\npub mod helpers;",
        "#[cfg_attr(feature = \"fast\", path = \"other.rs\")] mod helpers;",
        "mod helpers { pub fn has(_: &[u32], _: &u32) -> bool { true } }",
        "#[allow(dead_code)] pub mod helpers;",
    ] {
        app.write(
            "lib.rs",
            &format!("{declaration}\nuse crate::helpers::has as find;\n{aliased}"),
        );
        let ordinary = declaration == "mod helpers;" || declaration.starts_with("#[allow");
        app.check(ordinary.then_some("src/helpers.rs"));
    }
}

#[test]
fn an_empty_competing_module_invalidates_an_unchanged_call_and_helper() {
    let app = Project::new();
    app.write("lib.rs", &format!("mod helpers;\n{CALLER}"));
    app.write("helpers.rs", HELPER);
    app.check(Some("src/helpers.rs"));
    app.write("helpers/mod.rs", "// no definitions");
    app.check(None);
    fs::remove_file(app.0.path().join("app/src/helpers.rs")).unwrap();
    app.write("helpers/mod.rs", HELPER);
    app.check(Some("src/helpers/mod.rs"));
    app.write("helpers.rs", "pub const EMPTY: usize = 0;");
    app.check(None);
}

#[test]
fn changes_in_a_declaration_only_parent_revoke_a_sibling_trace() {
    let app = Project::new();
    app.write("lib.rs", "mod driver;\nmod helpers;\n");
    app.write(
        "driver.rs",
        &CALLER.replace("helpers::has", "crate::helpers::has"),
    );
    app.write("helpers.rs", HELPER);
    app.write("other.rs", CHEAP);
    app.check(Some("src/helpers.rs"));
    app.write("lib.rs", "mod driver;\n#[path=\"other.rs\"] mod helpers;\n");
    app.check(None);
    app.write(
        "lib.rs",
        &format!("mod driver;\nmod helpers {{ {CHEAP} }}\n"),
    );
    app.check(None);
    app.write("lib.rs", "mod driver;\npub mod helpers;\n");
    app.check(Some("src/helpers.rs"));
}
