//! Ruby helper resolution and replay through the public scanner.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const QUERY: &str = "perf.ruby.query_in_loop";
const RECURSION: &str = "perf.ruby.overlapping_recursion";

const HELPER: &str = r#"def contains?(keys, row)
  return false unless keys.is_a?(Array)
  keys.include?(row)
end
"#;

const MODULE: &str = r#"module Lookup
  def self.contains?(keys, row)
    return false unless keys.is_a?(Array)
    keys.include?(row)
  end
end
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
        self.rule(index, "perf.ruby.repeated_linear_search")
    }

    fn rule(&self, index: &str, rule: &str) -> Vec<Value> {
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
                if rule == QUERY {
                    "--database"
                } else {
                    "--performance"
                },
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
            .filter(|d| d["id"] == rule)
            .cloned()
            .collect()
    }
}

#[test]
fn helper_only_changes_update_the_warm_trace_for_an_unchanged_caller() {
    let app = App::new();
    app.write(
        "jobs/report.rb",
        r#"require_relative '../lib/lookup'
def report(rows, keys)
  rows.each { |row| Lookup.contains?(keys, row) }
end
"#,
    );
    // Same basename and method, different constant.
    app.write("jobs/lib/lookup.rb", &MODULE.replace("Lookup", "Other"));
    assert!(app.scan("rebuild").is_empty());
    app.write("lib/lookup.rb", MODULE);
    let clean = app.scan("off");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    assert_eq!(finding["line"], 3);
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "items(rows) × keys.length");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0]["path"], "jobs/report.rb");
    assert_eq!(trace[0]["function"], "report");
    assert_eq!(trace[1]["path"], "lib/lookup.rb");
    assert_eq!(trace[1]["function"], "Lookup.contains?");
    assert_eq!(trace[1]["span"], work["operation_span"]);
    assert_eq!(trace[1]["span"]["line"], 4);
    assert_eq!(app.scan("auto"), clean);
    assert_eq!(app.scan("rebuild"), clean);
    assert_eq!(app.scan("auto"), clean);
    for edit in [
        MODULE.replace("keys.include?(row)", "false"),
        MODULE.replace("Lookup", "Moved"),
        MODULE.replace("def self.", "def "),
        MODULE.replace("keys, row", "keys, row = nil"),
        MODULE.replace("module Lookup", "class Lookup < Base"),
        MODULE.replace("module Lookup", "Array = Custom\nmodule Lookup"),
        format!("{MODULE}module Lookup; def self.contains?(k); false; end; end"),
    ] {
        app.write("lib/lookup.rb", &edit);
        assert!(app.scan("auto").is_empty(), "{edit}");
    }
    app.write("lib/lookup.rb", MODULE);
    assert_eq!(app.scan("auto"), clean);
    fs::rename(
        app.0.path().join("app/lib/lookup.rb"),
        app.0.path().join("app/lib/moved.rb"),
    )
    .unwrap();
    assert!(app.scan("auto").is_empty());
}

#[test]
fn same_file_and_loaded_top_level_helpers_preserve_reordered_arguments() {
    let app = App::new();
    app.write("lookup.rb", HELPER);
    app.write(
        "report.rb",
        r#"require_relative("./lookup.rb")
def accepts(row, values)
  contains?(values, row)
end
def run(rows, keys)
  rows.map { |x| accepts(x, keys) }
end
"#,
    );
    let clean = app.scan("off");
    let [finding] = clean.as_slice() else {
        panic!("{clean:?}")
    };
    let work = &finding["evidence"]["performance"];
    assert_eq!(work["work_bound"], "items(rows) × keys.length");
    let trace = work["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 3);
    assert_eq!(trace[0]["function"], "run");
    assert_eq!(trace[1]["function"], "accepts");
    assert_eq!(trace[2]["function"], "contains?");
    assert_eq!(trace[2]["path"], "lookup.rb");
    assert_eq!(app.scan("rebuild"), clean);

    for competing in [
        "def contains?(keys); false; end",
        "def contains?(keys, row); end",
        "define_method(:contains?) { |k, x| false }",
        "alias contains? cached",
    ] {
        app.write("other.rb", competing);
        assert!(app.scan("auto").is_empty(), "{competing}");
        app.write("other.rb", "# def contains?(keys); false; end");
        assert_eq!(app.scan("auto"), clean);
    }
}

#[test]
fn reopening_a_constant_without_method_summaries_cannot_leave_a_warm_link() {
    let app = App::new();
    app.write("lookup.rb", MODULE);
    app.write(
        "report.rb",
        r#"require_relative "lookup"
def run(rows, keys)
  rows.each { |row| ::Lookup.contains?(keys, row) }
end
"#,
    );
    let clean = app.scan("rebuild");
    assert_eq!(clean.len(), 1);
    for conflict in [
        "module Lookup; end",
        "Lookup = Other",
        "Lookup.define_singleton_method(:contains?) { |k, x| false }",
        "def Lookup.contains?(keys, row); false; end",
        "class << Lookup; def contains?(keys, row); false; end; end",
    ] {
        app.write("override.rb", conflict);
        assert!(app.scan("auto").is_empty(), "{conflict}");
        assert!(app.scan("off").is_empty(), "{conflict}");
        app.write(
            "override.rb",
            "# class Lookup\nmessage = 'module Lookup; end'",
        );
        assert_eq!(app.scan("auto"), clean);
    }
}

#[test]
fn only_literal_top_level_relative_imports_and_fixed_receivers_can_link() {
    let app = App::new();
    app.write("lookup.rb", MODULE);
    app.write("contains.rb", HELPER);
    let import = "require_relative 'lookup'";
    let direct = "Lookup.contains?(keys, row)";
    for (i, (imports, call)) in [
        ("", direct),
        ("require 'lookup'", direct),
        ("require_relative 'missing'", direct),
        ("require_relative 'lookup' if enabled", direct),
        ("require_relative path", direct),
        ("require_relative \"#{folder}/lookup\"", direct),
        (
            "def require_relative(name); false; end\nrequire_relative 'lookup'",
            direct,
        ),
        (import, "obj.contains?(keys, row)"),
        (import, "Lookup.new.contains?(keys, row)"),
        (import, "Lookup&.contains?(keys, row)"),
        (import, "Lookup.public_send(:contains?, keys, row)"),
        (import, "Lookup.contains?(keys, row: row)"),
        (import, "Lookup.contains?(keys, *row)"),
        (import, "Lookup.contains?(keys)"),
        (import, "Lookup.contains?(keys, row) { true }"),
        (import, "contains?(keys, row)"),
    ]
    .into_iter()
    .enumerate()
    {
        app.write(
            &format!("run{i}.rb"),
            &format!("{imports}\ndef run{i}(rows, keys, obj)\n  rows.each {{ |row| {call} }}\nend"),
        );
    }
    app.write(
        "valid.rb",
        &format!("{import}\ndef valid(rows, keys)\n  rows.each {{ |row| {direct} }}\nend"),
    );
    let findings = app.scan("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    assert_eq!(finding["evidence"]["performance"]["function"], "valid");
    app.write(
        "valid.rb",
        &format!("{import}\nLookup = Cached\ndef valid(rows, keys)\n  rows.each {{ |row| {direct} }}\nend"),
    );
    assert!(app.scan("off").is_empty());
}

#[test]
fn same_file_singletons_use_their_own_self_and_namespace() {
    let app = App::new();
    app.write(
        "run.rb",
        r#"module Catalog
  class Lookup
    def self.contains?(keys, row)
      return false unless keys.is_a?(Array)
      keys.include?(row)
    end
    def self.accepts(row, keys)
      self.contains?(keys, row)
    end
  end
end
def report(rows, keys)
  rows.each { |row| Catalog::Lookup.accepts(row, keys) }
end
"#,
    );
    let findings = app.scan("off");
    let [finding] = findings.as_slice() else {
        panic!("{findings:?}")
    };
    let trace = &finding["evidence"]["performance"]["trace"];
    assert_eq!(trace[1]["function"], "Catalog::Lookup.accepts");
    assert_eq!(trace[2]["function"], "Catalog::Lookup.contains?");
}

#[test]
fn lexical_receivers_and_replaced_model_methods_invalidate_query_traces() {
    let app = App::new();
    let caller = r#"require_relative "lookup"
module Catalog
  def self.report(ids)
    ids.map { |id| Lookup.load(id) }
  end
end
"#;
    app.write("jobs.rb", caller);
    app.write(
        "lookup.rb",
        r#"class ReadUser < ActiveRecord::Base; end
module Lookup
  def self.load(id)
    ReadUser.find(id)
  end
end
"#,
    );
    let clean = app.rule("rebuild", QUERY);
    assert_eq!(clean.len(), 1);
    for shadow in [
        "module Catalog::Lookup; def self.load(id); id; end; end",
        "def ReadUser.find(id); id; end",
        "ReadUser.define_singleton_method(:find) { |id| id }",
        "ReadUser.send(:define_singleton_method, :find) { |id| id }",
    ] {
        app.write("jobs.rb", &format!("{caller}{shadow}"));
        assert!(app.rule("auto", QUERY).is_empty(), "{shadow}");
        assert!(app.rule("off", QUERY).is_empty(), "{shadow}");
        app.write("jobs.rb", caller);
        assert_eq!(app.rule("auto", QUERY), clean);
    }
}

#[test]
fn qualified_declarations_can_mask_local_models_builtins_and_recursive_receivers() {
    let app = App::new();
    let source = r#"class ReadUser < ActiveRecord::Base; end
module Catalog
  def self.report(ids)
    ids.map { |id| ReadUser.find(id) }
  end
  def self.stairs(n)
    return unless n.is_a?(Integer)
    return n if n < 2
    Catalog.stairs(n-1) + Catalog.stairs(n-2)
  end
end
"#;
    app.write("jobs.rb", source);
    assert_eq!(app.rule("off", QUERY).len(), 1);
    assert_eq!(app.rule("off", RECURSION).len(), 1);
    for (rule, shadow) in [
        (
            QUERY,
            "module Catalog::ReadUser; def self.find(id); id; end; end",
        ),
        (
            RECURSION,
            "module Catalog::Catalog; def self.stairs(n); n; end; end",
        ),
        (RECURSION, "class Catalog::Integer; end"),
    ] {
        app.write("jobs.rb", &format!("{source}{shadow}"));
        assert!(app.rule("off", rule).is_empty(), "{shadow}");
    }
}

#[test]
fn a_reopened_namespaced_model_invalidates_warm_results() {
    let app = App::new();
    let caller =
        "require_relative 'lookup'\ndef report(ids); ids.map { |id| Lookup.load(id) }; end\n";
    app.write("jobs.rb", caller);
    app.write("lookup.rb", "module Catalog; end\nclass Catalog::ReadUser < ActiveRecord::Base; end\nmodule Lookup; def self.load(id); Catalog::ReadUser.find(id); end; end\n");
    assert_eq!(app.rule("rebuild", QUERY).len(), 1);
    app.write(
        "jobs.rb",
        &format!("{caller}class Catalog::ReadUser; def self.find(id); id; end; end"),
    );
    assert!(app.rule("auto", QUERY).is_empty());
    assert!(app.rule("off", QUERY).is_empty());
}
