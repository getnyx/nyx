//! Ruby file, HTTP and ActiveRecord read evidence through the public CLI.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const BOTH: &[&str] = &["--database", "--performance"];
const HTTP: &str = "perf.ruby.http_request_in_loop";
const FILE: &str = "perf.ruby.sequential_read";
const QUERY: &str = "perf.ruby.query_in_loop";

struct App(TempDir);

impl App {
    fn new(source: &str) -> Self {
        let app = Self(tempfile::tempdir().unwrap());
        fs::create_dir(app.0.path().join("app")).unwrap();
        app.write("jobs.rb", source);
        app
    }

    fn write(&self, file: &str, source: &str) {
        fs::write(self.0.path().join("app").join(file), source).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str], sites: &[(&str, u64)]) -> Vec<Value> {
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
                "--all",
                "--quiet",
                "--no-verify",
                "--format",
                "json",
                "--index",
                index,
            ])
            .args(flags)
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        let mut reads: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| matches!(d["id"].as_str(), Some(HTTP | FILE | QUERY)))
            .cloned()
            .collect();
        reads.sort_by_key(|d| d["line"].as_u64());
        let actual: Vec<_> = reads
            .iter()
            .map(|d| (d["id"].as_str().unwrap(), d["line"].as_u64().unwrap()))
            .collect();
        assert_eq!(actual, sites, "{flags:?} {report}");
        reads
    }
}

fn work(finding: &Value) -> &Value {
    &finding["evidence"]["performance"]
}

#[test]
fn direct_reads_keep_bounds_domains_and_private_inputs() {
    let app = App::new(
        r#"require 'net/http'
class ReadUser < ActiveRecord::Base; end
def pages(rows)
  rows.map do |id|
    uri = URI("https://example.test/private_marker/#{id}")
    Net::HTTP.get(uri)
  end
end
def documents(rows)
  rows.map do |row|
    File.binread(File.join('private_marker', row[:path]))
  end
end
def users(rows)
  rows.each do |id|
    ReadUser.find(id)
    ReadUser.find(42)
  end
end
"#,
    );
    app.scan("auto", &[], &[]);
    app.scan(
        "auto",
        &["--performance", "--database", "--mode", "ast"],
        &[],
    );
    app.scan("auto", &["--performance"], &[(HTTP, 6), (FILE, 11)]);
    app.scan("auto", &["--database", "--no-performance"], &[(QUERY, 16)]);
    let sites = [(HTTP, 6), (FILE, 11), (QUERY, 16)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    assert_eq!(work(&clean[0])["work_unit"], "HTTP requests");
    assert!(work(&clean[0])["async_pattern"].is_null());
    assert_eq!(work(&clean[1])["async_pattern"], "sequential_read");
    assert_eq!(work(&clean[1])["work_unit"], "file reads");
    assert_eq!(work(&clean[2])["work_unit"], "query executions");
    for finding in clean {
        assert_eq!(work(&finding)["work_bound"], "items(rows)");
        assert_eq!(work(&finding)["operation_span"]["line"], finding["line"]);
        assert!(!finding.to_string().contains("private_marker"));
    }
}

#[test]
fn paths_uris_and_lookup_keys_follow_the_item() {
    let app = App::new(
        r#"require 'net/http'
class Account < ApplicationRecord; end
def documents(paths)
  out = []
  for path in paths
    out << ::File.read(path)
  end
  return out
end
def pages(rows)
  rows.each do |row|
    url = 'https://example.test/?name=' + URI.encode_www_form_component(row[:name])
    ::Net::HTTP.get_response(::URI.parse(url))
  end
end
def accounts(rows)
  rows.map do |r|
    key = r[:account]
    Account.find_by!(id: key)
  end
end
def names(rows)
  rows.map { |r| ::Account.find_by(:id => r[0]) }
end
def buffered(paths)
  out = []
  paths.each { |path| data = File.binread(path); out << data }
  out
end
def grouped(ids)
  out = {}
  ids.each { |id| out[id] = Account.find(id) }
  out
end
def discarded(paths)
  paths.each { |path| data = File.read(path) }
end
"#,
    );
    let sites = [
        (FILE, 6),
        (HTTP, 13),
        (QUERY, 19),
        (QUERY, 23),
        (FILE, 27),
        (QUERY, 32),
        (FILE, 36),
    ];
    assert_eq!(
        app.scan("off", BOTH, &sites),
        app.scan("auto", BOTH, &sites)
    );
}

#[test]
fn helper_only_edits_refresh_traces_and_bind_only_consumed_arguments() {
    let app = App::new(
        r#"require_relative 'lookup'
def pages(rows)
  rows.map { |id| Lookup.page('fixed', id) }
end
def tags(rows)
  rows.map { |tag| Lookup.page(tag, 'fixed') }
end
def documents(rows)
  rows.map { |path| Lookup.document(path) }
end
def users(rows)
  rows.map { |key| Lookup.user(key) }
end
"#,
    );
    let helpers = r#"require 'net/http'
class ReadUser < ActiveRecord::Base; end
module Lookup
  def self.page(tag, id)
    Net::HTTP.get(URI("https://example.test/#{id}"))
  end
  def self.document(path)
    return File.read(path)
  end
  def self.user(key)
    ReadUser.find_by(id: key)
  end
end
"#;
    app.write("lookup.rb", helpers);
    let sites = [(HTTP, 3), (FILE, 9), (QUERY, 12)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("rebuild", BOTH, &sites));
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    for (finding, line) in clean.iter().zip([5, 8, 11]) {
        let evidence = work(finding);
        let trace = evidence["trace"].as_array().unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0]["span"]["line"], finding["line"]);
        assert_eq!(trace[1]["span"], evidence["operation_span"]);
        assert_eq!(trace[1]["span"]["line"], line);
        assert_eq!(trace[1]["path"], "lookup.rb");
    }
    app.write(
        "lookup.rb",
        &helpers
            .replace("#{id}", "index")
            .replace("return File.read", "puts path; return File.read")
            .replace("find_by", "where"),
    );
    assert_eq!(app.scan("auto", BOTH, &[]), app.scan("off", BOTH, &[]));
    app.write("lookup.rb", helpers);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
}

#[test]
fn forwarded_uris_require_a_sent_key_and_reassigned_formals_stop_the_trace() {
    let app = App::new(
        r#"require_relative 'lookup'
def pages(ids)
  ids.map { |id| Lookup.page(URI("https://example.test/#{id}")) }
end
def fragments(ids)
  ids.map { |id| Lookup.prefixed('#', id) }
end
def replaced(ids)
  ids.map { |id| Lookup.user(id) }
end
"#,
    );
    app.write(
        "lookup.rb",
        r#"require 'net/http'
class ReadUser < ApplicationRecord; end
module Lookup
  def self.page(url)
    Net::HTTP.get(url)
  end
  def self.prefixed(prefix, id)
    Net::HTTP.get(URI("https://example.test/#{prefix}#{id}"))
  end
  def self.user(id)
    id = 7
    ReadUser.find(id)
  end
end
"#,
    );
    let sites = [(HTTP, 3)];
    let clean = app.scan("off", BOTH, &sites);
    assert_eq!(clean, app.scan("auto", BOTH, &sites));
    assert_eq!(work(&clean[0])["operation_span"]["line"], 5);
}

#[test]
fn files_require_independent_work_and_an_ordered_local_result() {
    let app = App::new(
        r#"def shared(paths, out)
  paths.each { |path| out << File.binread(path) }
end
def shadowed(paths)
  out = []
  paths.each { |out| out << File.read(out[:path]) }
  out
end
def delayed(paths)
  paths.map { |path| sleep(1); File.read(path) }
end
def dependent(paths)
  prev = 'index'
  paths.map { |path| prev = File.read(prev + path) }
end
def changed(paths)
  paths.map { |path| path = 'fixed'; File.read(path) }
end
def deferred(paths)
  paths.map { |path| -> { File.read(path) } }
end
def ordered(paths)
  paths.each { |path| puts File.read(path) }
end
def lengths(sizes)
  sizes.map { |size| File.read('fixed', size) }
end
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn require_known_receivers_and_an_executed_single_lookup() {
    let app = App::new(
        r#"class ReadUser < ActiveRecord::Base; end
class Local < ApplicationRecord
  def self.find(id)
    id
  end
end
class File; end
class Net::HTTP; end
def users(ids, other)
  ids.each do |id|
    ReadUser.where(id: id)
    ReadUser.find([id, 42])
    ReadUser.find(id, 42)
    ReadUser.find(id) { |user| user.id == id }
    ReadUser.find_by(id: 42, name: id)
    ReadUser.find_by(name: id)
    ReadUser.find_by(id: transform(id))
    ReadUser.lock.find(id)
    Unknown.find(id)
    other.find(id)
    Local.find(id)
  end
end
def documents(paths)
  paths.map { |path| File.read(path) }
end
def pages(urls)
  urls.map { |url| Net::HTTP.get(URI(url)) }
end
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn skip_cached_paced_deferred_and_batched_reads_and_unsent_fragments() {
    let app = App::new(
        r#"require 'net/http'
class ReadUser < ApplicationRecord; end
def users(ids, cache)
  ids.each do |id|
    next if cache.key?(id)
    ReadUser.find(id)
  end
end
def pages(ids, cache)
  ids.each { |id| cache[id] ||= Net::HTTP.get(URI("http://example.test/#{id}")) }
end
def delayed(ids, limiter)
  ids.each { |id| Net::HTTP.get(URI("http://example.test/#{id}")); limiter.wait }
end
def fragments(ids)
  ids.map { |id| Net::HTTP.get(URI("http://example.test/#item-#{id}")) }
end
def overwritten(ids)
  ids.map do |id|
    url = URI("https://example.test/#{id}")
    url.path = "/fixed"
    Net::HTTP.get(url)
  end
end
def replaced(ids)
  ids.map { |id| id.replace('fixed'); ReadUser.find(id) }
end
def unsupported(ids)
  ids.map { |id| Net::HTTP.get(URI("file:///data/#{id}")) }
end
def unsupported_alias(ids)
  ids.map { |id| url = "file:///tmp/#{id}"; Net::HTTP.get(URI(url)) }
end
def unsupported_prefix(ids)
  ids.map { |id| Net::HTTP.get(URI.parse('file:///tmp/' + id)) }
end
def credentials(ids)
  ids.map { |id| Net::HTTP.get(URI("https://#{id}@example.test/")) }
end
def hidden_fragments(ids)
  ids.map do |id|
    prefix = 'https://example.test/items/'
    prefix << '#'
    Net::HTTP.get(URI(prefix + id))
  end
end
def headers(ids)
  ids.map { |id| Net::HTTP.get(URI("http://example.test/"), {'X-Id' => id}) }
end
def deferred(ids)
  ids.map { |id| proc { ReadUser.find(id) } }
end
def batches(chunks)
  chunks.each { |chunk| ReadUser.find(chunk) }
end
def paged(ids)
  ids.each_slice(20) { |batch| ReadUser.find(batch) }
end
"#,
    );
    app.scan("off", BOTH, &[]);
    app.scan("auto", BOTH, &[]);
}

#[test]
fn url_checks_follow_the_first_interpolation_and_forwarded_prefix() {
    let app = App::new(
        r##"require_relative 'lookup'
require 'net/http'
def pages(ids)
  ids.map { |id| Lookup.get("file:///tmp/#{id}") }
  ids.map { |id| prefix = 'file:///tmp/'; Net::HTTP.get(URI("#{prefix}#{id}")) }
  ids.map { |id| Lookup.get("https://example.test/#{id}") }
  ids.map { |id| prefix = 'https://example.test/'; Net::HTTP.get(URI("#{prefix}#{id}")) }
  ids.map { |id| defined?(Lookup.get("https://example.test/#{id}")) }
end
"##,
    );
    app.write("lookup.rb", "require 'net/http'\nmodule Lookup\n  def self.get(url)\n    Net::HTTP.get(URI(url))\n  end\nend\n");
    let clean = app.scan("off", BOTH, &[(HTTP, 6), (HTTP, 7)]);
    assert_eq!(app.scan("auto", BOTH, &[(HTTP, 6), (HTTP, 7)]), clean);
}
