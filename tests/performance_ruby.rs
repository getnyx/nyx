//! Array capabilities, block scope, loop evidence and direct thread creation.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{AsyncPattern, Bound, Value, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

fn full() -> Config {
    let mut c = Config::default();
    c.advisory.performance = PerformanceMode::Full;
    c
}

fn scan(src: &str, c: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("report.rb"), c, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf.ruby."))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

fn review(body: &str) -> Vec<Diag> {
    scan(
        &format!("def report(rows,keys); return [] unless keys.is_a?(Array); {body}; end"),
        &full(),
    )
}

const REPORT: &str = r"module Reports
  class Summary
    def self.missing(rows, keys)
      return [] unless keys.is_a?(Array)
      known = keys
      out = []
      rows.each do |row|
        out << row unless known.include?(row)
      end
      out
    end
  end
end";

#[test]
fn membership_uses_the_method_and_both_input_names() {
    let hits = scan(REPORT, &full());
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.ruby.repeated_linear_search");
    assert!(!d.finding_id.is_empty());
    let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(w.function, "Reports::Summary.missing");
    assert_eq!((d.line, w.operation_span.line, w.loop_span.line), (8, 8, 7));
    assert_eq!(w.work_bound.as_deref(), Some("items(rows) × keys.length"));
    assert_eq!(w.bound_kind, WorkBoundKind::InputProduct);
    assert!(w.suggestion.contains("eql?"));
    let mut c = full();
    c.analysis.disabled_rules.push(d.id.clone());
    assert!(scan(REPORT, &c).is_empty());
    assert!(scan(REPORT, &Config::default()).is_empty());
    let mut c = Config::default();
    c.advisory.performance = PerformanceMode::Off;
    c.advisory.database = true;
    assert!(scan(REPORT, &c).is_empty());
}

#[test]
fn quantities_and_arguments_follow_block_identity() {
    let src = "def positions(rows, keys); return [] unless keys.instance_of?(Array); rows.map { |x| keys.rindex x }; end";
    let analysis =
        analyse_file_fused(src.as_bytes(), Path::new("report.rb"), &full(), None, None).unwrap();
    let f = analysis
        .summaries
        .iter()
        .find(|s| s.name == "positions")
        .unwrap();
    let facts = f.performance.as_ref().unwrap();
    assert_eq!(facts.operations.len(), 1);
    assert_eq!(facts.operations[0].subject, Value::Param(1));
    assert_eq!(facts.operations[0].arguments, [Value::Item(0)]);
    assert_eq!(
        facts.cost.cpu.evaluate(&|b| match b {
            Bound::Length(Value::Param(0)) => Some(11),
            Bound::Length(Value::Param(1)) => Some(7),
            _ => None,
        }),
        Some(77)
    );
    let hits = scan(src, &full());
    assert_eq!(hits.len(), 1);
    assert!(hits[0].message.as_deref().unwrap().contains("last match"));
}

#[test]
fn capability_is_lexical_and_requires_positive_array_evidence() {
    for src in [
        "if Array === keys; rows.each { |r| keys.include?(r) }; end",
        "if keys.kind_of?(::Array); for r in rows; keys.index(r); end; end",
        "raise TypeError unless keys.is_a?(Array); rows.select { |r| keys.any? { |k| k == r } }",
        "unless keys.instance_of?(Array); return; end; rows.reject { |r| keys.find_index r }",
    ] {
        assert_eq!(
            scan(&format!("def report(rows,keys); {src}; end"), &full()).len(),
            1,
            "{src}"
        );
    }
    for src in [
        "rows.each { |r| keys.include?(r) }",
        "return unless keys.is_a?(Hash); rows.each { |r| keys.include?(r) }",
        "return unless keys.instance_of?(Set); rows.each { |r| keys.include?(r) }",
        "if keys.is_a?(Array); use(1); else; rows.each { |r| keys.index(r) }; end",
        "if keys.is_a?(Array); use(1); end; rows.each { |r| keys.index(r) }",
        "rows.each { |r| keys.index(r) }; return unless keys.is_a?(Array)",
        "return if keys.is_a?(Array); rows.each { |r| keys.include?(r) }",
        "return unless keys.is_a?(Array) || rows.empty?; rows.each { |r| keys.index(r) }",
    ] {
        assert!(
            scan(&format!("def report(rows,keys); {src}; end"), &full()).is_empty(),
            "{src}"
        );
    }
    assert!(scan(&format!("class Array; end; {REPORT}"), &full()).is_empty());
}

#[test]
fn writes_and_escapes_invalidate_reuse_even_in_deferred_blocks() {
    for mutation in [
        "keys[0] = r",
        "keys.clear",
        "a=keys; a << r",
        "a=keys; a.delete(r)",
        "a = [keys]; a[0].shift",
        "rows.pop",
        "update(keys)",
        "keys = []",
        "f = -> { keys.reverse! }",
        "@last = keys",
        "keys.replace(rows)",
    ] {
        assert!(
            review(&format!("rows.each {{ |r| {mutation}; keys.include?(r) }}")).is_empty(),
            "{mutation}"
        );
    }
    for body in [
        "rows.each { |keys| keys.include?(1) }",
        "rows.each { |x| keys.any? { |k| k == k } }",
        "rows.each { |x| keys.any? { |k| k > x } }",
        "rows.each { |x| cache[x] ||= keys.sum }",
        "rows.each { |x| next if cache.key?(x); keys.sum }",
        "rows.each { |x| proc { keys.max } }",
        "rows.each { |x| keys.sum if false }",
        "rows.each { |x| false && keys.min }",
        "rows.each { |x| keys.sum unless 0 }",
        "rows.each { |x| keys.sum; x; break }",
        "rows.each { |x| return keys.include?(x) }",
        "return []; rows.map { |x| keys.min }",
        "rows.first(1).each { |x| keys.sum }",
        "rows.lazy.map { |x| keys.sum }",
        "rows.each { |x| keys.sum { |k| k + x } }",
        "rows.each { |x| keys.index(&x) }",
        "rows.each { |x| keys.reverse }",
        "rows.each { |x| keys.reverse[x] = 1 }",
        "rows.each { |x| keys.dup[x] }",
    ] {
        assert!(review(body).is_empty(), "{body}");
    }
}

#[test]
fn reductions_and_read_copies_have_distinct_work_units() {
    for (expr, rule, unit) in [
        ("keys.sum", "invariant_computation", "element visits"),
        ("keys.min()", "invariant_computation", "element visits"),
        ("keys.max", "invariant_computation", "element visits"),
        ("keys.reverse[x]", "repeated_allocation", "elements copied"),
        (
            "keys.rotate.first",
            "repeated_allocation",
            "elements copied",
        ),
    ] {
        let hits = review(&format!("rows.map {{ |x| {expr} }}"));
        let [d] = hits.as_slice() else {
            panic!("{expr} {hits:?}")
        };
        assert_eq!(d.id, format!("perf.ruby.{rule}"));
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.work_unit.as_deref(), Some(unit));
        assert_eq!(w.work_bound.as_deref(), Some("items(rows) × keys.length"));
    }
}

#[test]
fn fresh_array_growth_requires_no_snapshot_and_known_width() {
    let run = |s: &str| {
        scan(
            &format!("def collect_rows(rows); out = []; rows.each {{ |r| {s} }}; out; end"),
            &full(),
        )
    };
    let hits = run("out = out + [r, 0]");
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.ruby.growing_concatenation");
    let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(
        w.work_bound.as_deref(),
        Some("2 × items(rows) × (items(rows) + 1) / 2")
    );
    assert_eq!(run("out += [r]").len(), 1);
    for stmt in [
        "out << r",
        "out.concat([r])",
        "out += []",
        "out += [*r]",
        "out += [out]",
        "snapshot = out; out += [r]",
        "out = [r] + out",
    ] {
        assert!(run(stmt).is_empty(), "{stmt}");
    }
}

#[test]
fn launched_threads_count_starts_separately_from_work() {
    let hits = review("rows.map { |r| Thread.new(r) { |q| process(q) } }");
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.ruby.unbounded_threads");
    let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(w.async_pattern, Some(AsyncPattern::ThreadLaunch));
    assert_eq!(w.work_unit.as_deref(), Some("thread launches"));
    assert_eq!(w.work_bound.as_deref(), Some("items(rows)"));
    for body in [
        "rows.map { |r| Thread.new(r) { |q| process(q) }.join }",
        "rows.each { |r| t=Thread.new { process(r) }; t.value }",
        "rows.each { |r| wait; Thread.new { process(r) } }",
        "rows.each { |r| Thread.new { process(r) } if r }",
        "rows.each_slice(4) { |r| Thread.new { process(r) } }",
        "rows.map { |r| Executor.new { process(r) } }",
    ] {
        assert!(review(body).is_empty(), "{body}");
    }
}

#[test]
fn reject_indirect_aliases_and_once_only_paths() {
    for body in [
        "rows.each { |x| tmp = {keys:}; tmp[:keys] << x; keys.sum }",
        "rows.each { |x| update(keys:); keys.sum }",
        "rows.each { |x| if x; tmp=keys; end; tmp << x if tmp; keys.sum }",
        "rows.each { |x| keys.each(&:reverse!); keys.min }",
        "rows.each { |x| keys.each { |v| v[0] = x }; keys.max }",
        "rows.each_with_index { |x, i| keys.sum; break if i.zero? }",
        "rows.each_with_index { |x, i| keys.sum; return if i.zero? }",
        "rows.each { |x| keys.first.replace(x); keys.min }",
        "rows.each { |x| keys.last << x; keys.min }",
        "rows.each { |x| tmp=keys[0]; tmp.replace(x); keys.min }",
        "rows.each { |x| keys.each { |v| v.replace(x) }; keys.include?(x) }",
        "rows.each { |x| keys.sum if false && x }",
        "return if rows.size > 1; rows.map { |r| Thread.new(r) { |q| process(q) } }",
        "rows.map { |r| Thread.new { process(r) } } if rows.length <= MAX_THREADS",
        "rows.each { |r| keys.sum } if rows.empty?",
        "rows.each { |x| tmp = keys || []; tmp << x; keys.sum }",
        "rows.each { |x| tmp = x ? keys : []; tmp << x; keys.sum }",
        "rows.each { |x| tmp = if x; keys; else; []; end; tmp.clear; keys.sum }",
        "rows.each { |x| mutate(keys.each { |key| puts key }); keys.sum }",
        "rows.each { |x| keys.each { |key| puts key }.clear; keys.sum }",
        "rows.each { |x| if true; next; end; keys.sum }",
        "rows.each { |x| raise; keys.sum }",
        "rows.each { |x| defined?(keys.sum) }",
        "total = nil; rows.each { |x| total = keys.sum unless total }",
        "rows.each { |x| next if @sum; @sum = keys.sum }",
        "rows.each { |x| if cache.key?(x); next; end; keys.sum }",
        "rows.each_with_index { |x, i| keys.sum if i.zero? }",
        "rows.each_with_index { |x, i| next unless i == 0; keys.sum }",
    ] {
        assert!(review(body).is_empty(), "{body}");
    }
    assert_eq!(review("rows.each { |r| keys.sum; next }").len(), 1);
    assert_eq!(
        review("rows.each_with_index { |x, i| keys.include?(x) }").len(),
        1
    );
}

#[test]
fn rescue_starting_with_a_loop_keeps_a_handler_entry() {
    let src = r"def advance(n)
  begin
    seek(n)
  rescue IOError
    while n > 0
      n -= consume(n)
    end
  end
end
";
    let code = format!("{src}\n{REPORT}");
    for config in [Config::default(), full()] {
        let analysis =
            analyse_file_fused(code.as_bytes(), Path::new("report.rb"), &config, None, None)
                .unwrap();
        assert!(analysis.summaries.iter().any(|s| s.name == "advance"));
    }
    assert_eq!(scan(&code, &full()).len(), 1);
}
