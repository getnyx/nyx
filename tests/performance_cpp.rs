//! Standard algorithms, copies and growing strings in C++ source review.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{Bound, Value, WorkBoundKind},
    utils::config::{AnalysisMode, Config, PerformanceMode},
};
use std::path::Path;

const HEADERS: &str =
    "#include <algorithm>\n#include <numeric>\n#include <string>\n#include <vector>\n";
const FIND: &str = "std::find(keys.begin(), keys.end(), row)";
const MISSING: &str = r"int missing(const std::vector<int>& rows, const std::vector<int>& keys) {
    int count = 0;
    for (int row : rows)
        if (std::find(keys.begin(), keys.end(), row) == keys.end()) ++count;
    return count;
}";
fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}
fn scan(text: &str, path: &str, cfg: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(text.as_bytes(), Path::new(path), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf.cpp."))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}
fn review(body: &str) -> Vec<Diag> {
    scan(&format!("{HEADERS}{body}"), "lookup.cpp", &full())
}
fn function(body: &str) -> String {
    format!(
        "int total(const std::vector<int>& rows,const std::vector<int>& keys){{int result=0;{body} return result;}}"
    )
}
fn range(body: &str) -> String {
    function(&format!("for(const auto& row: rows){{{body}}}"))
}

#[test]
fn preview_evidence_preserves_range_and_operation_sites() {
    let source = format!("{HEADERS}{MISSING}");
    let mut cfg = full();
    for path in [
        "src/lookup.cpp",
        "src/lookup.cc",
        "lookup.cxx",
        "lookup.C",
        "lookup.hpp",
        "lookup.hh",
        "lookup.hxx",
        "lookup.c++",
        "lookup.h++",
    ] {
        let hits = scan(&source, path, &cfg);
        let [d] = hits.as_slice() else {
            panic!("{path} {hits:?}")
        };
        assert_eq!(d.id, "perf.cpp.repeated_linear_search");
        assert!(!d.finding_id.is_empty());
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.function, "missing");
        assert_eq!((d.line, w.operation_span.line, w.loop_span.line), (8, 8, 7));
        assert_eq!(
            &source[w.operation_span.start as usize..w.operation_span.end as usize],
            FIND
        );
        assert_eq!(w.iteration_bound.as_deref(), Some("rows.size()"));
        assert_eq!(w.work_bound.as_deref(), Some("rows.size() × keys.size()"));
        assert_eq!(w.bound_kind, WorkBoundKind::InputProduct);
        assert_eq!(w.work_unit.as_deref(), Some("element visits"));
    }
    for mode in [AnalysisMode::Cfg, AnalysisMode::Taint, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        assert_eq!(scan(&source, "lookup.cpp", &cfg).len(), 1);
    }
    cfg.scanner.mode = AnalysisMode::Ast;
    assert!(scan(&source, "lookup.cpp", &cfg).is_empty());
    let mut cfg = full();
    cfg.analysis
        .disabled_rules
        .push("perf.cpp.repeated_linear_search".into());
    assert!(scan(&source, "lookup.cpp", &cfg).is_empty());
    for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
        let mut cfg = Config::default();
        cfg.advisory.performance = mode;
        cfg.advisory.database = true;
        assert!(scan(&source, "lookup.cpp", &cfg).is_empty());
    }
}

#[test]
fn explicit_byte_and_index_ranges_use_independent_sizes() {
    for src in [
        range("result+=std::count(keys.begin(),keys.end(),row);"),
        range("for(int key:keys) if(row==key){++result; break;}"),
        function(
            "for(std::size_t i=0;i<rows.size();++i) result+=std::count(keys.cbegin(),keys.cend(),rows[i]);",
        ),
        function(
            "const auto& data=keys;for(int row:rows)result+=std::find(data.rbegin(),data.rend(),row)!=data.rend();",
        ),
    ] {
        let text = format!("{HEADERS}{src}");
        let hits = review(&src);
        assert_eq!(hits.len(), 1, "{src} {hits:?}");
        let a = analyse_file_fused(
            text.as_bytes(),
            Path::new("lookup.cpp"),
            &full(),
            None,
            None,
        )
        .unwrap();
        let facts = a
            .summaries
            .iter()
            .find(|s| s.name == "total")
            .unwrap()
            .performance
            .as_ref()
            .unwrap();
        assert_eq!(facts.operations.len(), 1, "{src}");
        let op = &facts.operations[0];
        assert_eq!(op.subject, Value::Param(1));
        assert_eq!(op.repeated_by, Some(0));
        assert_eq!(
            facts.cost.cpu.evaluate(&|unit| match unit {
                Bound::Length(Value::Param(0)) => Some(12),
                Bound::Length(Value::Param(1)) => Some(7),
                _ => None,
            }),
            Some(84),
            "{src}"
        );
    }
    let body = range("result+=keys.find(row)!=std::string::npos;")
        .replace("std::vector<int>", "std::string");
    let d = review(&body).pop().unwrap();
    let w = d.evidence.unwrap().performance.unwrap();
    assert_eq!(w.work_unit.as_deref(), Some("character positions scanned"));
    assert!(w.suggestion.contains("embedded zeros"));
}

#[test]
fn repeated_reductions_and_sibling_bindings_keep_source_identity() {
    let src = function(
        "for(int row:rows) result+=std::accumulate(keys.begin(),keys.end(),0);\nfor(int row:keys) result+=std::max_element(rows.begin(),rows.end())!=rows.end();",
    );
    let hits = review(&src);
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert_ne!(hits[0].finding_id, hits[1].finding_id);
    for (d, bound) in hits
        .iter()
        .zip(["rows.size() × keys.size()", "keys.size() × rows.size()"])
    {
        assert_eq!(d.id, "perf.cpp.invariant_computation");
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.work_bound.as_deref(), Some(bound));
    }
}

#[test]
fn distinguish_copies_of_a_whole_range_from_item_construction() {
    for (src, bound, unit) in [
        (
            range("auto tmp=keys;result+=tmp.size();"),
            "rows.size() × keys.size()",
            "elements copied",
        ),
        (
            range("const std::vector<int> tmp=keys;result+=tmp.empty();"),
            "rows.size() × keys.size()",
            "elements copied",
        ),
        (
            range("auto tmp=keys;result+=tmp.size();")
                .replace("std::vector<int>& keys", "std::string& keys"),
            "rows.size() × keys.size()",
            "characters copied",
        ),
        (
            function("for(auto row:rows) result+=row.size();")
                .replace("std::vector<int>& rows", "std::vector<std::string>& rows"),
            "rows.size()",
            "string copy constructions",
        ),
    ] {
        let hits = review(&src);
        let [d] = hits.as_slice() else {
            panic!("{src} {hits:?}")
        };
        assert_eq!(d.id, "perf.cpp.repeated_allocation");
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.work_unit.as_deref(), Some(unit));
        assert_eq!(w.work_bound.as_deref(), Some(bound));
    }
    for body in [
        "const auto& tmp=keys;result+=tmp.size();",
        "auto tmp=keys;save(tmp);result+=tmp.size();",
        "auto tmp=keys;tmp.clear();result+=tmp.size();",
        "auto tmp=keys;result+=row;",
    ] {
        assert!(review(&range(body)).is_empty(), "{body}");
    }
}

#[test]
fn growth_measures_output_length_and_skips_in_place_appends() {
    let src = r#"std::string join(const std::vector<std::string>& rows){std::string out; for(const auto& row:rows) out=out+"ab"; return out;}"#;
    for (expr, bound, unit) in [
        (
            "\"ab\"",
            "2 × rows.size() × (rows.size() + 1) / 2",
            "characters in concatenation results",
        ),
        ("row", "rows.size()", "rebuilds"),
        (
            "'x'",
            "rows.size() × (rows.size() + 1) / 2",
            "characters in concatenation results",
        ),
    ] {
        let hits = review(&src.replace("\"ab\"", expr));
        let [d] = hits.as_slice() else {
            panic!("{expr} {hits:?}")
        };
        assert_eq!(d.id, "perf.cpp.growing_concatenation");
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.work_unit.as_deref(), Some(unit));
        assert_eq!(w.work_bound.as_deref(), Some(bound));
    }
    for change in [
        "out+=row",
        "out.append(row)",
        "out=std::move(out)+row",
        "out=out+\"\"",
        "out=out+\"a\\0b\"",
        "out=row+out",
    ] {
        assert!(
            review(&src.replace("out=out+\"ab\"", change)).is_empty(),
            "{change}"
        );
    }
}

#[test]
fn capped_drivers_and_capped_work_follow_local_guards() {
    const LOOP: &str = "for(int row: rows) result+=std::count(keys.begin(),keys.end(),row);";
    for guard in [
        "if(rows.size()<=1)",
        "auto n=rows.size(); if(n>1)return 0;",
        "auto n=rows.size(); const auto k=n; if(k>1)return 0;",
        "const bool single=rows.size()==1; if(!single)return 0;",
        "auto copy=rows; if(copy.size()>1)return 0;",
        "if(not keys.empty())return 0;",
        "if(keys.size()<=1)",
        "if(keys.size()>1)return 0;",
        "if(rows.empty())",
    ] {
        assert!(
            review(&function(&format!("{guard} {LOOP}"))).is_empty(),
            "{guard}"
        );
    }
    for guard in [
        "if(!rows.empty())",
        "if(keys.empty())return 0;",
        "if(rows.size()>1)",
    ] {
        assert_eq!(
            review(&function(&format!("{guard} {LOOP}"))).len(),
            1,
            "{guard}"
        );
    }
}

#[test]
fn dead_branches_and_alternative_operators_skip_unevaluated_calls() {
    for guard in [
        "constexpr bool enabled{false}; if constexpr(enabled)",
        "constexpr bool enabled(false); if(enabled)",
        "bool enabled{false}; auto again=enabled; if(again)",
        "const int enabled{0}; if(enabled)",
        "if(1==0)",
        "if constexpr(3<2)",
        "if(0U)",
        "if(not true)",
        "if(true or false)return 0;",
    ] {
        let src = function(&format!(
            "{guard} for(int row : rows) result+=std::count(keys.begin(),keys.end(),row);"
        ));
        assert!(review(&src).is_empty(), "{guard}");
    }
    for left in ["false and", "true or", "not true &&", "false &&", "true ||"] {
        assert!(
            review(&range(&format!(
                "if({left} std::count(keys.begin(),keys.end(),row)) ++result;"
            )))
            .is_empty(),
            "{left}"
        );
    }
    assert_eq!(
        review(&range(
            "if(true and std::count(keys.begin(),keys.end(),row)) ++result;"
        ))
        .len(),
        1
    );
}

#[test]
fn ambiguous_counter_and_moved_or_changed_ranges_skip_reuse() {
    let src = function(
        "for(size_t i=0;i<rows.size();++i)result+=std::count(keys.begin(),keys.end(),rows[i]);",
    );
    assert!(
        review(&format!(
            "namespace test {{using size_t=unsigned char; {src} }}"
        ))
        .is_empty()
    );
    for change in [
        "auto moved=(std::vector<int>&&)keys;",
        "auto moved=std::move(keys);",
        "auto moved=static_cast<std::vector<int>&&>(keys);",
        "keys.clear();",
        "keys[0]=row;",
        "auto& alias=keys; alias.clear();",
        "*keys.begin()=row;",
    ] {
        let src = range(&format!(
            "result+=std::accumulate(keys.begin(),keys.end(),0);{change}"
        ))
        .replace("const std::vector<int>& keys", "std::vector<int>& keys");
        assert!(review(&src).is_empty(), "{change}");
    }
}

#[test]
fn unsupported_ranges_and_partial_or_replaced_searches_stay_quiet() {
    for change in [
        "std::find(keys.begin(), keys.begin(), row)",
        "std::find(keys.begin()+1, keys.end(), row)",
        "std::find(keys.rbegin(), keys.rbegin(), row)",
        "custom::find(keys.begin(), keys.end(), row)",
        "std::find_if(keys.begin(), keys.end(), [row](int v){return v==row;})",
    ] {
        assert!(
            review(&MISSING.replace(FIND, change)).is_empty(),
            "{change}"
        );
    }
    for src in [
        MISSING.replace("++count;", "break;"),
        MISSING.replace("++count;", "return count;"),
        MISSING.replace(
            "for (int row : rows)",
            "for (int row : std::vector<int>{1})",
        ),
        MISSING.replace("std::vector<int>", "std::unordered_set<int>"),
        format!("#include \"unknown.hpp\"\n{MISSING}"),
        format!("#define find(x,y,z) y\n{MISSING}"),
        format!("template<class T> {MISSING}"),
    ] {
        assert!(review(&src).is_empty(), "{src}");
    }
}
