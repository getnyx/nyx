//! Java loop evidence, including aliases and effects beyond the driver.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{AsyncPattern, Bound, Value},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

fn full() -> Config {
    let mut c = Config::default();
    c.advisory.performance = PerformanceMode::Full;
    c
}

fn scan(src: &str, c: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("Report.java"), c, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf.java."))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

fn review(method: &str) -> Vec<Diag> {
    scan(
        &format!(
            "import java.util.*; import java.util.concurrent.*; import java.util.regex.Pattern; class Report {{ {method} }}"
        ),
        &full(),
    )
}

const REPORT: &str = r#"package example;
import java.util.*;
class Report {
    static List<Integer> missing(List<Integer> rows, List<Integer> keys) {
        List<Integer> out = new ArrayList<>();
        var known = keys;
        for (int row : rows) {
            if (!known.contains(row)) out.add(row);
        }
        return out;
    }
}
"#;

#[test]
fn list_aliases_conditions_and_source_identity() {
    let found = scan(REPORT, &full());
    let [d] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(d.id, "perf.java.repeated_linear_search");
    assert_eq!(d.line, 8);
    assert!(!d.finding_id.is_empty());
    let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(work.function, "Report.missing");
    assert_eq!(work.loop_span.line, 7);
    assert_eq!(work.operation_span.line, 8);
    assert_eq!(work.work_bound.as_deref(), Some("len(rows) × len(keys)"));
    assert!(work.suggestion.contains("HashSet"));
    let mut disabled = full();
    disabled.analysis.disabled_rules.push(d.id.clone());
    assert!(scan(REPORT, &disabled).is_empty());
    assert!(scan(REPORT, &Config::default()).is_empty());
    let mut off = Config::default();
    off.advisory.database = true;
    off.advisory.performance = PerformanceMode::Off;
    assert!(scan(REPORT, &off).is_empty());
}

#[test]
fn typed_indexed_search_records_arguments_and_cost() {
    let src = "import java.util.List; class Report { static void indices(int[] rows, List<Integer> keys) { for(int i=0;i<rows.length;++i) keys.indexOf(rows[i]); }}";
    let a = analyse_file_fused(
        src.as_bytes(),
        Path::new("Report.java"),
        &full(),
        None,
        None,
    )
    .unwrap();
    let f = a.summaries.iter().find(|f| f.name == "indices").unwrap();
    let facts = f.performance.as_ref().unwrap();
    assert_eq!(facts.operations[0].subject, Value::Param(1));
    assert_eq!(
        facts.cost.cpu.evaluate(&|v| match v {
            Bound::Length(Value::Param(0)) => Some(9),
            Bound::Length(Value::Param(1)) => Some(8),
            _ => None,
        }),
        Some(72)
    );
    let hits = scan(src, &full());
    let [found] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert!(found.message.as_ref().unwrap().contains("-1"));
}

#[test]
fn explicit_array_probes_require_first_match_and_equality() {
    let src = "int count(int[] rows,int[] keys){ int hits=0; for(int x:rows){for(int k:keys){if(k==x){hits++; break;}}} return hits; }";
    let hits = review(src);
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.java.repeated_linear_search");
    for alt in [
        src.replace("int x", "long x"),
        src.replace("int x", "Integer x"),
        src.replace("int k", "long k"),
        src.replace("k==x", "k<x"),
        src.replace("break;", ""),
        src.replace("hits++;", "emit(k);"),
        src.replace("int[]", "double[]")
            .replace("int k", "double k")
            .replace("int x", "double x"),
    ] {
        assert!(review(&alt).is_empty(), "{alt}");
    }
}

#[test]
fn reductions_and_regex_compilation_require_invariant_inputs() {
    let src = r#"void compute(String[] rows, List<Integer> keys,int[] data) {
    for(String row:rows){
        Collections.max(keys);
        Collections.min(keys);
        Arrays.stream(data).sum();
        row.matches("abc");
        Pattern.compile("x").matcher(row).matches();
        Pattern.matches("a",row);
        Pattern.compile(row).matcher(row);
        String value=row.replaceAll(row,"");
    }
}"#;
    let hits = review(src);
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [3, 4, 5, 6, 7, 8],
        "{hits:?}"
    );
    for (i, d) in hits.iter().enumerate() {
        assert_eq!(d.id, "perf.java.invariant_computation");
        let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        if i >= 3 {
            assert_eq!(
                work.work_unit.as_deref(),
                Some("regular expression compilations")
            );
            assert_eq!(work.work_bound.as_deref(), Some("len(rows)"));
        }
    }
}

#[test]
fn copies_for_a_read_keep_snapshots_and_writes_distinct() {
    let src = r#"void read(int[] rows,int[] keys,List<Integer> values) {
    for(int i:rows){
        int n=keys.clone().length;
        int first=Arrays.copyOf(keys,keys.length)[0];
        int count=values.toArray().length;
        int m=new ArrayList<>(values).get(i);
        keys.clone()[0]=1;
        retain(keys.clone());
        int[] snapshot=keys.clone();
        int j=Arrays.copyOf(keys,1)[0];
    }
}"#;
    let hits = review(src);
    assert_eq!(
        hits.iter().map(|d| d.line).collect::<Vec<_>>(),
        [3, 4, 5, 6],
        "{hits:?}"
    );
    assert!(hits.iter().all(|d| d.id == "perf.java.repeated_allocation"));
}

#[test]
fn string_rebuilds_count_utf16_or_only_rebuilds() {
    for (body, bound) in [
        (r#"out+="🚀";"#, "2 × len(rows) × (len(rows) + 1) / 2"),
        ("out=out+x;", "len(rows)"),
    ] {
        let hits = review(&format!(
            r#"String join(String[] rows) {{String out=""; for(String x:rows) {{ {body} }} return out;}}"#
        ));
        let [d] = hits.as_slice() else {
            panic!("{body} {hits:?}")
        };
        assert_eq!(d.id, "perf.java.growing_concatenation");
        assert_eq!(
            d.evidence
                .as_ref()
                .unwrap()
                .performance
                .as_ref()
                .unwrap()
                .work_bound
                .as_deref(),
            Some(bound)
        );
    }
}

#[test]
fn async_submission_counts_tasks_and_excludes_coordination() {
    let src = "void submit(String[] rows){ for(String x:rows) { CompletableFuture.runAsync(()->process(x)); } }";
    let found = review(src);
    let [d] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(d.id, "perf.java.unbounded_tasks");
    let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(work.async_pattern, Some(AsyncPattern::TaskSubmission));
    assert_eq!(work.work_unit.as_deref(), Some("task submissions"));
    assert_eq!(work.work_bound.as_deref(), Some("len(rows)"));
    for alt in [
        src.replace("process(x)", "process(x), executor"),
        src.replace("x));", "x)).join();"),
        src.replace("CompletableFuture", "limit.acquire(); CompletableFuture"),
        src.replace("for(", "if(rows.length<5) for("),
        src.replace("process(x)", "process(fixed)"),
    ] {
        assert!(review(&alt).is_empty(), "{alt}");
    }
}

#[test]
fn changes_caches_bounds_and_shadowing_prevent_unsafe_reuse() {
    for body in [
        "for(int x:rows){keys.add(x);keys.contains(x);}",
        "var alias=keys;for(int x:rows){alias.set(0,x);Collections.max(keys);}",
        "for(int x:rows){alter(keys);keys.contains(x);}",
        "if(keys instanceof ArrayList<?> alias){for(int x:rows){alias.remove(0);keys.contains(x);}}",
        "java.util.function.Supplier<List<Integer>> get=()->keys;for(int x:rows){get.get().clear();keys.contains(x);}",
        "java.util.function.Supplier<List<Integer>> get=()->{return keys;};for(int x:rows){get.get().clear();keys.contains(x);}",
        "List<Integer> alias=switch(rows.length){case 1 -> keys;default -> other;};for(int x:rows){alias.clear();keys.contains(x);}",
        "Runnable clear=keys::clear;for(int x:rows){clear.run();keys.contains(x);}",
        "List<Integer> alias=xflag ? keys : other;for(int x:rows){alias.clear();keys.contains(x);}",
        "int[] alias=(int[]) data;for(int x:rows){alias[0]=x;Arrays.stream(data).sum();}",
        "for(int x:rows){data[0]=x;Arrays.stream(data).sum();}",
        "for(int x:rows){if(!cache.containsKey(x))keys.contains(x);}",
        "for(int x:rows){if(false)keys.contains(x);}",
        "for(int x:rows){keys.contains(x);break;}",
        "for(int i=0;i<4;i++)keys.contains(i);",
        "for(int i=0;i<keys.size();i++){Collections.addAll(keys, 1, 2);Collections.max(other);}",
        "for(int i=0;i<rows.length;i++){if(i==0)keys.contains(i);}",
        "for(int i=0;i<rows.length;i++){i++;keys.contains(i);}",
        "for(int x:rows){Runnable f=()->keys.contains(x);}",
        "for(int x:rows){var Collections=custom;Collections.max(keys);}",
        "String out=\"\";for(int x:rows){out+=\"!\";use(out);}",
    ] {
        let src = format!(
            "void check(int[] rows,List<Integer> keys,List<Integer> other,int[] data,boolean xflag){{{body}}}"
        );
        let hits = review(&src);
        assert!(hits.is_empty(), "{body}: {hits:?}");
    }
    for source in [
        "import static p.Fakes.*; import java.util.Collections; import java.util.List; class Test {void f(int[] rows,List<Integer> keys){for(int x:rows)Collections.max(keys);}}",
        "import java.util.Set; class Test {void f(int[] rows, Set<Integer> keys){for(int x:rows)keys.contains(x);}}",
        "import java.util.*; class List<T>{boolean contains(int x){return true;}} class Test {void f(int[] rows,List<Integer> keys){for(int x:rows)keys.contains(x);}}",
        "import foo.List; class Test {void f(int[] rows,List<Integer> keys){for(int x:rows)keys.contains(x);}}",
    ] {
        assert!(scan(source, &full()).is_empty(), "{source}");
    }
}
