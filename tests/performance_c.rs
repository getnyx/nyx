//! C source work has separate scalar, byte-span and terminated-string bounds.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{Bound, Value, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;
const REPORT: &str = r"#include <string.h>
size_t missing(const unsigned char *rows, size_t n, const char *keys) {
    size_t total = 0;
    for (size_t i = 0; i < n; ++i)
        if (strchr(keys, rows[i]) == NULL) ++total;
    return total;
}";
fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}
fn scan(src: &str, path: &str, cfg: &Config) -> Vec<Diag> {
    run_rules_on_bytes(src.as_bytes(), Path::new(path), cfg, None, None)
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.id.starts_with("perf.c."))
        .collect()
}
fn review(src: &str) -> Vec<Diag> {
    scan(src, "missing.c", &full())
}

#[test]
fn source_spans_count_the_terminating_byte_and_respect_preview_gates() {
    let hits = review(REPORT);
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.c.repeated_linear_search");
    let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(work.function, "missing");
    assert_eq!(
        (d.line, work.loop_span.line, work.operation_span.line),
        (5, 4, 5)
    );
    assert_eq!(work.work_bound.as_deref(), Some("n × (strlen(keys) + 1)"));
    assert_eq!(work.bound_kind, WorkBoundKind::InputProduct);
    assert_eq!(
        &REPORT[work.operation_span.start as usize..work.operation_span.end as usize],
        "strchr(keys, rows[i])"
    );
    let mut cfg = full();
    cfg.analysis.disabled_rules.push(d.id.clone());
    assert!(scan(REPORT, "missing.c", &cfg).is_empty());
    for path in ["missing.cpp", "missing.C", "missing.h"] {
        assert!(scan(REPORT, path, &full()).is_empty(), "{path}");
    }
    for mode in [PerformanceMode::Auto, PerformanceMode::Off] {
        let mut cfg = Config::default();
        cfg.advisory.performance = mode;
        cfg.advisory.database = true;
        assert!(scan(REPORT, "missing.c", &cfg).is_empty());
    }
}

fn source(body: &str) -> String {
    format!(
        "#include <string.h>\nsize_t review(char *keys, const char *rows, size_t n, size_t k) {{size_t total=0; {body} return total; }}"
    )
}
fn loop_body(inner: &str) -> String {
    source(&format!("for(size_t i=0;i<n;i++){{{inner}}}"))
}

#[test]
fn loop_condition_gets_one_more_evaluation_than_the_body() {
    let src = source("for(size_t i=0;i<strlen(keys);i+=1) total+=keys[i]=='x';");
    let hits = review(&src);
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.c.invariant_computation");
    let work = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(work.iteration_bound.as_deref(), Some("strlen(keys)"));
    assert_eq!(
        work.work_bound.as_deref(),
        Some("(strlen(keys) + 1) × (strlen(keys) + 1)")
    );
    let analysis =
        analyse_file_fused(src.as_bytes(), Path::new("report.c"), &full(), None, None).unwrap();
    let facts = analysis
        .summaries
        .iter()
        .find(|s| s.name == "review")
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    for size in [0, 1, 10, 42] {
        assert_eq!(
            facts
                .cost
                .cpu
                .evaluate(&|b| (b == Bound::Length(Value::Param(0))).then_some(size)),
            Some((size + 1) * (size + 1))
        );
    }
}

#[test]
fn typed_drivers_and_byte_lengths_keep_units_distinct() {
    for (src, bound) in [
        (loop_body("total+=memchr(keys, rows[i], k)!=NULL;"), "n × k"),
        (
            loop_body("for(size_t j=0;j<k;++j) if(keys[j]==rows[i]){++total;break;}"),
            "n × k",
        ),
        (
            loop_body("total+=strlen(keys);")
                .replace("size_t n", "int n")
                .replace("size_t i", "int i"),
            "max(0, n) × (strlen(keys) + 1)",
        ),
        (
            source(
                "size_t i; const char *s=keys; for(i=0;i<n;++i) total+=strrchr(s,rows[i])!=NULL;",
            ),
            "n × (strlen(keys) + 1)",
        ),
        (
            loop_body("total+=strlen(keys);").replace("i<n", "i<16"),
            "16 × (strlen(keys) + 1)",
        ),
    ] {
        let hits = review(&src);
        let [d] = hits.as_slice() else {
            panic!("{src} {hits:?}")
        };
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.work_bound.as_deref(), Some(bound));
        assert_eq!(w.work_unit.as_deref(), Some("byte positions scanned"));
    }
}

#[test]
fn changing_inputs_induction_and_indirect_writes_cancel_repetition() {
    for body in [
        "keys++;",
        "keys[i]=0;",
        "++i;",
        "n--;",
        "char *p=keys; *p=1;",
        "observe(rows);",
        "foo(&i);",
        "int i=4;",
        "size_t *count=&n; *count=0;",
    ] {
        let src = loop_body(&format!("{body} total+=strlen(keys);"));
        assert!(review(&src).is_empty(), "{src}");
    }
    for header in [
        "unsigned char i=0;i<n;i++",
        "int i=0;i<n;i++",
        "size_t i=0;i<=n;i++",
        "size_t i=0;i<010;i++",
        "size_t i=1;i<n;i++",
        "size_t i=0;i<n;i+=2",
        "size_t i=0;i<4;i++",
        "size_t i=0;i<n;i--",
    ] {
        assert!(
            review(&source(&format!("for({header}) total+=strlen(keys);"))).is_empty(),
            "{header}"
        );
    }
}

#[test]
fn dead_single_use_or_unevaluated_sites_never_count_as_repeated() {
    for body in [
        "break; total+=strlen(keys);",
        "total+=strlen(keys); return total;",
        "if(!i) break; total+=strlen(keys);",
        "if(i) continue; total+=strlen(keys);",
        "if(i==0) total+=strlen(keys);",
        "if(0) total+=strlen(keys);",
        "total+=1 || strlen(keys);",
        "total+=0 ? strlen(keys): 0;",
        "total+=sizeof(strlen(keys));",
        "total+=_Generic(i, size_t: 1, default: strlen(keys));",
        "if(!total)total=strlen(keys);",
        "total+=strlen(rows+i);",
        "for(size_t j=0;j<k;++j) total+=keys[j]==rows[i];",
    ] {
        let src = loop_body(body);
        assert!(review(&src).is_empty(), "{src}");
    }
    for prefix in [
        "#define strchr(s, c) 0\n",
        "#define n 1\n",
        "#define for if\n",
    ] {
        assert!(review(&format!("{prefix}{REPORT}")).is_empty());
    }
    assert!(review(&REPORT.replace("#include <string.h>", "")).is_empty());
}

#[test]
fn switch_continues_and_outer_limits_can_restrict_a_site_to_one_visit() {
    let src = loop_body("switch(i){case 0:break;default:continue;} total+=strlen(keys);");
    assert!(review(&src).is_empty());
    for guard in [
        "if(n>1)return 0;",
        "if(n<=1)",
        "if(0 && n)",
        "if(n==0)",
        "if(2>n)",
        "if(n!=1)return 0;",
        "if(!n)",
        "if(n>4 && k)return 0;",
    ] {
        let src = source(&format!(
            "{guard} for(size_t i=0;i<n;++i)total+=strlen(keys);"
        ));
        assert!(review(&src).is_empty(), "{guard}");
    }
    for guard in [
        "if(!keys)return 0;",
        "if(!n)return 0;",
        "if(n<10)return 0;",
        "if(n>=10)",
    ] {
        let src = source(&format!(
            "{guard} for(size_t i=0;i<n;++i)total+=strlen(keys);"
        ));
        assert_eq!(review(&src).len(), 1, "{guard}");
    }
}

#[test]
fn opaque_headers_local_enumerators_and_external_stores_invalidate_proofs() {
    for header in ["\"local.h\"", "<app/config.h>", "HEADER"] {
        assert!(review(&format!("#include {header}\n{REPORT}")).is_empty());
    }
    for body in [
        "enum {n=64};total+=memchr(keys,i,n)!=NULL;",
        "enum {n=1};total+=strlen(keys);",
    ] {
        assert!(review(&loop_body(body)).is_empty());
    }
    for decl in ["extern struct Row row;", "{struct Row row;}"] {
        let src = format!(
            "struct Row{{char text[8];}};struct Row row;\n{}",
            source(&format!(
                "{decl} for(size_t i=0;i<n;++i){{ row=i%2?(struct Row){{\"abc\"}}:(struct Row){{\"b\"}};total+=strlen(keys); }}"
            ))
        );
        assert!(review(&src).is_empty(), "{src}");
    }
}

#[test]
fn boolean_constants_and_pool_initialization_do_not_indicate_repeated_work() {
    for guard in ["if(false)", "if(true)return 0;", "if(false || 0)"] {
        let src = source(&format!(
            "{guard} for(size_t i=0;i<n;++i)total+=strlen(keys);"
        ));
        assert!(
            review(&format!("#include <stdbool.h>\n{src}")).is_empty(),
            "{guard}"
        );
    }
    for (name, limit) in [
        ("start", "num_workers"),
        ("start", "nthreads"),
        ("start", "concurrency"),
        ("start", "num_cpus"),
        ("start", "active_cores"),
        ("start", "slots"),
        ("start_pool", "n"),
    ] {
        let src = format!(
            "#include <pthread.h>\nvoid *worker(void *);void {name}(pthread_t *threads,size_t {limit},void *ctx){{for(size_t i=0;i<{limit};++i)pthread_create(&threads[i],NULL,worker,ctx);}}"
        );
        assert!(review(&src).is_empty(), "{name} {limit}");
    }
}

#[test]
fn local_boolean_constants_and_sibling_counter_scopes_are_independent() {
    for flag in [
        "const _Bool active=0;",
        "const bool active=false;",
        "int active=0;",
    ] {
        let src = source(&format!(
            "{flag} if(active) for(size_t i=0;i<n;++i)total+=strlen(keys);"
        ));
        assert!(
            review(&format!("#include <stdbool.h>\n{src}")).is_empty(),
            "{flag}"
        );
    }
    let src = source(
        "for(size_t i=0;i<n;++i) total+=strlen(keys);\nfor(size_t i=0;i<k;++i) total+=strlen(rows);",
    );
    let mut bounds = review(&src)
        .into_iter()
        .map(|d| d.evidence.unwrap().performance.unwrap().work_bound.unwrap())
        .collect::<Vec<_>>();
    bounds.sort();
    assert_eq!(bounds, ["k × (strlen(rows) + 1)", "n × (strlen(keys) + 1)"]);
}
