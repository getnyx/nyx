//! String destination scans and POSIX thread creation in counted loops.
use nyx_scanner::{
    ast::run_rules_on_bytes,
    commands::scan::Diag,
    performance::{AsyncPattern, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

const GROWTH: &str = "perf.c.growing_concatenation";
const THREADS: &str = "perf.c.unbounded_threads";
const SPAWN: &str = r#"#include <pthread.h>
void *worker(void *);
void spawn(pthread_t *threads, size_t n, void *ctx) {
    for (size_t i = 0; i < n; ++i) {
        pthread_create(&threads[i], NULL, worker, ctx);
    }
}
"#;
const APPEND: &str = r#"#include <string.h>
void build(char *out, const char **rows, size_t n) {
    out[0] = '\0';
    for (size_t i = 0; i < n; ++i)
        strcat(out, "abc");
}
"#;

fn scan(src: &str, cfg: &Config) -> Vec<Diag> {
    run_rules_on_bytes(src.as_bytes(), Path::new("jobs.c"), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| matches!(d.id.as_str(), GROWTH | THREADS))
        .collect()
}

fn full() -> Config {
    let mut c = Config::default();
    c.advisory.performance = PerformanceMode::Full;
    c
}

#[test]
fn creation_attempts_follow_the_loop_even_if_a_separate_loop_joins_workers() {
    for src in [
        SPAWN.to_owned(),
        SPAWN.replace("worker, ctx", "worker, NULL"),
        SPAWN
            .replace("void *ctx", "int *ctx")
            .replace("worker, ctx", "worker, &ctx[i]"),
        SPAWN.replace(
            "void *worker(void *);",
            "static void *worker(void *data) { return data; }",
        ),
        SPAWN.replace(
            "\n}\n",
            "\n    for (size_t j = 0; j < n; ++j) pthread_join(threads[j], NULL);\n}\n",
        ),
    ] {
        let hits = scan(&src, &full());
        let [hit] = hits.as_slice() else {
            panic!("{src} {hits:?}")
        };
        assert_eq!(hit.id, THREADS);
        let work = hit.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(
            (hit.line, work.loop_span.line, work.operation_span.line),
            (5, 4, 5)
        );
        assert_eq!(work.async_pattern, Some(AsyncPattern::ThreadLaunch));
        assert_eq!(work.work_unit.as_deref(), Some("thread creation attempts"));
        assert_eq!(work.work_bound.as_deref(), Some("n"));
    }
}

#[test]
fn bounded_coordinated_and_indirect_starts_are_excluded() {
    for src in [
        SPAWN.replace("#include <pthread.h>", "#include <stddef.h>"),
        format!("#define pthread_create my_submit\n{SPAWN}"),
        SPAWN.replace("pthread_t *threads", "int *threads"),
        SPAWN.replace("threads[i]", "threads[0]"),
        SPAWN.replace("void *worker(void *);", ""),
        SPAWN.replace("void *worker(void *);", "void worker(void *);"),
        SPAWN.replace("void *worker(void *);", "void *(*worker)(void *);"),
        SPAWN.replace("worker, ctx", "ops.worker, ctx"),
        SPAWN.replace("worker, ctx", "worker, prepare(ctx)"),
        SPAWN.replace("i < n", "i < 16"),
        SPAWN
            .replace("size_t n", "size_t batch_size")
            .replace("i < n", "i < batch_size"),
        SPAWN.replace("for (", "if (n > 32) return;\n    for ("),
        SPAWN.replace("for (", "if (n < 16) for ("),
        SPAWN.replace("pthread_create", "wait_for_slot(); pthread_create"),
        SPAWN.replace(
            "worker, ctx);",
            "worker, ctx); pthread_join(threads[i], NULL);",
        ),
    ] {
        assert!(scan(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn growing_prefix_includes_each_terminator_and_variable_width_counts_scans() {
    for (src, bound, unit, kind) in [
        (
            APPEND.to_owned(),
            "n + 3 × n × (n − 1) / 2",
            "byte positions scanned",
            WorkBoundKind::InputProduct,
        ),
        (
            APPEND.replace("'\\0'", "0").replace("\"abc\"", "\"x\""),
            "n × (n + 1) / 2",
            "byte positions scanned",
            WorkBoundKind::InputProduct,
        ),
        (
            APPEND.replace("\"abc\"", "rows[i]"),
            "n",
            "destination scans",
            WorkBoundKind::Input,
        ),
    ] {
        let hits = scan(&src, &full());
        let [hit] = hits.as_slice() else {
            panic!("{src} {hits:?}")
        };
        assert_eq!(hit.id, GROWTH);
        let work = hit.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(
            (hit.line, work.loop_span.line, work.operation_span.line),
            (5, 4, 5)
        );
        assert_eq!(work.work_bound.as_deref(), Some(bound));
        assert_eq!(work.work_unit.as_deref(), Some(unit));
        assert_eq!(work.bound_kind, kind);
    }
    for init in [
        "char out[128] = \"\";",
        "char out[128] = {0};",
        "char out[128]; out[0] = 0;",
    ] {
        let code = APPEND
            .replace("char *out, ", "")
            .replace("out[0] = '\\0';", init);
        assert_eq!(scan(&code, &full()).len(), 1, "{code}");
    }
}

#[test]
fn growth_requires_an_empty_writable_destination_and_a_proven_source() {
    for src in [
        APPEND.replace("#include <string.h>", "#include <stddef.h>"),
        format!("#define strcat(a,b) append(a,b)\n{APPEND}"),
        APPEND.replace("char *out", "const char *out"),
        APPEND.replace("out[0] = '\\0';", ""),
        APPEND.replace("out[0]", "out[1]"),
        APPEND.replace("'\\0'", "'x'"),
        APPEND.replace("out[0]", "save(out); out[0]"),
        APPEND.replace("for (", "capture(out); for ("),
        APPEND.replace(
            "strcat(out, \"abc\");",
            "{ out[0]=0; strcat(out, \"abc\"); }",
        ),
        APPEND.replace(
            "strcat(out, \"abc\");",
            "{ strcat(out, \"abc\"); save(out); }",
        ),
        APPEND.replace("\"abc\"", "\"\""),
        APPEND.replace("\"abc\"", "\"\\0abc\""),
        APPEND.replace("\"abc\"", "\"é\""),
        APPEND.replace("\"abc\"", "rows[0]"),
        APPEND.replace("\"abc\"", "out"),
        APPEND
            .replace("\"abc\"", "rows[i]")
            .replace("char **rows", "int **rows"),
        APPEND.replace("strcat(out, \"abc\")", "strncat(out, \"abc\", 2)"),
    ] {
        assert!(scan(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn resources_are_full_review_only_and_individually_suppressible() {
    let src = format!("{SPAWN}{APPEND}");
    assert!(scan(&src, &Config::default()).is_empty());
    let mut cfg = full();
    cfg.advisory.performance = PerformanceMode::Off;
    cfg.advisory.database = true;
    assert!(scan(&src, &cfg).is_empty());
    for (disabled, kept) in [(THREADS, GROWTH), (GROWTH, THREADS)] {
        let mut cfg = full();
        cfg.analysis.disabled_rules.push(disabled.into());
        let hits = scan(&src, &cfg);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, kept);
    }
}
