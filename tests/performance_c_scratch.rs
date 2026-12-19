//! Temporary C byte buffers need one allocation, owner and release.
use nyx_scanner::ast::{extract_all_summaries_from_bytes, run_rules_on_bytes};
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::performance::{Bound, OperationKind, Value};
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

const PATH: &str = "buffer.c";
const RULE: &str = "perf.c.repeated_allocation";
const SOURCE: &str = r#"#include <stdlib.h>
#include <string.h>
void process(size_t n, size_t width, const char *rows) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char *buf = malloc(width);
        if (!buf) break;
        memset(buf, 0, width);
        buf[0] = rows[i];
        free(buf);
    }
}
"#;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn allocations(source: &str, cfg: &Config) -> Vec<Diag> {
    run_rules_on_bytes(source.as_bytes(), Path::new(PATH), cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == RULE)
        .collect()
}

#[test]
fn first_use_and_release_keep_width_separate_from_iterations() {
    let mut cfg = full();
    for (source, expected) in [
        (SOURCE.to_owned(), "n × width"),
        (
            SOURCE
                .replace("malloc(width)", "calloc(width, 1)")
                .replace("if (!buf) break;", "if (buf == NULL) { continue; }")
                .replace("memset(buf, 0, width);", "")
                .replace("rows[i]", "(unsigned char)i"),
            "n × width",
        ),
        (
            SOURCE
                .replace("unsigned char", "char")
                .replace("!buf", "NULL == buf")
                .replace("break;", "return;")
                .replace("malloc(width)", "malloc(32)")
                .replace("0, width", "0, 32")
                .replace("rows[i]", "'x'"),
            "n × 32",
        ),
    ] {
        let hits = allocations(&source, &cfg);
        assert_eq!(hits.len(), 1, "{source}");
        let work = hits[0]
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_ref()
            .unwrap();
        assert_eq!(work.operation_span.line, 5);
        assert_eq!(work.iteration_bound.as_deref(), Some("n"));
        assert_eq!(work.work_bound.as_deref(), Some(expected));
        assert_eq!(work.work_unit.as_deref(), Some("bytes requested"));
    }
    let (summaries, ..) =
        extract_all_summaries_from_bytes(SOURCE.as_bytes(), Path::new(PATH), &cfg, None).unwrap();
    let facts = summaries
        .iter()
        .find(|f| f.name == "process")
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    let operations: Vec<_> = facts
        .operations
        .iter()
        .filter(|op| op.kind == OperationKind::Allocate)
        .collect();
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].units, Bound::Scalar(Value::Param(1)));
    assert!(matches!(operations[0].subject, Value::Local(_)));
    assert!(allocations(SOURCE, &Config::default()).is_empty());
    cfg.analysis.disabled_rules.push(RULE.into());
    assert!(allocations(SOURCE, &cfg).is_empty());
}

#[test]
fn changes_of_size_lifetime_and_ownership_prevent_reuse() {
    let cfg = full();
    for source in [
        SOURCE.replace("malloc(width)", "malloc(i)"),
        SOURCE
            .replace("malloc(width)", "malloc(31)")
            .replace("0, width", "0, 31"),
        SOURCE
            .replace("malloc(width)", "malloc(032)")
            .replace("0, width", "0, 032"),
        SOURCE.replace("size_t width", "int width"),
        SOURCE.replace("malloc(width)", "calloc(width, 2)"),
        SOURCE.replace("0, width", "0, n"),
        SOURCE.replace("free(buf);", "free(buf); width++;"),
        SOURCE.replace("for (size_t", "width = n; for (size_t"),
        SOURCE.replace("!buf", "buf"),
        SOURCE.replace("if (!buf) break;", ""),
        SOURCE.replace("break;", "{ free(buf); break; }"),
        SOURCE.replace("free(buf);", ""),
        SOURCE.replace("free(buf);", "free(buf); free(buf);"),
        SOURCE.replace("free(buf);", "free(NULL);"),
        SOURCE.replace("free(buf);", "if (i) free(buf);"),
        SOURCE.replace("free(buf);", "unsigned char *other = buf; free(other);"),
        SOURCE.replace("free(buf);", "archive(buf); free(buf);"),
        SOURCE.replace("buf[0] = rows[i];", ""),
        SOURCE.replace("rows[i]", "consume(buf)"),
        SOURCE.replace("i < n", "i < 4"),
        SOURCE.replace("#include <stdlib.h>", "#include <stddef.h>"),
        SOURCE.replace("#include <string.h>", ""),
        format!("#define free release\n{SOURCE}"),
    ] {
        assert!(allocations(&source, &cfg).is_empty(), "{source}");
    }
}
