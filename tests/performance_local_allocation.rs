use nyx_scanner::ast::{extract_all_summaries_from_bytes, run_rules_on_bytes};
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::performance::{Bound, Value};
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

const PYTHON: &str = "perf.python.repeated_allocation";
const RUST: &str = "perf.rust.repeated_allocation";
const CAPACITY: &str = "perf.rust.repeated_buffer_allocation";
const CLONE: &str = "perf.rust.redundant_buffer_clone";

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn allocations(path: &str, source: &str) -> Vec<Diag> {
    let cfg = full();
    let mut findings = run_rules_on_bytes(source.as_bytes(), Path::new(path), &cfg, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| matches!(d.id.as_str(), PYTHON | RUST | CAPACITY | CLONE))
        .collect::<Vec<_>>();
    findings.sort_by_key(|d| (d.line, d.col));
    findings
}

#[test]
fn scratch_storage_can_be_reused_without_allocating_for_an_empty_input() {
    for (path, rule, before, after) in [
        (
            "app.py",
            PYTHON,
            "def work(rows: list[int], width: int):
    for row in rows:
        scratch = bytearray(width)
        scratch[0] = row
        size = len(scratch)
",
            "def work(rows: list[int], width: int):
    scratch = None
    for row in rows:
        if scratch is None:
            scratch = bytearray(width)
        scratch[0] = row
        size = len(scratch)
",
        ),
        (
            "lib.rs",
            RUST,
            "fn work(rows: &[u8], width: usize) {
    for row in rows {
        let mut scratch = Vec::<u8>::with_capacity(width);
        scratch.push(*row);
        let size = scratch.len();
    }
}",
            "fn work(rows: &[u8], width: usize) {
    let mut scratch = Vec::<u8>::new();
    for row in rows {
        scratch.clear();
        scratch.reserve(width);
        scratch.push(*row);
        let size = scratch.len();
    }
}",
        ),
    ] {
        let findings = allocations(path, before);
        assert_eq!(findings.len(), 1, "{path}: {findings:?}");
        assert_eq!((findings[0].id.as_str(), findings[0].line), (rule, 3));
        assert!(
            findings[0]
                .message
                .as_deref()
                .unwrap()
                .contains("first use")
        );
        assert!(allocations(path, after).is_empty(), "{path}");
    }
}

#[test]
fn size_only_copies_scale_with_both_inputs_and_disappear_after_borrowing() {
    for (file, rule, before, after) in [
        (
            "app.py",
            PYTHON,
            "def work(rows: list, data: list):
    for row in rows:
        size = len(list(data))
",
            "def work(rows: list, data: list):
    for row in rows:
        size = len(data)
",
        ),
        (
            "lib.rs",
            RUST,
            "fn work(rows: &[u8], data: &[u8]) {
    for row in rows {
        let copy = data.to_vec();
        let size = copy.len();
    }
}",
            "fn work(rows: &[u8], data: &[u8]) {
    for row in rows {
        let size = data.len();
    }
}",
        ),
    ] {
        let findings = allocations(file, before);
        assert_eq!(findings.len(), 1, "{file}: {findings:?}");
        assert_eq!(findings[0].id, rule);
        assert!(allocations(file, after).is_empty());
        let (summaries, ..) =
            extract_all_summaries_from_bytes(before.as_bytes(), Path::new(file), &full(), None)
                .unwrap();
        let facts = summaries[0].performance.as_deref().unwrap();
        for (rows, data) in [(0, 1024), (3, 256), (100, 256), (100, 512)] {
            let units = facts.cost.allocation.evaluate(&|b| match b {
                Bound::Length(Value::Param(0)) => Some(rows),
                Bound::Length(Value::Param(1)) => Some(data),
                _ => None,
            });
            assert_eq!(units, Some(rows * data), "{file}: {facts:?}");
        }
    }
}

#[test]
fn read_only_copies_and_non_escaping_scratch_buffers_are_reported() {
    let py = "def lengths(rows: list, data: list):
    for row in rows:
        copy = data.copy()
        size = len(copy)

def bytes_per_row(rows: list):
    for row in rows:
        scratch = bytearray(256)
        scratch[0] = row
";
    let rs = "fn lengths(rows: &[u8], data: Vec<u8>) {
    for row in rows {
        let tmp = data.clone();
        let empty = tmp.is_empty();
    }
}
fn chars(rows: &[u8]) {
    for row in rows {
        let mut text = String::with_capacity(rows.len());
        text.push('x');
    }
}";
    for (file, code, expected) in [("app.py", py, [3, 8]), ("lib.rs", rs, [3, 9])] {
        let findings = allocations(file, code);
        assert_eq!(
            findings.iter().map(|d| d.line).collect::<Vec<_>>(),
            expected,
            "{file}: {findings:?}"
        );
    }
}

#[test]
fn python_rejects_escapes_captures_mutations_and_observable_constructors() {
    for usage in [
        "other = scratch",
        "save(scratch)",
        "rows.append(scratch)",
        "later = lambda: len(scratch)",
        "yield scratch",
        "size = len(scratch)\n    return scratch",
        "size = len(scratch)\n    return locals()",
    ] {
        let code = format!(
            "def work(rows: list):\n    for row in rows:\n        scratch = bytearray(256)\n        {usage}\n"
        );
        assert!(allocations("app.py", &code).is_empty(), "{usage}");
    }
    for code in [
        "def work(rows: list, data: list):
    alias = data
    for row in rows:
        size = len(data.copy())
        alias.append(row)
",
        "def work(rows: list, bytearray):
    for row in rows:
        scratch = bytearray(256)
        size = len(scratch)
",
        "def work(rows: list, width: int):
    for row in rows:
        scratch = bytearray(width)
        size = len(scratch)
        width += 1
",
        "def work(rows: list, source: list, other: list):
    for row in rows:
        scratch = bytearray(len(source))
        size = len(scratch)
        other.append(row)
",
    ] {
        assert!(allocations("app.py", code).is_empty(), "{code}");
    }
}

#[test]
fn rust_skips_transfers_custom_clones_zero_sized_elements_and_ambiguous_aliases() {
    for body in [
        "let mut buffer = Vec::<u8>::with_capacity(width); buffer.push(*row); save(buffer);",
        "let copied = data.to_vec(); let n = copied.len();",
        "let mut empty = Vec::<()>::with_capacity(width); empty.push(());",
        "let mut alias = String::with_capacity(width); alias.push('a'); let escaped = alias.as_ptr();",
        "let mut buf = Vec::<u8>::with_capacity(width); buf.push(*row); let owned = buf;",
        "let mut tmp = rows.to_vec(); tmp.push(*row); let n = tmp.len();",
    ] {
        let code = format!(
            "fn work<T: Clone>(rows: &[u8], data: &[T], width: usize) {{
    for row in rows {{
        {body}
    }}
}}"
        );
        assert!(allocations("lib.rs", &code).is_empty(), "{body}");
    }
}

#[test]
fn an_untyped_vector_requires_evidence_that_its_elements_need_storage() {
    for (value, count) in [("1u8", 1), ("()", 0), ("opaque", 0)] {
        let code = format!(
            "fn work<T: Copy>(rows: &[u8], width: usize, opaque: T) {{
    for row in rows {{
        let mut scratch = Vec::with_capacity(width);
        scratch.push({value});
    }}
}}"
        );
        let findings = allocations("lib.rs", &code);
        assert_eq!(findings.len(), count, "{value}: {findings:?}");
    }
}

#[test]
fn existing_rust_rules_keep_sole_ownership_of_their_findings() {
    let code = "fn work(rows: &[u8], data: Vec<u8>) {
    for row in rows {
        let mut scratch = Vec::<u8>::with_capacity(256);
        scratch.push(*row);
        let size = data.clone().len();
    }
}";
    let findings = allocations("lib.rs", code);
    assert_eq!(
        findings.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        [CAPACITY, CLONE]
    );
}

#[test]
fn cloning_a_reference_does_not_copy_the_referenced_vector() {
    let code = "fn f(rows: &[u8], data: &Vec<u8>) {
    let alias = &data;
    for row in rows {
        let copy = alias.clone();
        let n = copy.len();
    }
}";
    let hits = allocations("lib.rs", code);
    assert!(hits.is_empty(), "{hits:?}");
}
