use nyx_scanner::ast::{extract_all_summaries_from_bytes, run_rules_on_bytes};
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::performance::{Bound, OperationKind, Value};
use nyx_scanner::utils::config::{Config, PerformanceMode};
use std::path::Path;

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn scratch(path: &str, code: &str) -> Vec<Diag> {
    run_rules_on_bytes(code.as_bytes(), Path::new(path), &full(), None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf."))
        .collect()
}

fn python(seed: &str, uses: &str) -> String {
    format!(
        "def work(rows: list[int], width: int):\n    for key in rows:\n        buf = {seed}\n        {uses}\n"
    )
}

fn rust(seed: &str, uses: &str) -> String {
    format!(
        "fn work(rows: &[usize], width: usize) {{\n    for key in rows {{\n        let mut buf = {seed};\n        {uses}\n    }}\n}}"
    )
}

#[test]
fn repeated_fills_keep_separate_driver_and_width_inputs() {
    for (path, code) in [
        (
            "work.py",
            python("[0] * width", "buf[key] = 1\n        result = buf[key]"),
        ),
        ("work.py", python("width * [None]", "buf[0] = 2")),
        (
            "lib.rs",
            rust("vec![0u8; width]", "buf[*key] = 1; let result = buf[*key];"),
        ),
        ("lib.rs", rust("std::vec![1; width]", "buf[0] = 7;")),
    ] {
        let findings = scratch(path, &code);
        assert_eq!(findings.len(), 1, "{code}: {findings:?}");
        let w = findings[0]
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_ref()
            .unwrap();
        assert_eq!(w.work_bound.as_deref(), Some("len(rows) × width"));
        assert_eq!(w.work_unit.as_deref(), Some("elements initialized"));
        assert_eq!(w.operation_span.line, 3);
        assert!(w.suggestion.contains("Reset"));
        let summaries =
            extract_all_summaries_from_bytes(code.as_bytes(), Path::new(path), &full(), None)
                .unwrap()
                .0;
        let f = summaries
            .iter()
            .find(|s| s.name == "work")
            .unwrap()
            .performance
            .as_ref()
            .unwrap();
        let allocations = f
            .operations
            .iter()
            .filter(|o| o.kind == OperationKind::Allocate)
            .collect::<Vec<_>>();
        assert_eq!(allocations.len(), 1);
        assert_eq!(allocations[0].units, Bound::Scalar(Value::Param(1)));
        assert_eq!(
            allocations[0].subject,
            Value::Local(allocations[0].span.start)
        );
    }
}

#[test]
fn fixed_and_source_sized_fills_still_require_an_actual_use() {
    for (path, code, bound) in [
        ("work.py", python("[False] * 16", "buf[0] = True"), "16"),
        (
            "work.py",
            python("[0] * len(rows)", "buf[0] = 1"),
            "len(rows)",
        ),
        ("lib.rs", rust("vec![0u16; 32]", "buf[0] = 7;"), "32"),
    ] {
        let findings = scratch(path, &code);
        assert_eq!(findings.len(), 1, "{code}");
        let w = findings[0]
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_ref()
            .unwrap();
        assert_eq!(w.work_bound, Some(format!("len(rows) × {bound}")));
    }
}

#[test]
fn scratch_buffers_do_not_escape_or_change_shape() {
    for source in [
        python("[0] * width", "buf[0] = 1\n        archive.append(buf)"),
        python("[0] * width", "buf[0] = 1\n        width += 1"),
        python("[0] * width", "buf[0] = 1\n        callback = lambda: buf"),
        python("[0] * key", "buf[0] = 1"),
        python("[0] * 0", "n = len(buf)"),
        python("[shared] * width", "buf[0] = 1"),
        python("[0] * width", "buf[0] = 1\n    return buf"),
        python("[0] * width", "buf[0] = 1\n        buf.append(key)"),
        python("[0] * width", "pass"),
        python("[0] * 16", "del buf[0]\n        n = len(buf)"),
        python("bytearray(16)", "del buf[0]\n        n = len(buf)"),
        python("[0] * width", "buf[key,] = 1"),
    ] {
        assert!(scratch("work.py", &source).is_empty(), "{source}");
    }
    for source in [
        rust("vec![0u8; width]", "buf[0] = 1; dest.push(buf);"),
        rust("vec![0u8; width]", "buf[0] = 1; let reference = &buf[0];"),
        rust("vec![0u8; width]", "buf[0] = 1; let alias = buf;"),
        rust("vec![0u8; width]", "buf[0] = 1; buf.push(2);"),
        rust("vec![0u8; width]", "buf[0] = 1; let f = || buf[0];"),
        rust("vec![0u8; width]", "buf[0] = 1; println!(\"{buf:?}\");"),
        rust("vec![(); width]", "buf[0] = ();"),
        rust("vec![0; 0]", "let size = buf.len();"),
        rust("vec![0, 2]", "buf[0] = 1;"),
        rust("vec![0; width]", ""),
        format!(
            "macro_rules! vec {{ ($a:expr; $b:expr) => {{ [0; 1] }} }}\n{}",
            rust("vec![0u8; width]", "buf[0] = 1;")
        ),
    ] {
        assert!(scratch("lib.rs", &source).is_empty(), "{source}");
    }
}

#[test]
fn never_charge_full_slice_stores_or_immutable_tuple_identity_as_copies() {
    let code = "def fill(data: list[int], keys: tuple[int, ...]):\n    data[:] = keys\n    tmp = keys[:]\n    return len(tmp)\n";
    let (summaries, ..) =
        extract_all_summaries_from_bytes(code.as_bytes(), Path::new("work.py"), &full(), None)
            .unwrap();
    let f = summaries
        .iter()
        .find(|s| s.name == "fill")
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert!(f.operations.iter().all(|o| o.kind != OperationKind::Copy));
    assert!(f.mutated.contains(&Value::Param(0)));
}
