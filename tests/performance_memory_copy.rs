//! Full-review copy proofs, including a helper's persisted evidence.
use nyx_scanner::{
    ast::{extract_all_summaries_from_bytes, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{Bound, OperationKind, Value},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

const PY: &str = "perf.python.repeated_allocation";
const RS: &str = "perf.rust.repeated_allocation";
const CLONE: &str = "perf.rust.redundant_buffer_clone";

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

fn copies(path: &str, code: &str) -> Vec<Diag> {
    run_rules_on_bytes(code.as_bytes(), Path::new(path), &full(), None, None)
        .unwrap()
        .into_iter()
        .filter(|d| matches!(d.id.as_str(), PY | RS | CLONE))
        .collect()
}

fn assert_read(path: &str, code: &str, original: &str) {
    let hits = copies(path, code);
    assert_eq!(hits.len(), 1, "{code}: {hits:?}");
    assert_eq!(hits[0].id, if path.ends_with(".py") { PY } else { RS });
    let proof = hits[0]
        .evidence
        .as_ref()
        .unwrap()
        .performance
        .as_ref()
        .unwrap();
    assert!(proof.operation.contains("read-only"), "{code}: {proof:?}");
    assert_eq!(proof.work_unit.as_deref(), Some("elements copied"));
    assert_eq!(proof.work_bound.as_deref(), Some("len(rows) × len(data)"));
    let fixed = code.replace(
        original,
        if original == "data.clone()" {
            "(&data)"
        } else {
            "data"
        },
    );
    assert!(copies(path, &fixed).is_empty(), "{fixed}");
}

#[test]
fn importing_a_member_named_like_its_crate_preserves_buffer_checks() {
    let source = "use anyhow::{anyhow, Result};
use std::env;
fn count() -> usize {
    let args: Vec<String> = env::args().collect();
    args.clone().len()
}";
    let found = copies("lib.rs", source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].id, CLONE);

    // A same-named local trait imported inside a block still supplies
    // its by-value method, shadowing the standard borrowed operation.
    let local = "mod custom {
    pub trait custom { fn clone(self) -> Vec<u8>; }
    impl custom for String { fn clone(self) -> Vec<u8> { vec![1] } }
}
fn count(s: String) -> usize { use custom::custom; s.clone().len() }";
    assert!(copies("lib.rs", local).is_empty());
}

#[test]
fn whole_list_copies_are_reported_at_the_copy_even_with_mixed_reads() {
    for (original, body) in [
        ("data[:]", "value = data[:][i]"),
        ("data[::]", "value = data[::][-1]"),
        ("list(data)", "value = list(data)[0]"),
        (
            "data.copy()",
            "tmp = data.copy()\n        n = len(tmp)\n        value = tmp[i]",
        ),
        (
            "data[:]",
            "tmp = data[:]\n        value = tmp[0]\n        n = len(tmp)",
        ),
        ("data.copy()", "value = i in data.copy()"),
        ("data[:]", "value = data[:].count(i)"),
        ("data[:]", "value = sum(data[:])"),
        ("list(data)", "value = not list(data)"),
    ] {
        let code = format!(
            "def work(rows: list[int], data: list[int]):\n    for i in rows:\n        {body}\n"
        );
        assert_read("app.py", &code, original);
    }
}

#[test]
fn full_slices_charge_copy_volume_once_and_keep_size_only_advice() {
    let code = "def work(rows: list, data: list):
    for row in rows:
        n = len(data[:])
";
    let hits = copies("app.py", code);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(
        hits[0]
            .message
            .as_deref()
            .unwrap()
            .contains("Use `len(data)`")
    );
    let (summaries, ..) =
        extract_all_summaries_from_bytes(code.as_bytes(), Path::new("app.py"), &full(), None)
            .unwrap();
    let facts = summaries[0].performance.as_deref().unwrap();
    assert_eq!(facts.operations.len(), 1, "{facts:?}");
    let op = &facts.operations[0];
    assert_eq!(op.kind, OperationKind::Copy);
    assert_eq!(op.subject, Value::Param(1));
    assert_eq!(
        &code[op.span.start as usize..op.span.end as usize],
        "data[:]"
    );
    for (rows, data) in [(0, 100), (100, 0), (10, 30), (20, 30)] {
        let count = facts.cost.allocation.evaluate(&|bound| match bound {
            Bound::Length(Value::Param(0)) => Some(rows),
            Bound::Length(Value::Param(1)) => Some(data),
            _ => None,
        });
        assert_eq!(count, Some(rows * data));
    }
}

#[test]
fn primitive_rust_copies_are_reported_for_indexing_and_membership() {
    for (ty, original, body) in [
        ("&[u8]", "data.to_vec()", "let value = data.to_vec()[i];"),
        (
            "&[u8]",
            "data.to_owned()",
            "let value = data.to_owned()[0];",
        ),
        ("Vec<u8>", "data.clone()", "let value = data.clone()[0];"),
        (
            "Vec<u8>",
            "data.clone()",
            "let tmp = data.clone(); let n = tmp.len(); let value = tmp[i];",
        ),
        (
            "&[u8]",
            "data.to_owned()",
            "let tmp = data.to_owned(); let found = tmp.contains(&1);",
        ),
        (
            "&[u8]",
            "data.to_vec()",
            "let found = data.to_vec().contains(&1);",
        ),
    ] {
        let code = format!(
            "fn work(rows: &[usize], data: {ty}) {{\n    for &i in rows {{\n        {body}\n    }}\n}}"
        );
        assert_read("lib.rs", &code, original);
    }
    let hits = copies(
        "lib.rs",
        "fn work(rows: &[usize], data: Vec<u8>) {
        for i in rows { let n = data.clone().len(); }
    }",
    );
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, CLONE);
}

#[test]
fn rust_accepts_indexes_borrowed_from_usize_slices_but_skips_custom_deref() {
    for body in [
        "let value = data.to_vec()[*index];",
        "let batch = data.to_vec(); let value = batch[*index];",
    ] {
        let code = format!(
            "fn work(rows: &[usize], data: &[u8]) {{
                for index in rows {{ {body} }}
            }}"
        );
        assert_read("lib.rs", &code, "data.to_vec()");
        let custom = format!(
            "struct Key(usize);
             impl std::ops::Deref for Key {{
                 type Target = usize;
                 fn deref(&self) -> &usize {{ &self.0 }}
             }}
             fn work(rows: Vec<Key>, data: &[u8]) {{
                 for index in rows {{ {body} }}
             }}"
        );
        assert!(copies("lib.rs", &custom).is_empty(), "{custom}");
    }
}

#[test]
fn python_excludes_writes_escapes_unknown_indexes_and_required_slices() {
    for body in [
        "value = data[1:][0]",
        "value = data[::-1][0]",
        "value = data[:][key]",
        "value = data.copy()[0:1]",
        "data.copy()[0] = i",
        "del data[:][0]",
        "tmp = data[:]\n        tmp[0] += 1\n        value = tmp[0]",
        "tmp = data.copy()\n        value = tmp[0]\n        other = tmp",
        "tmp = data[:]\n        value = tmp[i]\n    return tmp",
        "tmp = list(data)\n        later = lambda: tmp[0]",
        "tmp = data[:]\n        alias = data\n        alias.append(i)\n        value = tmp[0]",
        "tmp = data[:]\n        i = key\n        value = tmp[i]",
        "value = sum(data.copy(), start=key)",
    ] {
        let code = format!(
            "def work(rows: list[int], data: list[int], key: Custom):\n    for i in rows:\n        {body}\n"
        );
        assert!(copies("app.py", &code).is_empty(), "{body}");
    }
    for (params, expr) in [
        ("data: list[Custom]", "sum(data[:])"),
        ("data: list[int], list", "list(data)[0]"),
        ("data: list[int], min", "min(data.copy())"),
        ("data: tuple[int, ...]", "data[:][0]"),
        ("data: Custom", "data.copy()[0]"),
    ] {
        let code = format!(
            "def work(rows: list[int], {params}):\n    for i in rows:\n        n = {expr}\n"
        );
        assert!(copies("app.py", &code).is_empty(), "{expr}");
    }
}

#[test]
fn rust_excludes_moves_views_writes_and_custom_dispatch() {
    for body in [
        "let tmp = data.clone(); let value = tmp[0]; let owned = tmp;",
        "let tmp = data.to_owned(); let value = tmp[0]; let iter = tmp.into_iter();",
        "let tmp = data.to_vec(); let view = &tmp[0];",
        "let tmp = data.to_vec(); let ref view = tmp[0];",
        "let tmp = data.to_vec(); let later = || tmp[0];",
        "let mut tmp = data.clone(); tmp[0] = 1; let value = tmp[0];",
        "let mut tmp = data.clone(); let view = &mut tmp[0];",
        "data.to_vec()[0] = 1;",
        "let value = custom.to_vec()[0];",
        "let alias = &data; let value = alias.to_owned()[0];",
    ] {
        let code = format!(
            "fn work<T: Clone + Copy>(rows: &[usize], data: &Vec<u8>, custom: &[T]) {{
                for i in rows {{ {body} }}
            }}"
        );
        assert!(copies("lib.rs", &code).is_empty(), "{body}");
    }
    let code = "trait Custom { fn to_vec(self) -> [u8; 1]; }
impl Custom for &[u8] { fn to_vec(self) -> [u8; 1] { [1] } }
fn work(rows: &[usize], data: &[u8]) {
    for i in rows { let value = data.to_vec()[0]; }
}";
    assert!(copies("lib.rs", code).is_empty());
}

#[test]
fn rust_buffer_lengths_require_standard_dispatch_and_a_live_owned_receiver() {
    let code = r#"
mod custom {
    pub trait Convert { fn clone(self) -> Vec<u8>; }
    impl Convert for String { fn clone(self) -> Vec<u8> { vec![1, 2] } }
    pub trait Measure { fn len(self: Self) -> usize; }
    impl Measure for String { fn len(self: Self) -> usize { 42 } }
    pub const FOO: &str = "fixed";
}
use custom::Convert;
fn converted(s: String) -> usize { s.clone().len() }
mod sizes {
    use crate::custom::Measure as _;
    fn consumed(s: ::std::string::String) -> usize { s.clone().len() }
}
mod ordinary {
    use std::string::String;
    fn hidden(s: String) -> usize { use crate::custom::FOO as s; s.clone().len() }
    fn constant(s: String) -> usize { const s: &str = "fixed"; s.clone().len() }
    fn dead(s: String) -> usize { if true { return 0; } s.clone().len() }
    fn live(s: String, skip: bool) -> usize { if skip { return 0; } s.clone().len() }
}
"#;
    let hits = copies("lib.rs", code);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].id, CLONE);
    assert!(
        code.lines()
            .nth(hits[0].line - 1)
            .unwrap()
            .contains("fn live")
    );
    let default = run_rules_on_bytes(
        code.as_bytes(),
        Path::new("lib.rs"),
        &Config::default(),
        None,
        None,
    )
    .unwrap();
    assert!(!default.iter().any(|d| d.id == CLONE));
}

#[test]
fn imported_slice_conversion_is_not_a_proven_whole_buffer_copy() {
    let code = r#"
mod custom {
    pub trait Convert { fn to_vec(self: Self) -> [u8; 1]; }
    impl Convert for &[u8] { fn to_vec(self) -> [u8; 1] { [1] } }
}
use custom::Convert as ConvertSlice;
fn work(rows: &[usize], data: &[u8]) {
    for _ in rows { let value = data.to_vec()[0]; }
}
"#;
    assert!(copies("lib.rs", code).is_empty());
    let ordinary = code.replace("use custom::Convert as ConvertSlice;", "");
    let hits = copies("lib.rs", &ordinary);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].id, RS);
}

#[test]
fn helpers_export_the_copy_once_and_only_cover_reads_of_that_copy() {
    for (path, code) in [
        (
            "app.py",
            "def head(data: list[int], i: int):
    return data[:][i]
def lookup(data: list[int], i: int):
    tmp = list(data)
    return i in tmp
def escaped(data: list[int]):
    return data.copy()
def unrelated(data: list[int], other: list[Custom]):
    return sum(data.copy()) + sum(other)
",
        ),
        (
            "lib.rs",
            "fn head(data: &[u8], i: usize) -> u8 { data.to_vec()[i] }
fn lookup(data: &[u8], i: u8) -> bool {
    let tmp = data.to_owned();
    tmp.contains(&i)
}
fn escaped(data: &[u8]) -> Vec<u8> { data.to_vec() }
fn unrelated(data: &[u8], other: &[Custom], key: &Custom) -> bool {
    data.to_vec().contains(&1) || other.contains(key)
}",
        ),
    ] {
        let (summaries, ..) =
            extract_all_summaries_from_bytes(code.as_bytes(), Path::new(path), &full(), None)
                .unwrap();
        for name in ["head", "lookup", "escaped", "unrelated"] {
            let summary = summaries.iter().find(|s| s.name == name).unwrap();
            let facts = summary.performance.as_deref().unwrap();
            let saved = serde_json::to_value(facts).unwrap();
            let exports = &saved["project"]["exports"];
            if matches!(name, "head" | "lookup") {
                assert_eq!(exports.as_array().map(Vec::len), Some(1), "{path}: {saved}");
                assert_eq!(exports[0]["kind"], "ReadCopy");
                assert_eq!(exports[0]["op"], 0);
            } else {
                assert!(
                    exports.as_array().is_none_or(Vec::is_empty),
                    "{path}: {saved}"
                );
            }
        }
    }
}

#[test]
fn target_names_and_partial_type_annotations_cannot_establish_a_copy() {
    for code in [
        "def f(rows: list[int], data: list[int]):
    for x in rows:
        tmp = data[:]
        n = [len(tmp) for data in [[1], [2]]]
    return n",
        "def f(rows: list[int], data: list[int]):
    for x in rows:
        tmp = data[:]
        for data in [[1], [2]]:
            n = len(tmp)
    return n",
        "def f(rows: list[int], data: list[int] | range):
    for x in rows:
        n = len(data[:])",
        "def f(rows: list[int], data: list[int] | tuple[int]):
    for x in rows:
        n = len(data[:])",
    ] {
        assert!(copies("app.py", code).is_empty(), "{code}");
    }
    for code in [
        "fn f(data: &[u8], rows: &[usize], extra: Option<&&[u8]>) -> usize {
    let mut n = 0;
    for _ in rows {
        if let Some(data) = extra { n += data.to_owned().len(); }
    }
    n
}",
        "fn f(data: &[u8], rows: &[usize], extra: Option<&&[u8]>) -> usize {
    let mut n = 0;
    if let Some(data) = extra {
        for _ in rows { n += data.to_owned().len(); }
    }
    n
}",
    ] {
        assert!(copies("lib.rs", code).is_empty(), "{code}");
    }
}
