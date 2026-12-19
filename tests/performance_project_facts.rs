//! Call-site correspondence through lowering and project resolution.
use nyx_scanner::{
    ast::extract_all_summaries_from_bytes,
    performance::OperationKind,
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

#[test]
fn original_invocations_keep_ordinals_inside_assignments_and_guards() {
    for (path, source) in [
        (
            "app.py",
            "from helpers import lookup
def check(rows: list[int], keys: list[int]):
    for row in rows:
        result = lookup(keys, row)
        if lookup(keys, row):
            pass
        lookup(keys, row)
",
        ),
        (
            "lib.rs",
            "mod helpers;
fn check(rows: &[u32], keys: &[u32]) {
    for row in rows {
        let result=helpers::lookup(keys, row);
        if helpers::lookup(keys, row) {}
        helpers::lookup(keys, row);
    }
}",
        ),
    ] {
        let mut cfg = Config::default();
        cfg.advisory.performance = PerformanceMode::Full;
        let (summaries, ..) =
            extract_all_summaries_from_bytes(source.as_bytes(), Path::new(path), &cfg, None)
                .unwrap();
        let s = summaries.iter().find(|s| s.name == "check").unwrap();
        let f = s.performance.as_ref().unwrap();
        let calls = f
            .operations
            .iter()
            .filter(|o| o.kind == OperationKind::Call)
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].ordinal, Some(0));
        // Neither lowering exports the predicate as a standalone graph
        // node. Keep its exact source location without inventing an ordinal.
        assert_eq!(calls[1].ordinal, None);
        assert_eq!(calls[2].ordinal, Some(1));
        for call in &calls {
            if let Some(ordinal) = call.ordinal {
                assert!(
                    s.callees
                        .iter()
                        .any(|c| c.ordinal == ordinal && c.span.unwrap().0 == call.span.line)
                );
            }
        }
    }
}
