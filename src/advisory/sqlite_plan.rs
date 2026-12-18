//! Inspect saved SQLite EXPLAIN QUERY PLAN rows. These are planner decisions,
//! not timings or proof of a disk spill. Unknown detail formats stay silent.

use super::{Confidence, Diag, diagnostic, json_location::JsonLocations};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::{borrow::Cow, path::Path};

pub(super) const INVALID: &str = "sqlite.plan.invalid_artifact";
pub(super) const SORT: &str = "sqlite.plan.temporary_btree";
pub(super) const AUTO_INDEX: &str = "sqlite.plan.automatic_index";

#[derive(Deserialize)]
struct Row<'a> {
    id: i64,
    #[serde(rename = "parent")]
    _parent: i64,
    #[serde(borrow)]
    detail: Cow<'a, str>,
}

fn invalid(path: &Path) -> Vec<Diag> {
    vec![diagnostic(
        path,
        1,
        1,
        INVALID,
        Confidence::High,
        "Expected SQLite EXPLAIN QUERY PLAN as a JSON array of rows with id, parent and detail.",
    )]
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let Ok(rows) = serde_json::from_slice::<Vec<&RawValue>>(bytes) else {
        return invalid(path);
    };
    if rows.is_empty() {
        return invalid(path);
    }
    let locations = JsonLocations::new(bytes);
    let mut findings = Vec::new();
    for (index, raw) in rows.into_iter().enumerate() {
        let Ok(row) = serde_json::from_str::<Row<'_>>(raw.get()) else {
            return invalid(path);
        };
        let (id, message, review) = match temporary_sort(&row.detail) {
            Some(operation) => (
                SORT,
                format!("SQLite plans a temporary B-tree for {operation}."),
                "Compare the plan and timings with an index that matches the filtering and ordering or grouping columns.",
            ),
            None if automatic_index(&row.detail) => (
                AUTO_INDEX,
                "SQLite plans to build an automatic index for this statement.".into(),
                "For a frequent query, compare a persistent index on the lookup columns against its storage and write cost.",
            ),
            _ => continue,
        };
        let (line, col) = match &row.detail {
            Cow::Borrowed(text) => locations.position(text),
            Cow::Owned(_) => locations.position(raw.get()),
        };
        let mut finding = diagnostic(path, line, col, id, Confidence::High, message);
        finding.labels = vec![
            ("Plan node".into(), row.id.to_string()),
            ("JSON pointer".into(), format!("/{index}/detail")),
            ("Review".into(), review.into()),
        ];
        findings.push(finding);
    }
    findings
}

fn temporary_sort(detail: &str) -> Option<&str> {
    let op = detail.strip_prefix("USE TEMP B-TREE FOR ")?;
    match op {
        "ORDER BY" | "GROUP BY" | "DISTINCT" => Some(op),
        "RIGHT PART OF ORDER BY" | "LAST TERM OF ORDER BY" => Some("part of ORDER BY"),
        _ => {
            let count = op
                .strip_prefix("LAST ")?
                .strip_suffix(" TERMS OF ORDER BY")?
                .parse::<u32>()
                .ok()?;
            (count > 0).then_some("part of ORDER BY")
        }
    }
}

// Only interpret the planner's fixed tokens. Never reproduce table names,
// predicate text or the rest of the report in the diagnostic.
fn automatic_index(detail: &str) -> bool {
    let Some(search) = detail.strip_prefix("SEARCH ") else {
        return false;
    };
    let Some((subject, kind)) = search.split_once(" USING AUTOMATIC ") else {
        return false;
    };
    !subject.is_empty()
        && !subject.contains(' ')
        && ["INDEX (", "COVERING INDEX (", "PARTIAL COVERING INDEX ("]
            .iter()
            .any(|prefix| kind.starts_with(prefix))
        && kind.ends_with(')')
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use serde_json::json;

    fn review(input: &str) -> Vec<Diag> {
        scan(Path::new("orders.sqlite-plan.json"), input.as_bytes())
    }

    #[test]
    fn real_query_plan_changes_after_index_creation() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE orders(id INTEGER PRIMARY KEY, created INTEGER);")
            .unwrap();
        let plan = || {
            let mut stmt = db
                .prepare("EXPLAIN QUERY PLAN SELECT id FROM orders ORDER BY created")
                .unwrap();
            let rows = stmt
                .query_map([], |row| {
                    Ok(json!({
                        "id":row.get::<_,i64>(0)?, "parent":row.get::<_,i64>(1)?,
                        "notused":row.get::<_,i64>(2)?, "detail":row.get::<_,String>(3)?
                    }))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            review(&serde_json::to_string(&rows).unwrap())
        };
        let findings = plan();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, SORT);
        db.execute_batch("CREATE INDEX by_created ON orders(created);")
            .unwrap();
        assert!(plan().is_empty());
    }

    #[test]
    fn partial_ordering_formats() {
        for op in [
            "RIGHT PART OF ORDER BY",
            "LAST TERM OF ORDER BY",
            "LAST 2 TERMS OF ORDER BY",
        ] {
            assert!(temporary_sort(&format!("USE TEMP B-TREE FOR {op}")).is_some());
        }
        assert!(temporary_sort("USE TEMP B-TREE FOR LAST xyz TERMS OF ORDER BY").is_none());
    }

    #[test]
    fn node_locations_and_private_values() {
        let text = r#"[{"id":1,"parent":0,"detail":"USE TEMP B-TREE FOR DISTINCT"},
          {"id":2,"parent":0,"detail":"SEARCH private_name USING AUTOMATIC PARTIAL COVERING INDEX (secret_column=?)"}]"#;
        let hits = review(text);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[1].id, AUTO_INDEX);
        assert_eq!(hits[1].line, 2);
        assert_eq!(
            hits[1].col,
            text.lines().nth(1).unwrap().find("SEARCH").unwrap() + 1
        );
        assert_eq!(hits[1].labels[1].1, "/1/detail");
        let diagnostic = format!("{:?}", hits[1]);
        assert!(!diagnostic.contains("private_name") && !diagnostic.contains("secret_column"));
    }

    #[test]
    fn invalid_rows_discard_partial_findings_and_unrecognized_details_are_ignored() {
        for input in [
            "[]",
            "{}",
            "null",
            r#"[{"id":1,"parent":0,"detail":"USE TEMP B-TREE FOR GROUP BY"},{}]"#,
        ] {
            let hits = review(input);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, INVALID);
        }
        for detail in [
            "SCAN t",
            "SEARCH t USING COVERING INDEX automatic (x=?)",
            "USE TEMP B-TREE FOR UNKNOWN",
            "SEARCH t USING INTEGER PRIMARY KEY (rowid=?)",
        ] {
            assert!(review(&json!([{"id":1,"parent":0,"detail":detail}]).to_string()).is_empty());
        }
    }
}
