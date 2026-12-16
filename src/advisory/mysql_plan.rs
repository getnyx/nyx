//! Review optimizer estimates in saved MySQL EXPLAIN FORMAT=JSON v1 plans.

use super::{
    diagnostic,
    json_location::{JsonLocations, starts_with_object},
};
use crate::{commands::scan::Diag, evidence::Confidence};
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use std::{collections::BTreeMap, path::Path};

pub(super) const INVALID: &str = "mysql.plan.invalid_artifact";
pub(super) const FULL_SCAN: &str = "mysql.plan.selective_full_scan";
pub(super) const CANDIDATE: &str = "mysql.plan.candidate_index_not_chosen";

#[derive(Deserialize)]
struct Explain<'a> {
    #[serde(borrow)]
    query_block: &'a RawValue,
}

type Fields<'a> = BTreeMap<String, &'a RawValue>;

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let invalid = |(line, col)| {
        vec![diagnostic(
            path,
            line,
            col,
            INVALID,
            Confidence::High,
            "Expected a MySQL EXPLAIN FORMAT=JSON plan with a query_block object (JSON format version 1).",
        )]
    };
    if !starts_with_object(bytes) {
        return invalid((1, 1));
    }
    let plan = match serde_json::from_slice::<Explain<'_>>(bytes) {
        Ok(plan) => plan,
        Err(err) => return invalid((err.line().max(1), err.column().max(1))),
    };
    let mut review = Review {
        path,
        locations: JsonLocations::new(bytes),
        findings: Vec::new(),
    };
    match review.visit(plan.query_block, "/query_block", 0) {
        Ok(()) => review.findings,
        Err(raw) => invalid(review.locations.position(raw.get())),
    }
}

fn parse<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Result<T, &'a RawValue> {
    serde_json::from_str(raw.get()).map_err(|_| raw)
}

fn percentage(raw: &RawValue) -> Result<f64, &RawValue> {
    // MySQL emits a quoted decimal. Some JSON exporters convert it to a number.
    let value = if raw.get().starts_with('"') {
        parse::<String>(raw)?.parse::<f64>().map_err(|_| raw)?
    } else {
        parse::<f64>(raw)?
    };
    (0.0..=100.0).contains(&value).then_some(value).ok_or(raw)
}

// Some plans defer index selection until the preceding tables supply values.
// A conditional fallback to ALL is also insufficient evidence of a full scan.
pub(super) fn full_scan_candidates<'a>(fields: &Fields<'a>) -> Result<Option<usize>, &'a RawValue> {
    let mut count = 0;
    if let Some(&raw) = fields.get("possible_keys")
        && let Some(names) = parse::<Option<Vec<String>>>(raw)?
    {
        if names.iter().any(|name| name.trim().is_empty()) {
            return Err(raw);
        }
        count = names.len();
    }
    if let Some(&raw) = fields.get("key")
        && let Some(name) = parse::<Option<String>>(raw)?
    {
        if name.trim().is_empty() {
            return Err(raw);
        }
        // A covering index can be selected even when absent from possible_keys.
        return Ok(None);
    }
    if let Some(&raw) = fields.get("used_key_parts")
        && parse::<Option<Vec<String>>>(raw)?.is_some_and(|parts| !parts.is_empty())
    {
        return Ok(None);
    }
    for field in [
        "range_checked_for_each_record",
        "full_scan_on_NULL_key",
        "key_length",
        "using_index",
        "using_index_for_group_by",
        "using_index_for_skip_scan",
        "index_condition",
    ] {
        let Some(&raw) = fields.get(field) else {
            continue;
        };
        match parse::<Value>(raw)? {
            Value::Null | Value::Bool(false) => {}
            Value::Bool(true) | Value::String(_) => return Ok(None),
            _ => return Err(raw),
        }
    }
    if let Some(&raw) = fields.get("message")
        && let Some(message) = parse::<Option<String>>(raw)?
    {
        let message = message.to_ascii_lowercase();
        if message.contains("range checked for each record")
            || message.contains("full scan on null key")
        {
            return Ok(None);
        }
    }
    Ok(Some(count))
}

struct Review<'a> {
    path: &'a Path,
    locations: JsonLocations<'a>,
    findings: Vec<Diag>,
}

impl Review<'_> {
    fn visit<'a>(
        &mut self,
        raw: &'a RawValue,
        pointer: &str,
        depth: usize,
    ) -> Result<(), &'a RawValue> {
        // Parsing borrowed fragments starts a fresh serde recursion budget.
        if depth >= 64 {
            return Err(raw);
        }
        let fields: Fields<'_> = parse(raw)?;
        if fields.is_empty() {
            return Err(raw);
        }
        if pointer.ends_with("/table") {
            self.table(&fields, pointer)?;
        }

        // Only traverse plan operators. Metadata and optimized-away subqueries
        // are not scans, and arbitrary user keys must never enter the pointer.
        for (key, value) in fields {
            match key.as_str() {
                "table"
                | "query_block"
                | "materialized_from_subquery"
                | "ordering_operation"
                | "grouping_operation"
                | "duplicates_removal"
                | "buffer_result"
                | "windowing"
                | "union_result"
                | "intersect_result"
                | "except_result"
                | "unary_result" => {
                    self.visit(value, &format!("{pointer}/{key}"), depth + 1)?;
                }
                "nested_loop"
                | "query_specifications"
                | "attached_subqueries"
                | "select_list_subqueries"
                | "having_subqueries"
                | "order_by_subqueries"
                | "group_by_subqueries"
                | "update_value_subqueries"
                | "insert_values_subqueries"
                | "insert_update_subqueries" => {
                    let children: Vec<&RawValue> = parse(value)?;
                    for (index, child) in children.into_iter().enumerate() {
                        self.visit(child, &format!("{pointer}/{key}/{index}"), depth + 1)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn table<'a>(&mut self, fields: &Fields<'a>, pointer: &str) -> Result<(), &'a RawValue> {
        let Some(&access) = fields.get("access_type") else {
            return Ok(());
        };
        let kind: String = parse(access)?;
        let rows = fields
            .get("rows_examined_per_scan")
            .copied()
            .map(parse::<u64>)
            .transpose()?;
        let filtered = fields
            .get("filtered")
            .copied()
            .map(percentage)
            .transpose()?;
        if kind == "ALL"
            && let (Some(rows), Some(filtered)) = (rows, filtered)
            && rows >= 10_000
            && filtered <= 10.0
            && let Some(count) = full_scan_candidates(fields)?
        {
            let (id, selection, review) = if count == 0 {
                (
                    FULL_SCAN,
                    "The plan lists no candidate index.".to_owned(),
                    "Compare the filter and join predicates with available indexes. Measure any candidate change on representative data.",
                )
            } else {
                let noun = if count == 1 { "index" } else { "indexes" };
                (
                    CANDIDATE,
                    format!("The plan lists {count} candidate {noun} and selects none."),
                    "The join order may make listed indexes unusable. Check that statistics are current and compare actual timings on representative data.",
                )
            };
            let rate = if filtered == 0.0 {
                "a rounded estimate of 0%".to_string()
            } else {
                format!("{filtered}%")
            };
            let (line, col) = self.locations.position(access.get());
            let mut finding = diagnostic(
                self.path,
                line,
                col,
                id,
                Confidence::Medium,
                format!(
                    "{selection} MySQL estimates {rows} rows per full table scan, with {rate} passing the table condition."
                ),
            );
            finding.labels.push(("JSON pointer".into(), pointer.into()));
            let key = if fields.contains_key("key") {
                "null"
            } else {
                "omitted"
            };
            finding.labels.push((
                "Plan fields".into(),
                format!("access_type=ALL, possible_keys count={count}, key={key}"),
            ));
            finding.labels.push(("Review".into(), review.into()));
            self.findings.push(finding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn review(input: &str) -> Vec<Diag> {
        scan(Path::new("orders.mysql-plan.json"), input.as_bytes())
    }

    #[test]
    fn points_to_the_matching_scan_and_only_reports_estimates() {
        let plan = r#"{"query_block":{"ordering_operation":{"nested_loop":[
            {"table":{"access_type":"ALL","rows_examined_per_scan":9999,"filtered":"1.00"}},
            {"table":{
                "table_name":"private_table",
                "access_type":"ALL",
                "rows_examined_per_scan":10000,
                "filtered":"10.00",
                "attached_condition":"private_predicate"
            }}
        ]}}}"#;
        let findings = review(plan);
        assert_eq!(findings.len(), 1);
        let hit = &findings[0];
        assert_eq!(hit.id, FULL_SCAN);
        assert_eq!(hit.confidence, Some(Confidence::Medium));
        assert_eq!(hit.line, 5);
        assert_eq!(
            hit.col,
            plan.lines().nth(4).unwrap().find("\"ALL\"").unwrap() + 1
        );
        assert_eq!(
            hit.labels[0].1,
            "/query_block/ordering_operation/nested_loop/1/table"
        );
        let message = hit.message.as_deref().unwrap();
        assert!(message.contains("estimates 10000") && message.contains("10%"));
        assert!(!serde_json::to_string(hit).unwrap().contains("private_"));
    }

    #[test]
    fn follows_set_operations_and_materialized_subqueries_but_skips_inactive_plans() {
        let table = json!({"access_type":"ALL","rows_examined_per_scan":50000,"filtered":0});
        let branch = json!({"query_block":{"table":table}});
        let plan = json!({"query_block":{
            "union_result":{"query_specifications":[
                branch,
                {"query_block":{"table":{
                    "access_type":"ref",
                    "materialized_from_subquery":branch
                }}}
            ]},
            "optimized_away_subqueries":[branch],
            "private_metadata":branch
        }});
        let findings = review(&plan.to_string());
        let pointers: Vec<_> = findings
            .iter()
            .map(|hit| hit.labels[0].1.as_str())
            .collect();
        assert_eq!(
            pointers,
            [
                "/query_block/union_result/query_specifications/0/query_block/table",
                "/query_block/union_result/query_specifications/1/query_block/table/materialized_from_subquery/query_block/table",
            ]
        );
    }

    #[test]
    fn separates_candidate_indexes_from_unlisted_indexes_per_table() {
        let plan = r#"{"query_block":{"grouping_operation":{"nested_loop":[
            {"table":{"access_type":"ALL","rows_examined_per_scan":10000,"filtered":"10.00","possible_keys":["private_a","private_b"],"key":null}},
            {"table":{"access_type":"ALL","rows_examined_per_scan":20000,"filtered":1,"possible_keys":[]}},
            {"table":{"access_type":"ALL","rows_examined_per_scan":30000,"filtered":2,"possible_keys":null,"key":null}},
            {"table":{"access_type":"ALL","rows_examined_per_scan":40000,"filtered":0,"possible_keys":["private_c"],"range_checked_for_each_record":false}}
        ]}}}"#;
        let hits = review(plan);
        assert_eq!(
            hits.iter().map(|hit| hit.id.as_str()).collect::<Vec<_>>(),
            [CANDIDATE, FULL_SCAN, FULL_SCAN, CANDIDATE]
        );
        assert_eq!(hits[0].line, 2);
        assert_eq!(
            hits[0].labels[0].1,
            "/query_block/grouping_operation/nested_loop/0/table"
        );
        let message = hits[0].message.as_deref().unwrap();
        assert!(message.contains("2 candidate indexes") && message.contains("estimates 10000"));
        assert!(hits[0].labels[1].1.contains("key=null"));
        assert!(hits[3].labels[1].1.contains("key=omitted"));
        assert!(
            hits[3]
                .message
                .as_deref()
                .unwrap()
                .contains("1 candidate index ")
        );
        assert!(!serde_json::to_string(&hits).unwrap().contains("private_"));
    }

    fn review_index_fields(extra: Value) -> Vec<Diag> {
        let mut table = json!({
            "access_type":"ALL", "rows_examined_per_scan":50000,
            "filtered":"0.50", "possible_keys":["private_candidate"]
        });
        table
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        review(&json!({"query_block":{"table":table}}).to_string())
    }

    #[test]
    fn skips_chosen_or_runtime_index_access_and_unselective_candidates() {
        for extra in [
            json!({"key":"private_candidate"}),
            json!({"key":"private_covering","possible_keys":null}),
            json!({"access_type":"ref"}),
            json!({"using_index":true}),
            json!({"used_key_parts":["private_column"]}),
            json!({"key_length":"4"}),
            json!({"range_checked_for_each_record":"index map: 0x1"}),
            json!({"range_checked_for_each_record":true,"possible_keys":[]}),
            json!({"full_scan_on_NULL_key":true}),
            json!({"message":"Range checked for each record (index map: 0x1)"}),
            json!({"message":"Full scan on NULL key"}),
            json!({"rows_examined_per_scan":9999}),
            json!({"filtered":"10.01"}),
        ] {
            assert!(review_index_fields(extra).is_empty());
        }
    }

    #[test]
    fn malformed_index_evidence_never_leaks_names_or_implies_an_unused_index() {
        for extra in [
            json!({"key":[]}),
            json!({"key":""}),
            json!({"possible_keys":"private_candidate"}),
            json!({"possible_keys":["private_candidate",null]}),
            json!({"possible_keys":[" "]}),
            json!({"range_checked_for_each_record":{}}),
        ] {
            let hits = review_index_fields(extra);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, INVALID);
            assert!(!serde_json::to_string(&hits).unwrap().contains("private_"));
        }
    }

    #[test]
    fn requires_large_full_scans_with_both_estimates_on_the_same_table() {
        let plan = json!({"query_block":{"nested_loop":[
            {"table":{"access_type":"range","rows_examined_per_scan":50000,"filtered":1}},
            {"table":{"access_type":"index","rows_examined_per_scan":50000,"filtered":"1.25"}},
            {"table":{"access_type":"ALL","rows_examined_per_scan":50000,"filtered":10.01}},
            {"table":{"access_type":"ALL","rows_examined_per_scan":50000}},
            {"table":{"access_type":"ALL","rows_produced_per_join":50000,"filtered":"1.25"}}
        ]}});
        assert!(review(&plan.to_string()).is_empty());
        assert!(review(r#"{"query_block":{"message":"No tables used"}}"#).is_empty());
    }

    #[test]
    fn malformed_captures_have_one_generic_diagnostic_even_after_a_matching_scan() {
        for input in [
            "private_sql",
            "{}",
            r#"[{"query_block":{"message":"No tables used"}}]"#,
            r#"{"query_block":null}"#,
            r#"{"query_block":{}}"#,
            r#"{"query_block":{"nested_loop":{}}}"#,
            r#"{"query_block":{"table":{"access_type":"ALL","rows_examined_per_scan":-1}}}"#,
            r#"{"query_block":{"table":{"access_type":"ALL","filtered":"NaN"}}}"#,
            r#"{"query_block":{"table":{"access_type":"ALL","filtered":100.1}}}"#,
            r#"{"query_block":{"table":{"access_type":"ALL","filtered":-1}}}"#,
        ] {
            let hits = review(input);
            assert_eq!(hits.len(), 1, "{input}");
            assert_eq!(hits[0].id, INVALID);
            assert!(!serde_json::to_string(&hits).unwrap().contains("private_"));
        }
        let hits = review(
            r#"{"query_block":{"nested_loop":[
            {"table":{"access_type":"ALL","rows_examined_per_scan":20000,"filtered":5}},
            {"table":{"access_type":"ALL","filtered":"private_value"}}
        ]}}"#,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, INVALID);
        assert_eq!(hits[0].line, 3);
        assert!(
            !serde_json::to_string(&hits)
                .unwrap()
                .contains("private_value")
        );
    }
}
