//! Compare saved MySQL JSON v1 plans for the same statement and bindings.

use super::{
    Confidence, Diag, diagnostic,
    json_location::{JsonLocations, starts_with_object},
    mysql_plan::full_scan_candidates,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, btree_map::Entry},
    path::Path,
};

pub(super) const LOST: &str = "mysql.plan.lost_index_access";
pub(super) const INVALID: &str = "mysql.plan.invalid_review";

#[derive(Deserialize)]
struct Review<'a> {
    version: u32,
    #[serde(borrow)]
    before: &'a RawValue,
    #[serde(borrow)]
    after: &'a RawValue,
}

type Fields<'a> = BTreeMap<String, &'a RawValue>;

struct Block<'a> {
    select_id: Option<u64>,
    tables: BTreeMap<String, Option<Table<'a>>>,
}

struct Table<'a> {
    pointer: String,
    access: &'a RawValue,
    kind: String,
    rows: u64,
    key: Option<String>,
    possible_keys: Vec<String>,
}

fn parse<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Result<T, &'a RawValue> {
    serde_json::from_str(raw.get()).map_err(|_| raw)
}

fn block(plan: &RawValue) -> Result<Block<'_>, &RawValue> {
    let root: Fields<'_> = parse(plan)?;
    let query = *root.get("query_block").ok_or(plan)?;
    let fields: Fields<'_> = parse(query)?;
    if fields.is_empty() {
        return Err(query);
    }
    let mut block = Block {
        select_id: fields.get("select_id").copied().map(parse).transpose()?,
        tables: BTreeMap::new(),
    };
    block.visit(&fields, "", 0)?;
    Ok(block)
}

// A runtime fallback or materialized result cannot establish a comparable
// base-table read on either side of the comparison.
fn conditional(fields: &Fields<'_>) -> bool {
    [
        "message",
        "range_checked_for_each_record",
        "full_scan_on_NULL_key",
        "materialized_from_subquery",
        "table_function",
        "const_row_not_found",
        "unique_row_not_found",
        "impossible_on_condition",
        "dependent",
        "rematerialize",
    ]
    .into_iter()
    .any(|k| {
        fields
            .get(k)
            .is_some_and(|v| !matches!(v.get(), "false" | "null"))
    })
}

impl<'a> Block<'a> {
    // An index change can introduce a sort or reorder joins. Follow a single
    // operator at each step without entering another query block.
    fn visit(
        &mut self,
        fields: &Fields<'a>,
        prefix: &str,
        depth: usize,
    ) -> Result<(), &'a RawValue> {
        if depth >= 16 || conditional(fields) || (depth != 0 && fields.contains_key("select_id")) {
            return Ok(());
        }
        let mut children = [
            "table",
            "nested_loop",
            "ordering_operation",
            "grouping_operation",
            "duplicates_removal",
            "query_block",
            "buffer_result",
            "windowing",
            "union_result",
            "intersect_result",
            "except_result",
            "unary_result",
        ]
        .into_iter()
        .filter_map(|name| fields.get(name).map(|&raw| (name, raw)));
        let (Some((name, raw)), None) = (children.next(), children.next()) else {
            return Ok(());
        };
        match name {
            "table" => self.add(raw, format!("{prefix}table"))?,
            "nested_loop" => {
                for (i, node) in parse::<Vec<&RawValue>>(raw)?.into_iter().enumerate() {
                    self.visit(
                        &parse(node)?,
                        &format!("{prefix}nested_loop/{i}/"),
                        depth + 1,
                    )?;
                }
            }
            "ordering_operation" | "grouping_operation" | "duplicates_removal" => {
                self.visit(&parse(raw)?, &format!("{prefix}{name}/"), depth + 1)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn add(&mut self, raw: &'a RawValue, pointer: String) -> Result<(), &'a RawValue> {
        let fields: Fields<'_> = parse(raw)?;
        if fields.is_empty() {
            return Err(raw);
        }
        let Some(&name) = fields.get("table_name") else {
            return Ok(());
        };
        let name: String = parse(name)?;
        if name.trim().is_empty() || name.starts_with('<') {
            return Ok(());
        }
        let table = match self.tables.entry(name) {
            Entry::Vacant(entry) => entry.insert(None),
            Entry::Occupied(mut entry) => {
                entry.insert(None);
                return Ok(());
            }
        };
        let (Some(&access), Some(&rows)) = (
            fields.get("access_type"),
            fields.get("rows_examined_per_scan"),
        ) else {
            return Ok(());
        };
        let kind = parse::<String>(access)?;
        let rows = parse(rows)?;
        let key = fields
            .get("key")
            .copied()
            .map(parse::<Option<String>>)
            .transpose()?
            .flatten();
        if kind == "ALL" && full_scan_candidates(&fields)?.is_none() {
            return Ok(());
        }
        if conditional(&fields) {
            return Ok(());
        }
        let possible_keys = fields
            .get("possible_keys")
            .copied()
            .map(parse::<Option<Vec<String>>>)
            .transpose()?
            .flatten()
            .unwrap_or_default();
        *table = Some(Table {
            pointer,
            access,
            kind,
            rows,
            key,
            possible_keys,
        });
        Ok(())
    }
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let invalid = |(line, col)| {
        vec![diagnostic(
            path,
            line,
            col,
            INVALID,
            Confidence::High,
            "Expected a version 1 review with before and after MySQL EXPLAIN FORMAT=JSON v1 plans.",
        )]
    };
    if !starts_with_object(bytes) {
        return invalid((1, 1));
    }
    let review = match serde_json::from_slice::<Review<'_>>(bytes) {
        Ok(review) if review.version == 1 => review,
        Ok(_) => return invalid((1, 1)),
        Err(e) => return invalid((e.line().max(1), e.column().max(1))),
    };
    let locations = JsonLocations::new(bytes);
    let (before, after) = match (block(review.before), block(review.after)) {
        (Ok(before), Ok(after)) if before.select_id == after.select_id => (before, after),
        (Ok(_), Ok(_)) => return Vec::new(),
        (Err(raw), _) | (_, Err(raw)) => return invalid(locations.position(raw.get())),
    };
    let mut findings = Vec::new();
    for (alias, table) in after.tables {
        let (Some(Some(old)), Some(new)) = (before.tables.get(&alias), table) else {
            continue;
        };
        let Some(key) = old.key.as_ref().filter(|k| !k.trim().is_empty()) else {
            continue;
        };
        if !matches!(
            old.kind.as_str(),
            "const" | "eq_ref" | "ref" | "ref_or_null" | "range"
        ) || new.kind != "ALL"
            || new.rows < 10_000
            || old.rows == 0
            || old.rows > new.rows / 10
        {
            continue;
        }
        let (status, review) = if new.possible_keys.contains(key) {
            (
                "The prior index is still listed in possible_keys.",
                "Check statistics, selectivity and join order before changing indexes.",
            )
        } else {
            (
                "The prior index is absent from possible_keys.",
                "Check index availability and whether the predicates still match it.",
            )
        };
        let (line, col) = locations.position(new.access.get());
        let mut hit = diagnostic(
            path,
            line,
            col,
            LOST,
            Confidence::Medium,
            format!(
                "MySQL switched from {} index access to a full table scan (ALL). Estimated rows examined per scan rose from {} to {}. {status}",
                old.kind, old.rows, new.rows,
            ),
        );
        hit.labels = vec![
            (
                "JSON pointer".into(),
                format!("/after/query_block/{}", new.pointer),
            ),
            (
                "Before".into(),
                format!("/before/query_block/{}", old.pointer),
            ),
            ("Review".into(), review.into()),
        ];
        findings.push(hit);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn review(value: &Value) -> Vec<Diag> {
        scan(
            Path::new("orders.mysql-plan-review.json"),
            value.to_string().as_bytes(),
        )
    }

    fn pair() -> Value {
        json!({
            "version": 1,
            "before": {"query_block": {"table": {
                "table_name": "private_table", "access_type": "range",
                "key": "private_key", "rows_examined_per_scan": 1000
            }}},
            "after": {"query_block": {"table": {
                "table_name": "private_table", "access_type": "ALL",
                "possible_keys": ["private_other", "private_key"],
                "rows_examined_per_scan": 10000, "attached_condition": "private_sql"
            }}}
        })
    }

    #[test]
    fn compares_estimates_at_both_thresholds_without_disclosing_identifiers() {
        let mut value = pair();
        let text = serde_json::to_string_pretty(&value).unwrap();
        let hits = scan(Path::new("orders.mysql-plan-review.json"), text.as_bytes());
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.id, LOST);
        let (line, text) = text
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains("\"ALL\""))
            .unwrap();
        assert_eq!(
            (hit.line, hit.col),
            (line + 1, text.find("\"ALL\"").unwrap() + 1)
        );
        assert_eq!(hit.labels[0].1, "/after/query_block/table");
        let msg = hit.message.as_deref().unwrap();
        assert!(msg.contains("from 1000 to 10000") && msg.contains("still listed"));
        assert!(!serde_json::to_string(hit).unwrap().contains("private_"));
        value["after"]["query_block"]["table"]["possible_keys"] = json!(["private_other"]);
        assert!(
            review(&value)[0]
                .message
                .as_deref()
                .unwrap()
                .contains("absent")
        );
    }

    #[test]
    fn matches_unique_aliases_across_join_reordering_and_skips_duplicates() {
        let mut value = pair();
        let old = value["before"]["query_block"].clone();
        let new = value["after"]["query_block"].clone();
        let other = json!({"table":{"table_name":"other"}});
        value["before"]["query_block"] = json!({"nested_loop":[old, other]});
        value["after"]["query_block"] = json!({"nested_loop":[other, new]});
        let hits = review(&value);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].labels[0].1,
            "/after/query_block/nested_loop/1/table"
        );
        assert_eq!(
            hits[0].labels[1].1,
            "/before/query_block/nested_loop/0/table"
        );
        for side in ["before", "after"] {
            let mut duplicate = value.clone();
            duplicate[side]["query_block"]["nested_loop"][usize::from(side == "before")] =
                json!({"table":{"table_name":"private_table"}});
            assert!(review(&duplicate).is_empty());
        }
    }

    #[test]
    fn follows_an_added_sort_and_preserves_both_operator_paths() {
        let mut value = pair();
        let table = value["after"]["query_block"]["table"].take();
        value["after"]["query_block"] = json!({
            "ordering_operation": {"using_filesort": true, "table": table}
        });
        let hits = review(&value);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, LOST);
        assert_eq!(
            hits[0].labels[0].1,
            "/after/query_block/ordering_operation/table"
        );
        assert_eq!(hits[0].labels[1].1, "/before/query_block/table");

        let old = value["before"]["query_block"].take();
        value["before"]["query_block"] = json!({
            "duplicates_removal": {"using_temporary_table": true,
                "grouping_operation": {"nested_loop": [{"table":{"table_name":"other"}}, old]}
            }
        });
        let hits = review(&value);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].labels[1].1,
            "/before/query_block/duplicates_removal/grouping_operation/nested_loop/1/table"
        );
        for label in &hits[0].labels[..2] {
            assert_eq!(
                value.pointer(&label.1).unwrap()["table_name"],
                "private_table"
            );
        }
    }

    #[test]
    fn skips_ambiguous_dynamic_and_nested_query_blocks() {
        let mut value = pair();
        let table = value["after"]["query_block"]["table"].take();
        for operator in [
            json!({"table": table, "nested_loop": [{"table": table}]}),
            json!({"table": table, "grouping_operation": {"table": table}}),
            json!({"range_checked_for_each_record": true, "table": table}),
            json!({"message": "Full scan on NULL key", "table": table}),
            json!({"query_block": {"table": table}}),
            json!({"materialized_from_subquery": {"query_block":{"table":table}}, "table": table}),
        ] {
            value["after"]["query_block"] = json!({"ordering_operation": operator});
            assert!(review(&value).is_empty(), "{operator}");
        }
    }

    #[test]
    fn skips_small_ambiguous_and_conditional_access_changes() {
        for (side, field, replacement) in [
            ("before", "rows_examined_per_scan", json!(0)),
            ("before", "rows_examined_per_scan", json!(1001)),
            ("before", "rows_examined_per_scan", json!(u64::MAX)),
            ("before", "access_type", json!("index")),
            ("before", "key", Value::Null),
            ("before", "full_scan_on_NULL_key", json!(true)),
            ("after", "table_name", json!("other")),
            ("after", "rows_examined_per_scan", json!(9999)),
            ("after", "access_type", json!("index")),
            ("after", "key", json!("private_key")),
            ("after", "used_key_parts", json!(["id"])),
            (
                "after",
                "range_checked_for_each_record",
                json!("index map: 0x1"),
            ),
            ("after", "message", json!("Full scan on NULL key")),
        ] {
            let mut value = pair();
            value[side]["query_block"]["table"][field] = replacement;
            assert!(review(&value).is_empty(), "{side} {field}");
        }
        let mut value = pair();
        value["before"]["query_block"]["select_id"] = json!(1);
        value["after"]["query_block"]["select_id"] = json!(2);
        assert!(review(&value).is_empty());
    }

    #[test]
    fn malformed_reviews_emit_a_single_generic_error() {
        for (pointer, replacement) in [
            ("/version", json!(2)),
            ("/after/query_block", json!([])),
            ("/before", json!({})),
            (
                "/after/query_block/table/possible_keys",
                json!("private_key"),
            ),
            (
                "/before/query_block/table/rows_examined_per_scan",
                json!(-1),
            ),
        ] {
            let mut value = pair();
            *value.pointer_mut(pointer).unwrap() = replacement;
            let hits = review(&value);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, INVALID);
            assert!(!serde_json::to_string(&hits).unwrap().contains("private_"));
        }
    }
}
