//! Review index use from an imported PostgreSQL workload observation.

use super::{diagnostic, json_location::JsonLocations};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::collections::HashSet;
use std::num::{NonZeroU32, TryFromIntError};
use std::path::Path;

const MIN_OBSERVATION_SECONDS: i64 = 30 * 24 * 60 * 60;
const MIN_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const MIN_TABLE_WRITES: u64 = 10_000;

#[derive(Deserialize)]
struct Artifact<'a> {
    version: u32,
    observation: Observation,
    #[serde(borrow)]
    indexes: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct Observation {
    started_at: Timestamp,
    ended_at: Timestamp,
    representative: Option<bool>,
    all_read_nodes_observed: Option<bool>,
}

#[derive(Deserialize)]
struct Index<'a> {
    #[serde(borrow)]
    schema: Cow<'a, str>,
    #[serde(borrow)]
    table: Cow<'a, str>,
    #[serde(borrow)]
    index: Cow<'a, str>,
    table_oid: NonZeroU32,
    index_oid: NonZeroU32,
    continuous: Option<bool>,
    valid: Option<bool>,
    ready: Option<bool>,
    live: Option<bool>,
    primary: Option<bool>,
    unique: Option<bool>,
    constraint_backing: Option<bool>,
    #[serde(default, deserialize_with = "cluster_flag")]
    clustered: Option<bool>,
    replica_identity: Option<bool>,
    partition_related: Option<bool>,
    size_bytes: Option<Count>,
    idx_scan: Option<Count>,
    n_tup_ins: Option<Count>,
    n_tup_upd: Option<Count>,
    n_tup_hot_upd: Option<Count>,
}

fn cluster_flag<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

// PostgreSQL exposes these values as bigint. Keep the JSON integers exact.
#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "i64")]
struct Count(u64);

impl TryFrom<i64> for Count {
    type Error = TryFromIntError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        u64::try_from(value).map(Self)
    }
}

impl Index<'_> {
    fn eligible(&self) -> bool {
        self.continuous == Some(true)
            && self.valid == Some(true)
            && self.ready == Some(true)
            && self.live == Some(true)
            && self.primary == Some(false)
            && self.unique == Some(false)
            && self.constraint_backing == Some(false)
            && self.clustered != Some(true)
            && self.replica_identity == Some(false)
            && self.partition_related == Some(false)
            && matches!(self.idx_scan, Some(Count(0)))
    }

    fn well_formed(&self) -> bool {
        self.table_oid != self.index_oid
            && [&self.schema, &self.table, &self.index]
                .into_iter()
                .all(|name| !name.is_empty() && !name.contains('\0'))
            && !matches!(
                (self.n_tup_upd, self.n_tup_hot_upd),
                (Some(Count(updates)), Some(Count(hot))) if hot > updates
            )
    }
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    review(path, bytes).unwrap_or_else(|| {
        vec![diagnostic(
            path,
            1,
            1,
            "postgres.index_usage.invalid_artifact",
            Confidence::High,
            "Expected a valid version 1 PostgreSQL index statistics observation in JSON format.",
        )]
    })
}

fn review(path: &Path, bytes: &[u8]) -> Option<Vec<Diag>> {
    let artifact: Artifact<'_> = serde_json::from_slice(bytes).ok()?;
    let window = &artifact.observation;
    if artifact.version != 1 || window.ended_at <= window.started_at {
        return None;
    }
    let representative = window.representative == Some(true)
        && window.all_read_nodes_observed == Some(true)
        && window.ended_at.duration_since(window.started_at).as_secs() >= MIN_OBSERVATION_SECONDS;
    let indexes = artifact
        .indexes
        .iter()
        .map(|raw| serde_json::from_str::<Index<'_>>(raw.get()))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let mut oids = HashSet::new();
    let mut names = HashSet::new();
    let mut locations = None;
    let mut findings = Vec::new();
    for (ordinal, (index, raw)) in indexes.iter().zip(artifact.indexes).enumerate() {
        if !index.well_formed()
            || !oids.insert(index.index_oid)
            || !names.insert((index.schema.as_ref(), index.index.as_ref()))
        {
            return None;
        }
        if !representative || !index.eligible() {
            continue;
        }
        let (Some(Count(size)), Some(Count(inserts)), Some(Count(updates)), Some(Count(hot))) = (
            index.size_bytes,
            index.n_tup_ins,
            index.n_tup_upd,
            index.n_tup_hot_upd,
        ) else {
            continue;
        };
        let non_hot_updates = updates - hot;
        if size < MIN_SIZE_BYTES && inserts + non_hot_updates < MIN_TABLE_WRITES {
            continue;
        }
        let (line, col) = locations
            .get_or_insert_with(|| JsonLocations::new(bytes))
            .position(raw.get());
        let named_index = format!("{:?}.{:?}", index.schema, index.index);
        let named_table = format!("{:?}.{:?}", index.schema, index.table);
        let mut diag = diagnostic(
            path,
            line,
            col,
            "postgres.index_usage.unused_index",
            Confidence::Medium,
            format!(
                "PostgreSQL recorded zero scans for {named_index} on {named_table} during the observation. The index occupied {size} bytes at the end. The table recorded {inserts} inserts and {non_hot_updates} non-HOT updates."
            ),
        );
        diag.labels.extend([
            ("Index OID".into(), index.index_oid.to_string()),
            ("Table OID".into(), index.table_oid.to_string()),
            ("JSON pointer".into(), format!("/indexes/{ordinal}")),
            (
                "Observed interval".into(),
                format!("{} through {}", window.started_at, window.ended_at),
            ),
            (
                "Review".into(),
                "Check infrequent queries and foreign-key operations that could depend on this index. Measure its storage and write overhead before changing the schema."
                    .into(),
            ),
        ]);
        findings.push(diag);
    }
    Some(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const UNUSED: &str = "postgres.index_usage.unused_index";
    const INVALID: &str = "postgres.index_usage.invalid_artifact";

    fn artifact() -> Value {
        json!({
            "version": 1,
            "observation": {
                "started_at": "2026-01-01T00:00:00Z",
                "ended_at": "2026-01-31T00:00:00Z",
                "representative": true,
                "all_read_nodes_observed": true
            },
            "indexes": [{
                "schema": "public",
                "table": "orders",
                "index": "orders_customer",
                "table_oid": 18231,
                "index_oid": 18314,
                "continuous": true,
                "valid": true,
                "ready": true,
                "live": true,
                "primary": false,
                "unique": false,
                "constraint_backing": false,
                "replica_identity": false,
                "partition_related": false,
                "size_bytes": MIN_SIZE_BYTES,
                "idx_scan": 0,
                "n_tup_ins": 100,
                "n_tup_upd": 400,
                "n_tup_hot_upd": 350
            }]
        })
    }

    fn scan_document(artifact: &Value) -> Vec<Diag> {
        let bytes = serde_json::to_vec_pretty(artifact).unwrap();
        scan(Path::new("orders.pg-index-stats.json"), &bytes)
    }

    #[test]
    fn protects_cluster_designations_and_accepts_legacy_observations() {
        let mut document = artifact();
        assert_eq!(scan_document(&document)[0].id, UNUSED);
        document["indexes"][0]["clustered"] = json!(true);
        assert!(scan_document(&document).is_empty());
        document["indexes"][0]["clustered"] = json!(false);
        assert_eq!(scan_document(&document)[0].id, UNUSED);
        document["indexes"][0]["clustered"] = Value::Null;
        assert_eq!(scan_document(&document)[0].id, INVALID);
    }

    #[test]
    fn size_threshold_emits_exact_evidence_and_review() {
        let mut document = artifact();
        document["indexes"][0]["ignored_export_metadata"] = json!("omitted-sensitive-value");
        let findings = scan_document(&document);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, UNUSED);
        assert_eq!(finding.confidence, Some(Confidence::Medium));
        let message = finding.message.as_deref().unwrap();
        assert!(message.contains("zero scans"));
        assert!(message.contains("67108864 bytes"));
        assert!(message.contains("100 inserts and 50 non-HOT updates"));
        assert!(
            finding
                .labels
                .contains(&("Index OID".into(), "18314".into()))
        );
        assert!(
            finding
                .labels
                .contains(&("Table OID".into(), "18231".into()))
        );
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("omitted-sensitive-value")
        );
    }

    #[test]
    fn write_threshold_uses_non_hot_updates_and_keeps_large_integer_precision() {
        let mut document = artifact();
        let row = &mut document["indexes"][0];
        row["size_bytes"] = json!(MIN_SIZE_BYTES - 1);
        row["n_tup_ins"] = json!(1);
        row["n_tup_upd"] = json!(9_007_199_254_751_005_u64);
        row["n_tup_hot_upd"] = json!(9_007_199_254_741_007_u64);
        assert!(scan_document(&document).is_empty());
        document["indexes"][0]["n_tup_upd"] = json!(9_007_199_254_751_006_u64);
        let findings = scan_document(&document);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .message
                .as_deref()
                .unwrap()
                .contains("1 inserts and 9999 non-HOT updates")
        );
    }

    #[test]
    fn marks_the_actual_index_row_even_with_escaped_identifiers() {
        let mut document = artifact();
        let row = &mut document["indexes"][0];
        row["schema"] = json!("schema\twith\"quotes");
        row["table"] = json!("a table with \"quotes");
        row["index"] = json!("another\nname");
        let mut second = row.clone();
        second["schema"] = json!("reporting");
        second["index_oid"] = json!(18315);
        second["table_oid"] = json!(18232);
        document["indexes"].as_array_mut().unwrap().push(second);
        let findings = scan_document(&document);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].line > 1);
        assert_ne!(findings[0].line, findings[1].line);
        for (ordinal, finding) in findings.iter().enumerate() {
            assert_eq!(finding.col, 5);
            assert!(
                finding
                    .labels
                    .contains(&("JSON pointer".into(), format!("/indexes/{ordinal}")))
            );
            assert!(!finding.message.as_deref().unwrap().contains('\n'));
        }
    }

    #[test]
    fn requires_thirty_days_of_representative_complete_observation() {
        for (key, value) in [
            ("representative", json!(false)),
            ("representative", Value::Null),
            ("all_read_nodes_observed", json!(false)),
            ("all_read_nodes_observed", Value::Null),
            ("ended_at", json!("2026-01-30T23:59:59.999999999Z")),
        ] {
            let mut document = artifact();
            document["observation"][key] = value;
            assert!(scan_document(&document).is_empty(), "{key}");
        }
        let mut document = artifact();
        document["observation"]["ended_at"] = json!("2026-01-31T01:00:00+01:00");
        assert_eq!(scan_document(&document)[0].id, UNUSED);
    }

    #[test]
    fn skips_used_unavailable_protected_and_interrupted_indexes() {
        for (key, value) in [
            ("idx_scan", json!(1)),
            ("continuous", json!(false)),
            ("valid", json!(false)),
            ("ready", json!(false)),
            ("live", json!(false)),
            ("primary", json!(true)),
            ("unique", json!(true)),
            ("constraint_backing", json!(true)),
            ("replica_identity", json!(true)),
            ("partition_related", json!(true)),
        ] {
            let mut document = artifact();
            document["indexes"][0][key] = value;
            assert!(scan_document(&document).is_empty(), "{key}");
        }
    }

    #[test]
    fn unknown_fields_are_never_treated_as_zero_or_unprotected() {
        for key in [
            "continuous",
            "valid",
            "ready",
            "live",
            "primary",
            "unique",
            "constraint_backing",
            "replica_identity",
            "partition_related",
            "size_bytes",
            "idx_scan",
            "n_tup_ins",
            "n_tup_upd",
            "n_tup_hot_upd",
        ] {
            let mut document = artifact();
            document["indexes"][0][key] = Value::Null;
            assert!(scan_document(&document).is_empty(), "{key}");
            document["indexes"][0].as_object_mut().unwrap().remove(key);
            assert!(scan_document(&document).is_empty(), "{key}");
        }
    }

    #[test]
    fn rejects_malformed_counter_values_and_inconsistent_indexes() {
        for (key, value) in [
            ("size_bytes", json!(-1)),
            ("idx_scan", json!("0")),
            ("idx_scan", json!(0.0)),
            ("n_tup_upd", json!(i64::MAX as u64 + 1)),
            ("n_tup_hot_upd", json!(401)),
            ("table_oid", json!(0)),
            ("table_oid", json!(18314)),
            ("schema", json!("")),
            ("index", json!("index\0name")),
        ] {
            let mut document = artifact();
            document["indexes"][0][key] = value;
            let findings = scan_document(&document);
            assert_eq!(findings.len(), 1, "{key}");
            assert_eq!(findings[0].id, INVALID, "{key}");
        }
    }

    #[test]
    fn rejects_duplicate_index_oids_or_names() {
        for (key, value) in [("index_oid", json!(18315)), ("index", json!("other"))] {
            let mut document = artifact();
            let mut second = document["indexes"][0].clone();
            second[key] = value;
            document["indexes"].as_array_mut().unwrap().push(second);
            let findings = scan_document(&document);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].id, INVALID);
        }
    }

    #[test]
    fn rejects_wrong_versions_reversed_windows_and_invalid_json() {
        let mut document = artifact();
        document["version"] = json!(2);
        assert_eq!(scan_document(&document)[0].id, INVALID);
        document["version"] = json!(1);
        for end in ["2025-12-31T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-31"] {
            document["observation"]["ended_at"] = json!(end);
            assert_eq!(scan_document(&document)[0].id, INVALID);
        }
        let findings = scan(Path::new("orders.pg-index-stats.json"), b"unescaped-secret");
        assert_eq!(findings[0].id, INVALID);
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("unescaped-secret")
        );
    }
}
