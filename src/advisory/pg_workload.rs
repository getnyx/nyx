//! Offline analysis of comparable PostgreSQL pg_stat_statements snapshots.

use super::{diagnostic, json_location::JsonLocations};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::path::Path;
use std::str::FromStr;

const INVALID: &str = "postgres.workload.invalid_artifact";
const EXECUTION: &str = "postgres.workload.execution_hotspot";
const TEMP_IO: &str = "postgres.workload.temporary_io";
const PLANNING: &str = "postgres.workload.repeated_planning";
const REGRESSION: &str = "postgres.workload.execution_regression";

#[derive(Deserialize)]
struct Workload<'a> {
    version: u32,
    #[serde(borrow)]
    baseline: Option<Snapshot<'a>>,
    #[serde(borrow)]
    before: Snapshot<'a>,
    #[serde(borrow)]
    after: Snapshot<'a>,
}

#[derive(Deserialize)]
struct Snapshot<'a> {
    source_id: String,
    server_version_num: u32,
    dbid: u32,
    block_size: u32,
    captured_at: Timestamp,
    postmaster_started_at: Timestamp,
    #[serde(deserialize_with = "Option::deserialize")]
    stats_reset: Option<Timestamp>,
    #[serde(default)]
    statements_complete: bool,
    #[serde(borrow)]
    statements: Vec<&'a RawValue>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
struct StatementKey {
    userid: u32,
    #[serde(deserialize_with = "exact_integer")]
    queryid: i64,
    toplevel: bool,
}

#[derive(Deserialize)]
struct Statement {
    #[serde(flatten)]
    key: StatementKey,
    stats_since: Timestamp,
    #[serde(deserialize_with = "exact_integer")]
    calls: u64,
    total_exec_time: f64,
    #[serde(default, deserialize_with = "optional_integer")]
    plans: Option<u64>,
    total_plan_time: Option<f64>,
    #[serde(default, deserialize_with = "optional_integer")]
    temp_blks_written: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NumberOrText<T> {
    Number(T),
    Text(String),
}

impl<T> NumberOrText<T>
where
    T: FromStr,
    T::Err: Display,
{
    fn into_integer(self) -> Result<T, T::Err> {
        match self {
            Self::Number(value) => Ok(value),
            Self::Text(text) => text.parse(),
        }
    }
}

fn exact_integer<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + FromStr,
    T::Err: Display,
{
    NumberOrText::deserialize(deserializer)?
        .into_integer()
        .map_err(serde::de::Error::custom)
}

fn optional_integer<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<NumberOrText<u64>>::deserialize(deserializer)?
        .map(NumberOrText::into_integer)
        .transpose()
        .map_err(serde::de::Error::custom)
}

impl Snapshot<'_> {
    fn has_valid_metadata(&self) -> bool {
        self.server_version_num >= 170000
            && self.dbid != 0
            && (1024..=32768).contains(&self.block_size)
            && self.block_size.is_power_of_two()
            && !self.source_id.trim().is_empty()
            && self.postmaster_started_at <= self.captured_at
            && self
                .stats_reset
                .is_none_or(|reset| reset <= self.captured_at)
    }

    fn can_compare_to(&self, later: &Self) -> bool {
        self.has_valid_metadata()
            && later.has_valid_metadata()
            && self.source_id == later.source_id
            && self.dbid == later.dbid
            && self.server_version_num == later.server_version_num
            && self.block_size == later.block_size
            && self.postmaster_started_at == later.postmaster_started_at
            && self.stats_reset == later.stats_reset
            && later.captured_at > self.captured_at
    }

    fn rows(&self) -> Result<Vec<ObservedStatement<'_>>, &'static str> {
        let mut rows = Vec::with_capacity(self.statements.len());
        let mut seen = HashSet::with_capacity(self.statements.len());
        for raw in &self.statements {
            let row: Statement = serde_json::from_str(raw.get())
                .map_err(|_| "A statement record has a missing or invalid measurement.")?;
            if row.key.userid == 0
                || row.key.queryid == 0
                || row.stats_since > self.captured_at
                || !valid_time(row.total_exec_time)
                || !row.total_plan_time.is_none_or(valid_time)
            {
                return Err("A statement record has an invalid identity, timestamp, or timing.");
            }
            if !seen.insert(row.key) {
                return Err("A snapshot contains duplicate statement identities.");
            }
            rows.push(ObservedStatement { raw, row });
        }
        Ok(rows)
    }
}

struct ObservedStatement<'a> {
    raw: &'a RawValue,
    row: Statement,
}

fn valid_time(time: f64) -> bool {
    time.is_finite() && time >= 0.0
}

struct Measurement {
    calls: u64,
    execution_ms: f64,
    plans: Option<u64>,
    planning_ms: Option<f64>,
    temp_written: Option<u64>,
}

impl Measurement {
    fn in_window(
        start: &Snapshot<'_>,
        before: Option<&Statement>,
        after: &Statement,
    ) -> Option<Self> {
        if let Some(before) = before {
            return Self::between(before, after);
        }
        // PostgreSQL can allocate an entry during parsing and hide it until
        // the first recorded plan or execution. A complete earlier capture
        // establishes that an absent entry had no visible counters.
        (start.statements_complete || after.stats_since > start.captured_at).then_some(Self {
            calls: after.calls,
            execution_ms: after.total_exec_time,
            plans: after.plans,
            planning_ms: after.total_plan_time,
            temp_written: after.temp_blks_written,
        })
    }

    fn between(before: &Statement, after: &Statement) -> Option<Self> {
        if before.stats_since != after.stats_since {
            return None;
        }
        let execution_ms = after.total_exec_time - before.total_exec_time;
        if !valid_time(execution_ms) {
            return None;
        }
        Some(Self {
            calls: after.calls.checked_sub(before.calls)?,
            execution_ms,
            plans: after
                .plans
                .zip(before.plans)
                .and_then(|(after, before)| after.checked_sub(before)),
            planning_ms: after
                .total_plan_time
                .zip(before.total_plan_time)
                .map(|(after, before)| after - before)
                .filter(|&elapsed| valid_time(elapsed)),
            temp_written: after
                .temp_blks_written
                .zip(before.temp_blks_written)
                .and_then(|(after, before)| after.checked_sub(before)),
        })
    }

    fn mean_execution_ms(&self) -> f64 {
        self.execution_ms / self.calls as f64
    }
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    match review(path, bytes) {
        Ok(findings) => findings,
        Err(message) => vec![diagnostic(path, 1, 1, INVALID, Confidence::High, message)],
    }
}

fn review(path: &Path, bytes: &[u8]) -> Result<Vec<Diag>, &'static str> {
    let capture: Workload<'_> = serde_json::from_slice(bytes)
        .map_err(|_| "Expected a PostgreSQL workload artifact with before and after snapshots.")?;
    if capture.version != 1 {
        return Err("Unsupported PostgreSQL workload artifact version.");
    }
    let (before, after) = (&capture.before, &capture.after);
    if !before.can_compare_to(after) {
        return Err(
            "The workload snapshots must be ordered captures from the same database, server process, and statistics reset period.",
        );
    }
    let baseline = capture.baseline.as_ref().map(|snapshot| {
        if !snapshot.can_compare_to(before) {
            return Err("The workload baseline must precede the before snapshot and share its database, server process, and statistics reset period.");
        }
        Ok((snapshot, snapshot.rows()?))
    }).transpose()?;
    let before_rows = before.rows()?;
    let after_rows = after.rows()?;
    let before_by_key = by_key(&before_rows);
    let baseline_by_key = baseline
        .as_ref()
        .map(|(snapshot, rows)| (*snapshot, by_key(rows)));
    let measured: Vec<_> = after_rows
        .iter()
        .filter_map(|current| {
            let key = current.row.key;
            if !key.toplevel {
                return None;
            }
            let previous = before_by_key.get(&key).copied();
            let measurement = Measurement::in_window(before, previous, &current.row)?;
            Some((current, previous, measurement))
        })
        .collect();
    let captured_execution_ms: f64 = measured
        .iter()
        .map(|(_, _, measurement)| measurement.execution_ms)
        .sum();
    let locations = JsonLocations::new(bytes);
    let mut findings = Vec::new();
    for (current, previous, measurement) in measured {
        let preceding =
            baseline_by_key
                .as_ref()
                .zip(previous)
                .and_then(|((snapshot, rows), previous)| {
                    Measurement::in_window(snapshot, rows.get(&current.row.key).copied(), previous)
                });
        Review {
            path,
            location: locations.position(current.raw.get()),
            database: after.dbid,
            key: current.row.key,
            window: (before.captured_at, after.captured_at),
            block_size: after.block_size,
            findings: &mut findings,
        }
        .compare(&measurement, preceding.as_ref(), captured_execution_ms);
    }
    Ok(findings)
}

fn by_key<'a>(rows: &'a [ObservedStatement<'_>]) -> HashMap<StatementKey, &'a Statement> {
    rows.iter()
        .map(|observed| (observed.row.key, &observed.row))
        .collect()
}

struct Review<'a> {
    path: &'a Path,
    location: (usize, usize),
    database: u32,
    key: StatementKey,
    window: (Timestamp, Timestamp),
    block_size: u32,
    findings: &'a mut Vec<Diag>,
}

impl Review<'_> {
    fn compare(
        &mut self,
        measurement: &Measurement,
        preceding: Option<&Measurement>,
        captured_execution_ms: f64,
    ) {
        let calls = measurement.calls;
        if calls == 0 {
            return;
        }
        let execution_ms = measurement.execution_ms;
        if execution_ms >= 1_000.0 && captured_execution_ms.is_finite() {
            let share = execution_ms / captured_execution_ms;
            if share >= 0.20 {
                let mean_ms = measurement.mean_execution_ms();
                self.emit(
                    EXECUTION,
                    Confidence::High,
                    format!(
                        "This statement used {:.1}% of execution time among comparable top-level statements ({execution_ms:.1} ms across {calls} calls, mean {mean_ms:.2} ms).",
                        share * 100.0
                    ),
                    "Review this statement's execution plan and representative parameters before optimizing lower-impact statements.",
                );
            }
        }
        if let Some(blocks) = measurement.temp_written {
            let bytes = u128::from(blocks) * u128::from(self.block_size);
            const MIB: u128 = 1024 * 1024;
            if bytes >= 128 * MIB {
                self.emit(
                    TEMP_IO,
                    Confidence::High,
                    format!(
                        "This statement wrote {blocks} temporary blocks (at least {} MiB) across {calls} calls.",
                        bytes / MIB
                    ),
                    "Review a representative measured plan for sort or hash spills and verify any tuning under concurrent load.",
                );
            }
        }
        if let (Some(plans), Some(planning_ms)) = (measurement.plans, measurement.planning_ms)
            && plans >= 20
            && planning_ms >= 1_000.0
            && planning_ms >= execution_ms
            && calls >= 20
        {
            self.emit(
                PLANNING,
                Confidence::High,
                format!(
                    "This statement spent {planning_ms:.1} ms on {plans} planning operations and {execution_ms:.1} ms executing {calls} calls."
                ),
                "Review planning complexity and whether the application can reuse prepared statements without regressing parameter-sensitive plans.",
            );
        }
        if let Some(preceding) = preceding
            && calls >= 30
            && preceding.calls >= 30
            && execution_ms >= 1_000.0
        {
            let before_mean = preceding.mean_execution_ms();
            let after_mean = measurement.mean_execution_ms();
            if before_mean > 0.0
                && after_mean >= before_mean * 1.5
                && after_mean - before_mean >= 10.0
            {
                self.emit(
                    REGRESSION,
                    Confidence::Medium,
                    format!(
                        "Mean execution time increased from {before_mean:.2} ms across {} calls to {after_mean:.2} ms across {calls} calls.",
                        preceding.calls
                    ),
                    "Compare the two windows' parameters, traffic, concurrent work and execution plans to establish the cause.",
                );
            }
        }
    }

    fn emit(&mut self, rule: &str, confidence: Confidence, message: String, review: &str) {
        let (line, col) = self.location;
        let mut finding = diagnostic(self.path, line, col, rule, confidence, message);
        finding.labels.push((
            "Statement".into(),
            format!(
                "database OID {}, role OID {}, query ID {}",
                self.database, self.key.userid, self.key.queryid
            ),
        ));
        finding.labels.push((
            "Window".into(),
            format!("{} to {}", self.window.0, self.window.1),
        ));
        finding.labels.push(("Review".into(), review.into()));
        self.findings.push(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn row(queryid: i64, calls: u64, time: f64) -> Value {
        json!({
            "userid": 42,
            "queryid": queryid.to_string(),
            "toplevel": true,
            "stats_since": "2026-01-01T00:00:00Z",
            "calls": calls.to_string(),
            "total_exec_time": time,
        })
    }

    fn snapshot(minute: u32, rows: Vec<Value>) -> Value {
        json!({
            "source_id": "private-server-name",
            "server_version_num": 170005,
            "dbid": 93,
            "block_size": 8192,
            "captured_at": format!("2026-02-01T02:{minute:02}:00Z"),
            "postmaster_started_at": "2026-01-01T00:00:00Z",
            "stats_reset": "2026-01-01T00:00:00Z",
            "statements": rows,
        })
    }

    fn capture(before: Vec<Value>, after: Vec<Value>) -> Value {
        json!({
            "version": 1,
            "before": snapshot(0, before),
            "after": snapshot(10, after),
        })
    }

    fn review_capture(capture: &Value) -> Vec<Diag> {
        scan(
            Path::new("example.pg-workload.json"),
            serde_json::to_string_pretty(capture).unwrap().as_bytes(),
        )
    }

    fn ids(findings: &[Diag]) -> Vec<&str> {
        findings.iter().map(|finding| finding.id.as_str()).collect()
    }

    #[test]
    fn execution_deltas_use_exact_identities_and_avoid_nested_double_counting() {
        let id = i64::MIN + 7;
        let before = row(id, 9_007_199_254_740_999, 20_000.0);
        let mut after = row(id, 9_007_199_254_741_009, 27_000.0);
        after["query"] = json!("secret statement literal");
        let mut nested_before = row(id, 10, 200.0);
        nested_before["toplevel"] = json!(false);
        let mut nested_after = nested_before.clone();
        nested_after["calls"] = json!("20");
        nested_after["total_exec_time"] = json!(23_000.0);
        let findings = review_capture(&capture(
            vec![before, nested_before, row(11, 10, 100.0)],
            vec![after, nested_after, row(11, 100, 400.0)],
        ));
        assert_eq!(ids(&findings), [EXECUTION]);
        let message = findings[0].message.as_deref().unwrap();
        assert!(message.contains("95.9%"), "{message}");
        assert!(message.contains("7000.0 ms across 10 calls"), "{message}");
        assert!(findings[0].labels[0].1.ends_with(&id.to_string()));
        assert!(findings[0].line > 6);
        let exported = serde_json::to_string(&findings).unwrap();
        assert!(!exported.contains("secret statement literal"));
        assert!(!exported.contains("private-server-name"));
    }

    #[test]
    fn temp_bytes_and_planning_derive_independently_from_deltas() {
        let mut before = row(1, 100, 5_000.0);
        before["plans"] = json!(200);
        before["total_plan_time"] = json!(30_000.0);
        before["temp_blks_written"] = json!("1000000");
        let mut after = row(1, 130, 5_999.0);
        after["plans"] = json!(225);
        after["total_plan_time"] = json!(31_500.0);
        after["temp_blks_written"] = json!("1016384");
        let findings = review_capture(&capture(vec![before.clone()], vec![after.clone()]));
        assert_eq!(ids(&findings), [TEMP_IO, PLANNING]);
        assert!(findings[0].message.as_deref().unwrap().contains("128 MiB"));
        assert!(
            findings[1]
                .message
                .as_deref()
                .unwrap()
                .contains("25 planning operations")
        );
        after["temp_blks_written"] = json!(200);
        assert_eq!(
            ids(&review_capture(&capture(vec![before], vec![after]))),
            [PLANNING]
        );
    }

    #[test]
    fn detects_observed_regression_between_two_intervals_and_leaves_better_times_quiet() {
        let mut input = capture(vec![row(1, 50, 500.0)], vec![row(1, 95, 1850.0)]);
        input["baseline"] = snapshot(0, vec![row(1, 0, 0.0)]);
        input["before"]["captured_at"] = json!("2026-02-01T02:05:00Z");
        let findings = review_capture(&input);
        assert_eq!(ids(&findings), [EXECUTION, REGRESSION]);
        let text = findings[1].message.as_deref().unwrap();
        assert!(
            text.contains("10.00 ms across 50 calls to 30.00 ms across 45 calls"),
            "{text}"
        );
        assert_eq!(findings[1].confidence, Some(Confidence::Medium));
        input["after"]["statements"][0]["total_exec_time"] = json!(900.0);
        assert!(review_capture(&input).is_empty());
        input["after"]["statements"][0]["total_exec_time"] = json!(1850.0);
        input["after"]["statements"][0]["calls"] = json!(51);
        assert_eq!(ids(&review_capture(&input)), [EXECUTION]);
    }

    #[test]
    fn counts_new_entries_started_inside_the_window() {
        let mut new_entry = row(2, 50, 11_000.0);
        new_entry["stats_since"] = json!("2026-02-01T02:01:00Z");
        new_entry["plans"] = json!(45);
        new_entry["total_plan_time"] = json!(13_000.0);
        new_entry["temp_blks_written"] = json!("16384");
        let mut boundary_entry = row(3, 10, 34_000.0);
        boundary_entry["stats_since"] = json!("2026-02-01T02:00:00Z");
        let mut nested_entry = new_entry.clone();
        nested_entry["toplevel"] = json!(false);
        let findings = review_capture(&capture(
            vec![row(1, 20, 400.0)],
            vec![
                row(1, 65, 2_400.0),
                new_entry,
                boundary_entry,
                nested_entry,
                row(4, 200, 34_000.0),
            ],
        ));
        assert_eq!(ids(&findings), [EXECUTION, TEMP_IO, PLANNING]);
        assert!(
            findings
                .iter()
                .all(|row| row.labels[0].1.ends_with("query ID 2"))
        );
        assert!(findings[0].message.as_deref().unwrap().contains("84.6%"));
    }

    #[test]
    fn complete_snapshots_measure_entries_parsed_before_their_first_execution() {
        let first = row(1, 32, 1_280.0);
        let mut initial_window = capture(Vec::new(), vec![first.clone()]);
        let mut consecutive_windows = capture(vec![first], vec![row(1, 72, 4_480.0)]);
        consecutive_windows["baseline"] = snapshot(0, Vec::new());
        consecutive_windows["before"]["captured_at"] = json!("2026-02-01T02:05:00Z");

        assert!(review_capture(&initial_window).is_empty());
        assert_eq!(ids(&review_capture(&consecutive_windows)), [EXECUTION]);

        initial_window["before"]["statements_complete"] = json!(true);
        consecutive_windows["baseline"]["statements_complete"] = json!(true);
        assert_eq!(ids(&review_capture(&initial_window)), [EXECUTION]);
        let findings = review_capture(&consecutive_windows);
        assert_eq!(ids(&findings), [EXECUTION, REGRESSION]);
        assert!(
            findings[1]
                .message
                .as_deref()
                .unwrap()
                .contains("40.00 ms across 32 calls to 80.00 ms across 40 calls")
        );
    }

    #[test]
    fn compares_consecutive_windows_when_the_entry_first_appears_in_the_baseline_window() {
        let mut first = row(1, 40, 1_200.0);
        first["stats_since"] = json!("2026-02-01T02:03:00Z");
        let mut last = first.clone();
        last["calls"] = json!(80);
        last["total_exec_time"] = json!(3_680.0);
        let mut input = capture(vec![first], vec![last]);
        input["baseline"] = snapshot(0, Vec::new());
        input["before"]["captured_at"] = json!("2026-02-01T02:05:00Z");
        let findings = review_capture(&input);
        assert_eq!(ids(&findings), [EXECUTION, REGRESSION]);
        assert!(
            findings[1]
                .message
                .as_deref()
                .unwrap()
                .contains("30.00 ms across 40 calls to 62.00 ms across 40 calls")
        );

        input["baseline"]["statements"] = json!([row(1, 20, 300.0)]);
        assert_eq!(ids(&review_capture(&input)), [EXECUTION]);
    }

    #[test]
    fn skips_evicted_recreated_and_nonmonotonic_entries() {
        let mut entry_reset = row(1, 120, 2_000.0);
        entry_reset["stats_since"] = json!("2026-02-01T02:05:00Z");
        let mut input = capture(
            vec![
                row(1, 50, 300.0),
                row(2, 60, 4_000.0),
                row(3, 60, 500.0),
                row(4, 10, 0.0),
            ],
            vec![
                entry_reset,
                row(2, 70, 3_000.0),
                row(3, 10, 4_000.0),
                row(5, 200, 5_000.0),
            ],
        );
        assert!(review_capture(&input).is_empty());

        input["baseline"] = snapshot(0, vec![row(5, 100, 2_000.0)]);
        input["baseline"]["statements_complete"] = json!(true);
        input["before"]["captured_at"] = json!("2026-02-01T02:05:00Z");
        input["before"]["statements_complete"] = json!(true);
        input["after"]["statements_complete"] = json!(true);
        input["after"]["statements"][3]["stats_since"] = json!("2026-02-01T02:06:00Z");
        let findings = review_capture(&input);
        assert_eq!(ids(&findings), [EXECUTION]);
        assert!(findings[0].labels[0].1.ends_with("query ID 5"));
        assert!(
            findings[0]
                .message
                .as_deref()
                .unwrap()
                .contains("5000.0 ms across 200 calls")
        );
    }

    #[test]
    fn rejects_cross_server_restart_reset_duplicate_and_invalid_window() {
        let initial = capture(vec![row(1, 50, 300.0)], vec![row(1, 100, 2_000.0)]);
        for (key, value) in [
            ("source_id", json!("other-instance")),
            ("server_version_num", json!(180000)),
            ("dbid", json!(3)),
            ("block_size", json!(4096)),
            ("stats_reset", json!("2026-02-01T02:03:00Z")),
            ("postmaster_started_at", json!("2026-02-01T02:03:00Z")),
            ("captured_at", json!("2026-02-01T02:00:00Z")),
            (
                "statements",
                json!([row(1, 100, 2_000.0), row(1, 100, 2_000.0)]),
            ),
        ] {
            let mut invalid = initial.clone();
            invalid["after"][key] = value;
            assert_eq!(ids(&review_capture(&invalid)), [INVALID], "{key}");
        }
        let mut missing_reset = initial;
        missing_reset["after"]
            .as_object_mut()
            .unwrap()
            .remove("stats_reset");
        assert_eq!(ids(&review_capture(&missing_reset)), [INVALID]);
    }

    #[test]
    fn accepts_postgres_export_timestamps_and_distinguishes_role_oids() {
        let mut other_role = row(1, 100, 3_000.0);
        other_role["userid"] = json!(99);
        let mut input = capture(
            vec![row(1, 100, 1_000.0), other_role.clone()],
            vec![row(1, 150, 2_500.0), other_role],
        );
        input["after"]["captured_at"] = json!("2026-01-31T21:10:00-05:00");
        let findings = review_capture(&input);
        assert_eq!(ids(&findings), [EXECUTION]);
        assert!(findings[0].labels[0].1.contains("role OID 42"));
        assert!(findings[0].labels[1].1.ends_with("2026-02-01T02:10:00Z"));
    }
}
