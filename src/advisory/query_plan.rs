//! Review measurements already captured in PostgreSQL EXPLAIN JSON.

use super::{diagnostic, json_location::JsonLocations};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use serde::Deserialize;
use std::borrow::Cow;
use std::path::Path;

#[derive(Deserialize)]
struct Explain<'a> {
    #[serde(rename = "Plan", borrow)]
    plan: Node<'a>,
    #[serde(rename = "Query Identifier")]
    query_id: Option<i64>,
}

#[derive(Deserialize)]
struct Node<'a> {
    #[serde(rename = "Node Type", borrow)]
    kind: Cow<'a, str>,
    #[serde(rename = "Plans", default, borrow)]
    children: Vec<Node<'a>>,
    #[serde(rename = "Parent Relationship")]
    relationship: Option<String>,
    #[serde(rename = "Parallel Aware", default)]
    parallel_aware: bool,
    #[serde(rename = "Workers Planned")]
    workers_planned: Option<u32>,
    #[serde(rename = "Workers Launched")]
    workers_launched: Option<u32>,
    #[serde(rename = "Join Type")]
    join_type: Option<String>,
    #[serde(rename = "Inner Unique", default)]
    inner_unique: bool,
    #[serde(rename = "Strategy")]
    strategy: Option<String>,
    #[serde(rename = "Partial Mode")]
    partial_mode: Option<String>,
    #[serde(rename = "Run Condition")]
    run_condition: Option<serde::de::IgnoredAny>,
    #[serde(rename = "Filter")]
    filter: Option<serde::de::IgnoredAny>,
    #[serde(rename = "Plan Rows")]
    estimated_rows: Option<f64>,
    #[serde(rename = "Actual Rows")]
    actual_rows: Option<f64>,
    #[serde(rename = "Actual Loops")]
    loops: Option<f64>,
    #[serde(rename = "Rows Removed by Filter")]
    filtered_rows: Option<f64>,
    #[serde(rename = "Sort Space Type")]
    sort_space: Option<String>,
    #[serde(rename = "Sort Space Used")]
    sort_kib: Option<u64>,
    #[serde(rename = "Full-sort Groups")]
    full_sort: Option<SortGroups>,
    #[serde(rename = "Pre-sorted Groups")]
    presorted: Option<SortGroups>,
    #[serde(rename = "Workers", default)]
    workers: Vec<Worker>,
    #[serde(rename = "Hash Batches")]
    hash_batches: Option<u64>,
    #[serde(rename = "HashAgg Batches")]
    aggregate_batches: Option<u64>,
    #[serde(rename = "Disk Usage")]
    disk_kib: Option<u64>,
}

#[derive(Deserialize)]
struct Worker {
    #[serde(rename = "Sort Space Type")]
    kind: Option<String>,
    #[serde(rename = "Sort Space Used")]
    kib: Option<u64>,
    #[serde(rename = "Full-sort Groups")]
    full_sort: Option<SortGroups>,
    #[serde(rename = "Pre-sorted Groups")]
    presorted: Option<SortGroups>,
    #[serde(rename = "HashAgg Batches")]
    aggregate_batches: Option<u64>,
    #[serde(rename = "Disk Usage")]
    disk_kib: Option<u64>,
}

#[derive(Deserialize)]
struct SortGroups {
    #[serde(rename = "Sort Space Disk")]
    disk: Option<SortDisk>,
}

#[derive(Deserialize)]
struct SortDisk {
    #[serde(rename = "Peak Sort Space Used")]
    peak_kib: Option<u64>,
}

fn peak_sort_disk(
    kind: Option<&str>,
    kib: Option<u64>,
    groups: [Option<&SortGroups>; 2],
) -> Option<u64> {
    groups
        .into_iter()
        .flatten()
        .filter_map(|group| group.disk.as_ref()?.peak_kib)
        .chain(kib.filter(|_| kind == Some("Disk")))
        .max()
}

#[derive(Clone, Copy)]
enum RowCoverage {
    Complete,
    MayStopEarly,
    MayReplay,
}

impl Node<'_> {
    fn child_parallel_uncertainty(&self, child: &Self, inherited: f64) -> f64 {
        match (self.kind.as_ref(), child.relationship.as_deref()) {
            (_, Some("InitPlan" | "SubPlan")) => 1.0,
            ("Gather" | "Gather Merge", _) => self
                .workers_planned
                .zip(self.workers_launched)
                .filter(|(planned, launched)| launched < planned)
                // A partial plan's per-process estimate can use all expected
                // workers and the leader. Fewer participants can account for
                // a larger average per execution without a cardinality error.
                .map_or(1.0, |(planned, launched)| {
                    self.shared_scan_multiplier(child, planned, launched)
                        .unwrap_or_else(|| f64::from(planned) + 1.0)
                }),
            ("Nested Loop" | "Merge Join", Some("Inner")) => 1.0,
            ("Hash Join", Some("Inner")) if !child.parallel_aware => 1.0,
            ("Bitmap Heap Scan", None | Some("Outer")) => 1.0,
            _ => inherited,
        }
    }

    fn shared_scan_multiplier(&self, child: &Self, planned: u32, launched: u32) -> Option<f64> {
        if self.loops != Some(1.0) || self.filter.is_some() {
            return None;
        }
        let (mut scan, estimated_divisor) = if child.kind == "Aggregate"
            && child.strategy.as_deref() == Some("Plain")
            && child.partial_mode.as_deref() == Some("Partial")
        {
            let [scan] = child.children.as_slice() else {
                return None;
            };
            if scan.loops != child.loops {
                return None;
            }
            // A partial plain aggregate consumes its scan once per worker.
            // Gather estimates the aggregate's output in this shape.
            // Use PostgreSQL's maximum planner divisor with a participating leader.
            let workers = f64::from(planned);
            (scan, workers + (1.0 - 0.3 * workers).max(0.0))
        } else {
            let total = self.estimated_rows.filter(|&estimate| estimate > 0.0)?;
            let per_process = child.estimated_rows.filter(|&estimate| estimate > 0.0)?;
            (child, total / per_process)
        };
        // An ordinary sort can preserve the same estimate and participant
        // count as its input, including below Gather Merge.
        while scan.kind == "Sort" && scan.filter.is_none() {
            let [input] = scan.children.as_slice() else {
                return None;
            };
            if input.loops != scan.loops || input.estimated_rows != scan.estimated_rows {
                return None;
            }
            scan = input;
        }
        if !scan.parallel_aware
            || !matches!(
                scan.kind.as_ref(),
                "Seq Scan" | "Index Scan" | "Index Only Scan" | "Bitmap Heap Scan"
            )
        {
            return None;
        }
        // The shared scan's loops count actual participating processes
        // when Gather runs once, including the leader if it scanned.
        let participants = scan
            .loops
            .filter(|&loops| loops >= 1.0 && loops <= f64::from(launched) + 1.0)?;
        Some((estimated_divisor / participants).max(1.0))
    }

    fn child_row_coverage(&self, child: &Self, coverage: RowCoverage) -> RowCoverage {
        let relationship = child.relationship.as_deref();
        if matches!(relationship, Some("InitPlan" | "SubPlan")) {
            return RowCoverage::MayStopEarly;
        }

        // An executed blocking node exhausts its data input even when its own output is cut short.
        // A bounded Sort still reads every input tuple before returning its top rows.
        match (self.kind.as_ref(), self.strategy.as_deref(), relationship) {
            ("Sort" | "Hash" | "Bitmap Heap Scan", _, None | Some("Outer"))
            | ("Aggregate", Some("Plain" | "Hashed"), None | Some("Outer"))
            | ("SetOp", Some("Hashed"), None | Some("Outer" | "Inner"))
            | ("BitmapAnd" | "BitmapOr", _, None | Some("Member")) => RowCoverage::Complete,
            // These joins can prefetch a probe row before finding the hash empty.
            // Right and right-anti joins build the hash before reading the probe side.
            ("Hash Join", _, Some("Outer"))
                if matches!(coverage, RowCoverage::Complete)
                    && matches!(
                        self.join_type.as_deref(),
                        Some("Inner" | "Semi" | "Right Semi")
                    )
                    && self.children.iter().any(|inner| {
                        inner.kind == "Hash"
                            && inner.relationship.as_deref() == Some("Inner")
                            && inner.actual_rows == Some(0.0)
                            && inner.loops.is_some_and(|loops| loops > 0.0)
                    }) =>
            {
                RowCoverage::MayStopEarly
            }
            // A merge join can stop either input early and can read matching inner rows again.
            ("Merge Join", _, Some("Inner")) => RowCoverage::MayReplay,
            ("Limit" | "Merge Join" | "SetOp", _, _) => RowCoverage::MayStopEarly,
            ("WindowAgg", _, _) if self.run_condition.is_some() => RowCoverage::MayStopEarly,
            ("Nested Loop", _, Some("Inner"))
                if self.inner_unique
                    || matches!(self.join_type.as_deref(), Some("Semi" | "Anti")) =>
            {
                RowCoverage::MayStopEarly
            }
            // Materialize replays buffered tuples. It can still stop reading its child early.
            ("Materialize", _, _) if matches!(coverage, RowCoverage::MayReplay) => {
                RowCoverage::MayStopEarly
            }
            _ => coverage,
        }
    }

    fn comparable_row_count(&self, estimate: f64, actual: f64, coverage: RowCoverage) -> bool {
        match (self.kind.as_ref(), coverage) {
            // Bitmap combination nodes report zero rows. Merge inner inputs can overcount.
            ("BitmapAnd" | "BitmapOr", _) | (_, RowCoverage::MayReplay) => false,
            // Hash counts inserted rows and can skip rows with null join keys.
            ("Hash", _) | (_, RowCoverage::MayStopEarly) => actual > estimate,
            (_, RowCoverage::Complete) => true,
        }
    }
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let Ok(plans) = serde_json::from_slice::<Vec<Explain<'_>>>(bytes) else {
        return vec![diagnostic(
            path,
            1,
            1,
            "postgres.plan.invalid_artifact",
            Confidence::High,
            "Expected PostgreSQL EXPLAIN output in JSON format.",
        )];
    };
    let mut review = Review {
        path,
        locations: JsonLocations::new(bytes),
        query_id: None,
        findings: Vec::new(),
    };
    for (index, explain) in plans.iter().enumerate() {
        review.query_id = explain.query_id.filter(|&query_id| query_id != 0);
        let mut pointer = format!("/{index}/Plan");
        review.visit(&explain.plan, &mut pointer, RowCoverage::Complete, 1.0);
    }
    review.findings
}

struct Review<'a> {
    path: &'a Path,
    locations: JsonLocations<'a>,
    query_id: Option<i64>,
    findings: Vec<Diag>,
}

impl Review<'_> {
    fn visit(
        &mut self,
        node: &Node<'_>,
        pointer: &mut String,
        coverage: RowCoverage,
        parallel_uncertainty: f64,
    ) {
        if let Some(loops) = node.loops.filter(|&count| count > 0.0) {
            self.review_execution(node, pointer, coverage, loops, parallel_uncertainty);
        }
        for (index, child) in node.children.iter().enumerate() {
            let len = pointer.len();
            use std::fmt::Write;
            let _ = write!(pointer, "/Plans/{index}");
            self.visit(
                child,
                pointer,
                node.child_row_coverage(child, coverage),
                node.child_parallel_uncertainty(child, parallel_uncertainty),
            );
            pointer.truncate(len);
        }
    }

    fn review_execution(
        &mut self,
        node: &Node<'_>,
        pointer: &str,
        coverage: RowCoverage,
        loops: f64,
        parallel_uncertainty: f64,
    ) {
        if let (Some(estimate), Some(actual)) = (node.estimated_rows, node.actual_rows)
            && estimate >= 0.0
            && actual >= 0.0
            && estimate.max(actual) >= 1_000.0
            && (if actual > estimate {
                actual >= 10.0 * (estimate * parallel_uncertainty).max(1.0)
            } else {
                estimate >= 10.0 * actual.max(1.0)
            })
            && node.comparable_row_count(estimate, actual, coverage)
        {
            self.emit(
                node,
                pointer,
                "postgres.plan.row_estimate_error",
                format!(
                    "The planner estimated {estimate} rows per execution. This node returned an average of {actual} across {loops} executions."
                ),
                "Check that table statistics and query parameters represent the workload. Consider extended statistics for correlated columns.",
            );
        }
        if matches!(
            node.kind.as_ref(),
            "Seq Scan" | "Index Scan" | "Index Only Scan" | "Bitmap Heap Scan"
        ) && let (Some(filtered), Some(returned)) = (node.filtered_rows, node.actual_rows)
            && returned >= 0.0
            && filtered * loops >= 10_000.0
            && filtered >= 9.0 * returned
        {
            self.emit(
                node,
                pointer,
                "postgres.plan.selective_filter",
                format!(
                    "The scan filtered out about {:.0} rows across {loops} executions and returned about {:.0}.",
                    filtered * loops,
                    returned * loops,
                ),
                "Compare the query predicates with the available indexes and measure a candidate on representative data.",
            );
        }
        let sort_disk_kib = node
            .workers
            .iter()
            .filter_map(|worker| {
                peak_sort_disk(
                    worker.kind.as_deref(),
                    worker.kib,
                    [worker.full_sort.as_ref(), worker.presorted.as_ref()],
                )
            })
            .chain(peak_sort_disk(
                node.sort_space.as_deref(),
                node.sort_kib,
                [node.full_sort.as_ref(), node.presorted.as_ref()],
            ))
            .max();
        if let Some(kib) = sort_disk_kib.filter(|&usage| usage > 0) {
            self.emit(
                node,
                pointer,
                "postgres.plan.sort_spill",
                format!("A sort used disk, with up to {kib} KiB reported for one participant."),
                "Review whether fewer rows or an existing index could supply the requested ordering. Evaluate memory changes under representative concurrency.",
            );
        }
        let local_hash = node
            .hash_batches
            .into_iter()
            .chain(node.aggregate_batches)
            .find(|&batches| batches > 1)
            .map(|batches| (batches, node.disk_kib, false));
        if let Some((batches, disk_kib, worker)) = local_hash
            .into_iter()
            .chain(node.workers.iter().filter_map(|worker| {
                let batches = worker.aggregate_batches.filter(|&batches| batches > 1)?;
                Some((batches, worker.disk_kib, true))
            }))
            .max_by_key(|&(batches, disk_kib, worker)| (batches, disk_kib, !worker))
        {
            let usage = disk_kib
                .filter(|&kib| kib > 0)
                .map_or_else(String::new, |kib| format!(" Disk usage was {kib} KiB."));
            let participant = if worker { " for one worker" } else { "" };
            self.emit(
                node,
                pointer,
                "postgres.plan.hash_batches",
                format!("A hash operation ran in {batches} batches{participant}.{usage}"),
                "Review cardinality estimates and work on the hash input before testing a memory adjustment.",
            );
        }
    }

    fn emit(&mut self, node: &Node<'_>, pointer: &str, id: &str, message: String, review: &str) {
        let (line, col) = match node.kind {
            Cow::Borrowed(kind) => self.locations.position(kind),
            Cow::Owned(_) => (1, 1),
        };
        let mut diag = diagnostic(self.path, line, col, id, Confidence::High, message);
        diag.labels.push(("JSON pointer".into(), pointer.into()));
        if let Some(query_id) = self.query_id {
            diag.labels.push(("Query ID".into(), query_id.to_string()));
        }
        diag.labels.push(("Review".into(), review.into()));
        self.findings.push(diag);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shows_the_exact_query_identifier_on_findings_from_verbose_plans() {
        let plans = json!([{
            "Query Identifier": -9_007_199_254_740_993i64,
            "Plan": {
                "Node Type": "Sort",
                "Actual Loops": 1,
                "Sort Space Type": "Disk",
                "Sort Space Used": 1024
            }
        }]);
        let findings = scan(
            Path::new("verbose.pg-plan.json"),
            serde_json::to_string(&plans).unwrap().as_bytes(),
        );
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .labels
                .contains(&("Query ID".into(), "-9007199254740993".into()))
        );
    }

    fn review(plan: serde_json::Value) -> Vec<Diag> {
        scan(
            Path::new("example.pg-plan.json"),
            serde_json::to_string_pretty(&json!([{ "Plan": plan }]))
                .unwrap()
                .as_bytes(),
        )
    }

    #[test]
    fn distinguishes_multiply_executed_scans_from_per_execution_estimates() {
        let findings = review(json!({
            "Node Type": "Seq Scan",
            "Plan Rows": 1,
            "Actual Rows": 1.0,
            "Actual Loops": 1000,
            "Rows Removed by Filter": 80,
            "Filter": "customer = 'raw-plan-parameter'"
        }));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "postgres.plan.selective_filter");
        assert!(findings[0].message.as_deref().unwrap().contains("80000"));
        assert!(findings[0].line > 1);
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("raw-plan-parameter")
        );
    }

    #[test]
    fn highlights_observed_estimate_error_and_parallel_worker_sort_spill() {
        let findings = review(json!({
            "Node Type": "Sort",
            "Plan Rows": 10,
            "Actual Rows": 4200.5,
            "Actual Loops": 2,
            "Sort Space Type": "Memory",
            "Sort Space Used": 900,
            "Workers": [{"Sort Space Type": "Disk", "Sort Space Used": 2000}]
        }));
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "postgres.plan.row_estimate_error");
        assert!(findings[0].message.as_deref().unwrap().contains("4200.5"));
        assert_eq!(findings[1].id, "postgres.plan.sort_spill");
        assert!(findings[1].message.as_deref().unwrap().contains("2000 KiB"));
    }

    #[test]
    fn reports_incremental_sort_spills_across_groups_and_workers() {
        let findings = review(serde_json::json!({
            "Node Type": "Incremental Sort",
            "Actual Loops": 1,
            "Full-sort Groups": {
                "Sort Space Memory": {"Peak Sort Space Used": 4000}
            },
            "Pre-sorted Groups": {
                "Sort Space Disk": {"Peak Sort Space Used": 2376}
            },
            "Workers": [{
                "Full-sort Groups": {
                    "Sort Space Disk": {"Peak Sort Space Used": 3200}
                }
            }]
        }));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].id, "postgres.plan.sort_spill");
        assert!(findings[0].message.as_deref().unwrap().contains("3200 KiB"));
    }

    #[test]
    fn reports_filters_on_bitmap_heap_scans_without_counting_index_rechecks() {
        let findings = review(serde_json::json!({
            "Node Type": "Bitmap Heap Scan",
            "Actual Loops": 1,
            "Actual Rows": 1,
            "Rows Removed by Filter": 19999,
            "Rows Removed by Index Recheck": 0
        }));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].id, "postgres.plan.selective_filter");
        assert!(findings[0].message.as_deref().unwrap().contains("19999"));

        let rechecks = review(serde_json::json!({
            "Node Type": "Bitmap Heap Scan",
            "Actual Loops": 1,
            "Actual Rows": 1,
            "Rows Removed by Filter": 0,
            "Rows Removed by Index Recheck": 19999
        }));
        assert!(rechecks.is_empty(), "{rechecks:?}");
    }

    #[test]
    fn skips_planned_unexecuted_and_intentionally_truncated_node_measurements() {
        for plan in [
            json!({"Node Type":"Seq Scan","Plan Rows":10000}),
            json!({"Node Type":"Seq Scan","Plan Rows":10000,"Actual Loops":0,"Actual Rows":0}),
            json!({
                "Node Type":"Limit",
                "Actual Rows":1,
                "Actual Loops":1,
                "Plans":[{"Node Type":"Seq Scan","Plan Rows":10000,"Actual Rows":1,"Actual Loops":1}]
            }),
            json!({"Node Type":"Seq Scan","Plan Rows":1,"Actual Rows":20,"Actual Loops":1}),
        ] {
            assert!(review(plan).is_empty());
        }
    }

    fn row_estimate_pointers(plan: serde_json::Value) -> Vec<String> {
        review(plan)
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.id, "postgres.plan.row_estimate_error");
                finding
                    .labels
                    .into_iter()
                    .find(|(label, _)| label == "JSON pointer")
                    .unwrap()
                    .1
            })
            .collect()
    }

    #[test]
    fn missing_parallel_workers_do_not_inflate_cardinality_errors() {
        let mut plan = json!({
            "Node Type": "Gather Merge", "Plan Rows": 660_000, "Actual Rows": 660_000,
            "Workers Planned": 16, "Workers Launched": 0, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Sort", "Parent Relationship": "Outer",
                "Plan Rows": 41_250, "Actual Rows": 660_000, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Seq Scan", "Parallel Aware": true,
                    "Parent Relationship": "Outer", "Plan Rows": 41_250,
                    "Actual Rows": 660_000, "Actual Loops": 1
                }, {
                    "Node Type": "Seq Scan", "Parent Relationship": "InitPlan",
                    "Plan Rows": 100, "Actual Rows": 3_000, "Actual Loops": 1
                }]
            }]
        });
        assert_eq!(
            row_estimate_pointers(plan.clone()),
            ["/0/Plan/Plans/0/Plans/1"]
        );

        plan["Plan Rows"] = json!(16);
        plan["Plans"][0]["Plan Rows"] = json!(1);
        plan["Plans"][0]["Plans"][0]["Plan Rows"] = json!(1);
        assert_eq!(
            row_estimate_pointers(plan),
            [
                "/0/Plan",
                "/0/Plan/Plans/0",
                "/0/Plan/Plans/0/Plans/0",
                "/0/Plan/Plans/0/Plans/1"
            ]
        );
    }

    #[test]
    fn missing_parallel_workers_preserve_overestimates_below_partial_aggregation() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Aggregate", "Strategy": "Plain",
            "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Gather", "Parent Relationship": "Outer",
                "Plan Rows": 16, "Actual Rows": 1, "Actual Loops": 1,
                "Workers Planned": 16, "Workers Launched": 0,
                "Plans": [{
                    "Node Type": "Aggregate", "Strategy": "Plain", "Parent Relationship": "Outer",
                    "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 1,
                    "Plans": [{
                        "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                        "Parallel Aware": true, "Plan Rows": 9_000, "Actual Rows": 450, "Actual Loops": 1
                    }]
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/0/Plans/0/Plans/0"]);
    }

    #[test]
    fn shared_scans_account_for_workers_that_did_participate() {
        let mut plan = json!({
            "Node Type": "Gather", "Plan Rows": 22_112, "Actual Rows": 231_000, "Actual Loops": 1,
            "Workers Planned": 16, "Workers Launched": 7,
            "Plans": [{
                "Node Type": "Seq Scan", "Parent Relationship": "Outer", "Parallel Aware": true,
                "Plan Rows": 1382, "Actual Rows": 33_000, "Actual Loops": 7
            }]
        });
        assert_eq!(
            row_estimate_pointers(plan.clone()),
            ["/0/Plan", "/0/Plan/Plans/0"]
        );
        let mut sorted = plan.clone();
        sorted["Node Type"] = json!("Gather Merge");
        let input = sorted["Plans"][0].take();
        sorted["Plans"][0] = json!({
            "Node Type": "Sort", "Parent Relationship": "Outer",
            "Plan Rows": 1382, "Actual Rows": 33_000, "Actual Loops": 7, "Plans": [input]
        });
        assert_eq!(
            row_estimate_pointers(sorted),
            ["/0/Plan", "/0/Plan/Plans/0", "/0/Plan/Plans/0/Plans/0"]
        );

        let scan = plan["Plans"][0].take();
        plan["Plan Rows"] = json!(16);
        plan["Actual Rows"] = json!(7);
        plan["Plans"][0] = json!({
            "Node Type": "Aggregate", "Partial Mode": "Partial", "Strategy": "Plain",
            "Parent Relationship": "Outer", "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 7,
            "Plans": [scan]
        });
        assert_eq!(row_estimate_pointers(plan), ["/0/Plan/Plans/0/Plans/0"]);
    }

    #[test]
    fn parallel_bitmap_construction_keeps_its_own_cardinality_estimate() {
        let plan = json!({
            "Node Type": "Gather", "Plan Rows": 32_000, "Actual Rows": 32_000, "Actual Loops": 1,
            "Workers Planned": 16, "Workers Launched": 0,
            "Plans": [{
                "Node Type": "Bitmap Heap Scan", "Parent Relationship": "Outer",
                "Parallel Aware": true, "Plan Rows": 2_000, "Actual Rows": 32_000,
                "Actual Loops": 1, "Plans": [{
                    "Node Type": "Bitmap Index Scan", "Parent Relationship": "Outer",
                    "Plan Rows": 1_500, "Actual Rows": 32_000, "Actual Loops": 1
                }]
            }]
        });
        assert_eq!(row_estimate_pointers(plan), ["/0/Plan/Plans/0/Plans/0"]);
    }

    #[test]
    fn limit_truncates_a_top_n_sort_but_its_scan_runs_to_completion() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Limit", "Plan Rows": 10, "Actual Rows": 10, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Sort", "Parent Relationship": "Outer", "Sort Method": "top-N heapsort",
                "Plan Rows": 50_000, "Actual Rows": 10, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                    "Plan Rows": 50_000, "Actual Rows": 4000, "Actual Loops": 1
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/0/Plans/0"]);
    }

    #[test]
    fn a_local_limit_can_truncate_a_scan_below_a_blocking_sort() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Sort", "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Limit", "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Index Scan", "Plan Rows": 20_000, "Actual Rows": 1, "Actual Loops": 1
                }]
            }]
        }));
        assert!(findings.is_empty());
    }

    #[test]
    fn a_limit_still_allows_proven_underestimates_through_a_streaming_path() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Limit", "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Incremental Sort", "Plan Rows": 40, "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Index Scan", "Plan Rows": 40, "Actual Rows": 2000, "Actual Loops": 1
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/0/Plans/0"]);
    }

    #[test]
    fn gather_merge_propagates_early_stop_through_incremental_sort_only() {
        for (kind, expected) in [
            ("Sort", vec!["/0/Plan/Plans/0/Plans/0/Plans/0"]),
            ("Incremental Sort", vec![]),
        ] {
            let findings = row_estimate_pointers(json!({
                "Node Type": "Limit", "Actual Rows": 10, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Gather Merge", "Plan Rows": 50_000, "Actual Rows": 10, "Actual Loops": 1,
                    "Workers Planned": 2, "Workers Launched": 2,
                    "Plans": [{
                        "Node Type": kind, "Plan Rows": 20_000, "Actual Rows": 12, "Actual Loops": 3,
                        "Plans": [{
                            "Node Type": "Index Scan", "Parallel Aware": true,
                            "Plan Rows": 20_000, "Actual Rows": 500, "Actual Loops": 3
                        }]
                    }]
                }]
            }));
            assert_eq!(findings, expected, "{kind}");
        }
    }

    #[test]
    fn limit_distinguishes_blocking_aggregate_strategies() {
        for (strategy, expected) in [
            (Some("Plain"), vec!["/0/Plan/Plans/0/Plans/0"]),
            (Some("Hashed"), vec!["/0/Plan/Plans/0/Plans/0"]),
            (Some("Sorted"), vec![]),
            (Some("Mixed"), vec![]),
            (None, vec![]),
        ] {
            let findings = row_estimate_pointers(json!({
                "Node Type": "Limit", "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Aggregate", "Strategy": strategy, "Actual Rows": 1, "Actual Loops": 1,
                    "Plans": [{
                        "Node Type": "Index Scan", "Plan Rows": 20_000, "Actual Rows": 50, "Actual Loops": 1
                    }]
                }]
            }));
            assert_eq!(findings, expected, "{strategy:?}");
        }
    }

    #[test]
    fn limit_above_a_hash_join_only_truncates_the_probe_side() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Limit", "Actual Rows": 1, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Hash Join", "Join Type": "Semi", "Plan Rows": 5000,
                "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                    "Plan Rows": 20_000, "Actual Rows": 50, "Actual Loops": 1
                }, {
                    "Node Type": "Hash", "Parent Relationship": "Inner",
                    "Plan Rows": 20_000, "Actual Rows": 50, "Actual Loops": 1,
                    "Plans": [{
                        "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                        "Plan Rows": 20_000, "Actual Rows": 50, "Actual Loops": 1
                    }]
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/0/Plans/1/Plans/0"]);
    }

    #[test]
    fn an_empty_hash_build_can_cut_short_a_prefetched_probe() {
        for (join_type, hash_rows, hash_loops, expected) in [
            ("Inner", 0, 1, vec![]),
            ("Semi", 0, 1, vec![]),
            ("Right Semi", 0, 1, vec![]),
            ("Inner", 1, 1, vec!["/0/Plan/Plans/0"]),
            ("Inner", 0, 0, vec!["/0/Plan/Plans/0"]),
            ("Left", 0, 1, vec!["/0/Plan/Plans/0"]),
            ("Anti", 0, 1, vec!["/0/Plan/Plans/0"]),
            ("Right", 0, 1, vec!["/0/Plan/Plans/0"]),
            ("Right Anti", 0, 1, vec!["/0/Plan/Plans/0"]),
        ] {
            let findings = row_estimate_pointers(json!({
                "Node Type": "Hash Join", "Join Type": join_type,
                "Plan Rows": 1, "Actual Rows": 0, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                    "Plan Rows": 50_000, "Actual Rows": 1, "Actual Loops": 1
                }, {
                    "Node Type": "Hash", "Parent Relationship": "Inner",
                    "Plan Rows": 1, "Actual Rows": hash_rows, "Actual Loops": hash_loops
                }]
            }));
            assert_eq!(findings, expected, "{join_type} {hash_rows} {hash_loops}");
        }
    }

    #[test]
    fn a_nested_loop_semi_join_can_stop_only_its_inner_side_early() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Nested Loop", "Join Type": "Semi", "Actual Rows": 50, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                "Plan Rows": 20_000, "Actual Rows": 50, "Actual Loops": 1
            }, {
                "Node Type": "Index Scan", "Parent Relationship": "Inner",
                "Plan Rows": 20_000, "Actual Rows": 1, "Actual Loops": 50
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/0"]);
    }

    #[test]
    fn subplans_and_initplans_have_independent_row_coverage() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Sort", "Actual Rows": 100, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                "Actual Rows": 100, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Index Scan", "Parent Relationship": "SubPlan",
                    "Plan Rows": 20_000, "Actual Rows": 1, "Actual Loops": 100
                }]
            }, {
                "Node Type": "Index Scan", "Parent Relationship": "InitPlan",
                "Plan Rows": 20_000, "Actual Rows": 1, "Actual Loops": 1
            }, {
                "Node Type": "Sort", "Parent Relationship": "InitPlan",
                "Plan Rows": 20_000, "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Seq Scan", "Parent Relationship": "Outer",
                    "Plan Rows": 20_000, "Actual Rows": 100, "Actual Loops": 1
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/2/Plans/0"]);
    }

    #[test]
    fn merge_join_can_truncate_or_replay_rows_without_distorting_sort_inputs() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Merge Join", "Join Type": "Inner", "Actual Rows": 200_000, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Index Scan", "Parent Relationship": "Outer",
                "Plan Rows": 20_000, "Actual Rows": 50, "Actual Loops": 1
            }, {
                "Node Type": "Sort", "Parent Relationship": "Inner",
                "Plan Rows": 20_000, "Actual Rows": 200_000, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Seq Scan", "Plan Rows": 20_000, "Actual Rows": 500, "Actual Loops": 1
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/1/Plans/0"]);
    }

    #[test]
    fn sorted_set_operations_and_window_run_conditions_can_truncate_their_inputs() {
        for (kind, strategy, run_condition, expected) in [
            ("SetOp", Some("Sorted"), None, vec![]),
            ("SetOp", Some("Hashed"), None, vec!["/0/Plan/Plans/0"]),
            (
                "WindowAgg",
                None,
                Some("row_number() OVER (?) <= 1"),
                vec![],
            ),
            ("WindowAgg", None, None, vec!["/0/Plan/Plans/0"]),
        ] {
            let findings = row_estimate_pointers(json!({
                "Node Type": kind, "Strategy": strategy, "Run Condition": run_condition,
                "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "Index Scan", "Parent Relationship": "Outer",
                    "Plan Rows": 20_000, "Actual Rows": 2, "Actual Loops": 1
                }]
            }));
            assert_eq!(findings, expected, "{kind} {strategy:?} {run_condition:?}");
        }
    }

    #[test]
    fn bitmap_construction_finishes_before_the_heap_scan_returns_rows() {
        let findings = row_estimate_pointers(json!({
            "Node Type": "Limit", "Actual Rows": 1, "Actual Loops": 1,
            "Plans": [{
                "Node Type": "Bitmap Heap Scan", "Plan Rows": 20_000, "Actual Rows": 1, "Actual Loops": 1,
                "Plans": [{
                    "Node Type": "BitmapAnd", "Plan Rows": 20_000, "Actual Rows": 0, "Actual Loops": 1,
                    "Plans": [{
                        "Node Type": "Bitmap Index Scan", "Parent Relationship": "Member",
                        "Plan Rows": 20_000, "Actual Rows": 100, "Actual Loops": 1
                    }, {
                        "Node Type": "Bitmap Index Scan", "Parent Relationship": "Member",
                        "Plan Rows": 30_000, "Actual Rows": 28_000, "Actual Loops": 1
                    }]
                }]
            }]
        }));
        assert_eq!(findings, ["/0/Plan/Plans/0/Plans/0/Plans/0"]);
    }

    #[test]
    fn records_separate_nested_hash_nodes_at_their_own_locations() {
        let findings = review(json!({
            "Node Type": "Aggregate",
            "Actual Loops": 1,
            "HashAgg Batches": 12,
            "Disk Usage": 420,
            "Plans": [{
                "Node Type": "Hash",
                "Actual Loops": 1,
                "Hash Batches": 4,
            }]
        }));
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "postgres.plan.hash_batches");
        assert_eq!(findings[1].id, "postgres.plan.hash_batches");
        assert_ne!(findings[0].line, findings[1].line);
        assert_eq!(findings[1].labels[0].1, "/0/Plan/Plans/0");
    }

    #[test]
    fn reports_partial_hash_aggregate_spills_with_one_workers_measurement() {
        let findings = review(json!({
            "Node Type": "Aggregate", "Partial Mode": "Partial", "Actual Loops": 3,
            "HashAgg Batches": 1, "Disk Usage": 0,
            "Workers": [
                {"Worker Number": 0, "HashAgg Batches": 5, "Disk Usage": 1_200},
                {"Worker Number": 1, "HashAgg Batches": 3, "Disk Usage": 1_900}
            ]
        }));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].id, "postgres.plan.hash_batches");
        assert_eq!(findings[0].labels[0].1, "/0/Plan");
        assert_eq!(
            findings[0].message.as_deref(),
            Some("A hash operation ran in 5 batches for one worker. Disk usage was 1200 KiB.")
        );
    }

    #[test]
    fn malformed_artifacts_report_a_generic_error() {
        for bytes in [
            b"{}".as_slice(),
            b"[{\"Plan\":{\"Node Type\":1}}]",
            b"secret",
        ] {
            let findings = scan(Path::new("x.pg-plan.json"), bytes);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].id, "postgres.plan.invalid_artifact");
            assert!(!serde_json::to_string(&findings).unwrap().contains("secret"));
        }
    }
}
