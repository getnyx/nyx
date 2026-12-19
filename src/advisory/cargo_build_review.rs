//! Paired cold-build wall times from a single controlled Cargo comparison.

use super::{Confidence, Diag, diagnostic, json_location::starts_with_object};
use serde::{Deserialize, Deserializer, de};
use serde_json::value::RawValue;
use std::collections::HashSet;
use std::path::Path;

const INVALID: &str = "perf.cargo.build_review.invalid_artifact";
const REGRESSION: &str = "perf.cargo.build_review.wall_time_regression";
const MIN_PAIRS: usize = 4;
const MAX_PAIRS: usize = 50;
const MIN_SLOWDOWN_PERCENT: f64 = 10.0;
const MIN_SLOWDOWN_MS: f64 = 250.0;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema_version: u32,
    #[serde(deserialize_with = "deserialize_object")]
    workload: Workload,
    #[serde(deserialize_with = "deserialize_objects")]
    pairs: Vec<Pair>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    cargo: String,
    rustc: String,
    host: String,
    target: String,
    profile: String,
    jobs: u32,
    packages: Vec<String>,
    all_targets: bool,
    default_features: bool,
    all_features: bool,
    features: Vec<String>,
    cache: Cache,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cache {
    ColdCargo,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Order {
    BaselineFirst,
    ProposedFirst,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    order: Order,
    baseline_ms: u64,
    proposed_ms: u64,
}

fn parse_object<'de, T, E>(raw: &'de RawValue) -> Result<T, E>
where
    T: Deserialize<'de>,
    E: de::Error,
{
    if !raw.get().starts_with('{') {
        return Err(E::custom("expected a JSON object"));
    }
    serde_json::from_str(raw.get()).map_err(E::custom)
}

fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    parse_object(<&RawValue>::deserialize(deserializer)?)
}

fn deserialize_objects<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Vec::<&RawValue>::deserialize(deserializer)?
        .into_iter()
        .map(parse_object)
        .collect()
}

impl Workload {
    fn valid(&self) -> bool {
        let Cache::ColdCargo = self.cache;
        [
            &self.cargo,
            &self.rustc,
            &self.host,
            &self.target,
            &self.profile,
        ]
        .into_iter()
        .all(|field| valid_token(field))
            && self.jobs > 0
            && !(self.all_features && (!self.default_features || !self.features.is_empty()))
            && valid_selection(&self.packages)
            && valid_selection(&self.features)
    }

    fn labels(&self, finding: &mut Diag) {
        let scope = if self.packages.is_empty() {
            "workspace".into()
        } else {
            self.packages.join(", ")
        };
        let targets = if self.all_targets {
            "all targets"
        } else {
            "default targets"
        };
        let features = if self.all_features {
            "all features".into()
        } else if self.features.is_empty() && self.default_features {
            "default features".into()
        } else {
            let defaults = if self.default_features {
                "defaults enabled"
            } else {
                "defaults disabled"
            };
            if self.features.is_empty() {
                defaults.into()
            } else {
                format!("{} ({defaults})", self.features.join(", "))
            }
        };
        finding.labels.push((
            "Workload".into(),
            format!(
                "{scope}, {targets}, {features}, profile {}, target {}, {} jobs",
                self.profile, self.target, self.jobs
            ),
        ));
        finding.labels.push((
            "Toolchain".into(),
            format!(
                "Cargo {}, rustc {}, host {}",
                self.cargo, self.rustc, self.host
            ),
        ));
    }
}

impl Pair {
    fn valid(&self) -> bool {
        let max_ms = 7 * 24 * 60 * 60 * 1_000;
        (1..=max_ms).contains(&self.baseline_ms) && (1..=max_ms).contains(&self.proposed_ms)
    }

    fn change_ms(&self) -> f64 {
        self.proposed_ms as f64 - self.baseline_ms as f64
    }

    fn change_percent(&self) -> f64 {
        100.0 * self.change_ms() / self.baseline_ms as f64
    }

    fn supports_slowdown(&self) -> bool {
        self.change_ms() >= MIN_SLOWDOWN_MS && self.change_percent() >= MIN_SLOWDOWN_PERCENT
    }
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('-')
        && !value.contains(['\\', ':'])
        && !value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
}

fn valid_selection(values: &[String]) -> bool {
    values.len() <= 128
        && values.iter().all(|value| valid_token(value))
        && values.iter().collect::<HashSet<_>>().len() == values.len()
}

fn median(values: impl Iterator<Item = f64>) -> f64 {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        f64::midpoint(values[middle - 1], values[middle])
    } else {
        values[middle]
    }
}

impl Review {
    fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != 1 {
            return Err("Cargo build review requires schema version 1.");
        }
        if !self.workload.valid() {
            return Err("Cargo build review has an invalid workload or feature selection.");
        }
        if !(MIN_PAIRS..=MAX_PAIRS).contains(&self.pairs.len())
            || self.pairs.iter().any(|pair| !pair.valid())
        {
            return Err(
                "Cargo build review requires 4 to 50 pairs with positive elapsed times in milliseconds.",
            );
        }
        if self
            .pairs
            .windows(2)
            .any(|pair| pair[0].order == pair[1].order)
        {
            return Err(
                "Cargo build review requires alternating the revision built first in each pair.",
            );
        }
        Ok(())
    }

    fn regression(&self, path: &Path) -> Option<Diag> {
        let supporting = self
            .pairs
            .iter()
            .filter(|pair| pair.supports_slowdown())
            .count();
        if supporting * 4 < self.pairs.len() * 3 {
            return None;
        }
        for order in [Order::BaselineFirst, Order::ProposedFirst] {
            let pairs = self.pairs.iter().filter(|pair| pair.order == order);
            if median(pairs.clone().map(Pair::change_ms)) < MIN_SLOWDOWN_MS
                || median(pairs.map(Pair::change_percent)) < MIN_SLOWDOWN_PERCENT
            {
                return None;
            }
        }
        let increase_ms = median(self.pairs.iter().map(Pair::change_ms));
        let increase_percent = median(self.pairs.iter().map(Pair::change_percent));
        let mut finding = diagnostic(
            path,
            1,
            1,
            REGRESSION,
            Confidence::High,
            format!(
                "The proposed cold Cargo build added {:.2} s ({increase_percent:.1}%) at the median across {} paired builds. {supporting} pairs showed at least 10% and 250 ms of slowdown.",
                increase_ms / 1_000.0,
                self.pairs.len(),
            ),
        );
        let seconds = |duration: u64| duration as f64 / 1_000.0;
        let baseline = median(self.pairs.iter().map(|pair| seconds(pair.baseline_ms)));
        let proposed = median(self.pairs.iter().map(|pair| seconds(pair.proposed_ms)));
        finding.labels.push((
            "Median elapsed time".into(),
            format!("{baseline:.2} s baseline, {proposed:.2} s proposed"),
        ));
        self.workload.labels(&mut finding);
        Some(finding)
    }
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let expected = "Expected a Cargo build review object with a workload and paired timings.";
    if !starts_with_object(bytes) {
        return invalid(path, expected);
    }
    let review: Review = match serde_json::from_slice(bytes) {
        Ok(review) => review,
        Err(_) => return invalid(path, expected),
    };
    if let Err(reason) = review.validate() {
        return invalid(path, reason);
    }
    review.regression(path).into_iter().collect()
}

fn invalid(path: &Path, reason: &str) -> Vec<Diag> {
    vec![diagnostic(path, 1, 1, INVALID, Confidence::High, reason)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn review(baseline: &[u64], proposed: &[u64]) -> Value {
        let pairs: Vec<_> = baseline.iter().zip(proposed).enumerate().map(|(index, (base, candidate))| {
            json!({
                "order": if index.is_multiple_of(2) { "baseline_first" } else { "proposed_first" },
                "baseline_ms": base, "proposed_ms": candidate,
            })
        }).collect();
        json!({
            "schema_version": 1,
            "workload": {
                "cargo": "1.97.1", "rustc": "1.97.1", "host": "aarch64-apple-darwin", "target": "aarch64-apple-darwin",
                "profile": "release", "jobs": 4, "packages": ["web"], "all_targets": false,
                "default_features": false, "all_features": false, "features": ["web/server"], "cache": "cold_cargo",
            },
            "pairs": pairs,
        })
    }

    fn findings(review: &Value) -> Vec<Diag> {
        scan(
            Path::new("build.cargo-build-review.json"),
            &serde_json::to_vec(review).unwrap(),
        )
    }

    #[test]
    fn reports_repeated_paired_wall_time_and_workload() {
        let review = review(
            &[5_000, 5_900, 5_100, 5_800, 5_200, 5_700],
            &[6_000, 7_080, 6_120, 6_960, 6_240, 6_840],
        );
        let findings = findings(&review);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, REGRESSION);
        assert!(
            findings[0]
                .message
                .as_deref()
                .unwrap()
                .contains("1.09 s (20.0%)")
        );
        assert!(
            findings[0]
                .labels
                .iter()
                .any(|(name, value)| name == "Workload" && value.contains("web/server"))
        );
    }

    #[test]
    fn requires_effect_in_both_orders_and_a_majority_of_pairs() {
        let baseline = [5_000; 6];
        for plausible_noise in [
            [6_500, 5_100, 6_500, 5_100, 6_500, 5_100],
            [6_500, 6_500, 6_500, 6_500, 4_500, 4_500],
            [9_000, 5_005, 5_035, 5_035, 5_035, 5_035],
            [3_300, 3_100, 3_500, 3_100, 3_000, 3_500],
        ] {
            assert!(findings(&review(&baseline, &plausible_noise)).is_empty());
        }
    }

    #[test]
    fn requires_both_absolute_and_relative_cost() {
        assert!(findings(&review(&[100; 4], &[200; 4])).is_empty());
        assert!(findings(&review(&[10_000; 4], &[10_900; 4])).is_empty());
        assert_eq!(
            findings(&review(&[2_500; 4], &[2_750; 4]))[0].id,
            REGRESSION
        );
    }

    #[test]
    fn rejects_incomparable_or_incomplete_artifacts_without_input_details() {
        let sample = review(&[250; 4], &[920; 4]);
        for (pointer, value) in [
            ("/schema_version", json!(2)),
            ("/workload/cache", json!("unknown")),
            ("/workload/rustc", json!("/private/compiler:path")),
            ("/workload/jobs", json!(0)),
            ("/workload/features", json!(["server", "server"])),
            ("/pairs/1/order", json!("baseline_first")),
            ("/pairs/0/baseline_ms", json!(0)),
            ("/pairs/0/proposed_ms", json!(-1)),
            ("/pairs", json!([])),
        ] {
            let mut changed = sample.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            let item = findings(&changed);
            assert_eq!(item.len(), 1);
            assert_eq!(item[0].id, INVALID);
            assert!(!item[0].message.as_deref().unwrap().contains("private"));
        }
    }

    #[test]
    fn rejects_positional_build_review_artifacts() {
        let sample = review(&[250; 4], &[920; 4]);
        let tuple = json!([1, sample["workload"], sample["pairs"]]);
        assert_eq!(findings(&tuple)[0].id, INVALID);
    }

    #[test]
    fn rejects_positional_workloads_and_pairs_inside_review_objects() {
        let sample = review(&[250; 4], &[920; 4]);
        assert_eq!(findings(&sample)[0].id, REGRESSION);

        let workload_fields = [
            "cargo",
            "rustc",
            "host",
            "target",
            "profile",
            "jobs",
            "packages",
            "all_targets",
            "default_features",
            "all_features",
            "features",
            "cache",
        ];
        let mut tuple_workload = sample.clone();
        tuple_workload["workload"] = Value::Array(
            workload_fields
                .iter()
                .map(|field| sample["workload"][*field].clone())
                .collect(),
        );
        assert_eq!(findings(&tuple_workload)[0].id, INVALID);

        let mut mixed_pairs = sample;
        let pair = &mixed_pairs["pairs"][0];
        mixed_pairs["pairs"][0] = json!([pair["order"], pair["baseline_ms"], pair["proposed_ms"]]);
        assert_eq!(findings(&mixed_pairs)[0].id, INVALID);
    }
}
