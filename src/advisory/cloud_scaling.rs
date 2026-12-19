//! Review observed EC2 Auto Scaling capacity limits.

use super::{Finding, ObservedResource, SECONDS_PER_DAY, Series};
use serde::Deserialize;

const MIN_CAPACITY: &str = "cloud.aws.asg_min_capacity_review";
const MAX_CAPACITY: &str = "cloud.aws.asg_max_capacity_review";
const GROUP_PERIOD_SECONDS: usize = 60;
const LOW_CPU_PERCENT: f64 = 20.0;
const HIGH_CPU_PERCENT: f64 = 80.0;
const MIN_PRESSURE_MINUTES: usize = 60;

#[derive(Deserialize)]
pub(super) struct AutoscalingGroup {
    #[serde(flatten)]
    pub(super) resource: ObservedResource,
    homogeneous_instance_capacity: Option<bool>,
    cpu_in_service_only: Option<bool>,
    min_size: Option<u32>,
    max_size: Option<u32>,
    monitoring_period_seconds: Option<usize>,
    metrics: Option<GroupMetrics>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GroupMetrics {
    group_min_size: Series,
    group_max_size: Series,
    group_desired_capacity: Series,
    group_in_service_instances: Series,
    cpu_average_percent: Series,
    cpu_max_percent: Series,
    cpu_sample_count: Series,
}

impl AutoscalingGroup {
    pub(super) fn valid(&self, days: usize) -> bool {
        if !valid_name(&self.resource.id)
            || !matches!(self.monitoring_period_seconds, None | Some(60 | 300))
            || matches!((self.min_size, self.max_size), (Some(min), Some(max)) if min > max)
        {
            return false;
        }
        self.metrics.as_ref().is_none_or(|metrics| {
            let group_buckets = days * (SECONDS_PER_DAY / GROUP_PERIOD_SECONDS);
            let cpu_buckets = self
                .monitoring_period_seconds
                .map(|period| days * (SECONDS_PER_DAY / period));
            [
                &metrics.group_min_size,
                &metrics.group_max_size,
                &metrics.group_desired_capacity,
                &metrics.group_in_service_instances,
            ]
            .into_iter()
            .all(|series| series.valid(Some(group_buckets), whole_count))
                && metrics.cpu_sample_count.valid(cpu_buckets, whole_count)
                && [&metrics.cpu_average_percent, &metrics.cpu_max_percent]
                    .into_iter()
                    .all(|series| series.valid(cpu_buckets, |value| (0.0..=100.0).contains(&value)))
        })
    }

    pub(super) fn finding(&self, days: usize) -> Option<Finding> {
        if !self.resource.eligible()
            || self.homogeneous_instance_capacity != Some(true)
            || self.cpu_in_service_only != Some(true)
        {
            return None;
        }
        let (min, max) = (self.min_size?, self.max_size?);
        let period = self.monitoring_period_seconds?;
        let metrics = self.metrics.as_ref()?;
        let group_buckets = days * (SECONDS_PER_DAY / GROUP_PERIOD_SECONDS);
        let cpu_buckets = days * (SECONDS_PER_DAY / period);
        let minutes_per_bucket = period / GROUP_PERIOD_SECONDS;

        // Group capacity gauges use native one-minute samples, even when instance CPU
        // uses five-minute basic monitoring. Check every minute for matching bounds.
        if !metrics
            .group_min_size
            .complete(group_buckets)?
            .all(|value| value == f64::from(min))
            || !metrics
                .group_max_size
                .complete(group_buckets)?
                .all(|value| value == f64::from(max))
        {
            return None;
        }
        let mut sizes = metrics
            .group_desired_capacity
            .complete(group_buckets)?
            .zip(metrics.group_in_service_instances.complete(group_buckets)?);
        let cpu = metrics
            .cpu_average_percent
            .complete(cpu_buckets)?
            .zip(metrics.cpu_max_percent.complete(cpu_buckets)?)
            .zip(metrics.cpu_sample_count.complete(cpu_buckets)?);

        let mut pinned_low = min >= 2 && min < max;
        let mut peak_cpu = 0.0_f64;
        let mut pressure_minutes = 0;
        let mut longest_pressure_minutes = 0;
        for ((average, peak), samples) in cpu {
            if samples == 0.0 || average > peak + 1e-9 || average + 1e-9 < peak / samples {
                return None;
            }
            // At the native CPU cadence, each in-service member should contribute
            // one sample. A change in the serving count breaks a pressure interval.
            let (desired, in_service) = sizes.next()?;
            let mut stable_serving_count = true;
            let mut desired_matches_samples = desired == samples;
            for (desired, serving) in sizes.by_ref().take(minutes_per_bucket - 1) {
                stable_serving_count &= in_service == serving;
                desired_matches_samples &= desired == samples;
            }
            if stable_serving_count && in_service != samples {
                return None;
            }
            let at_capacity = stable_serving_count && desired_matches_samples;
            pinned_low &= at_capacity && samples == f64::from(min) && peak < LOW_CPU_PERCENT;
            peak_cpu = peak_cpu.max(peak);

            if at_capacity && samples == f64::from(max) && average >= HIGH_CPU_PERCENT {
                pressure_minutes += minutes_per_bucket;
                longest_pressure_minutes = longest_pressure_minutes.max(pressure_minutes);
            } else {
                pressure_minutes = 0;
            }
        }

        let id = &self.resource.id;
        if pinned_low {
            return Some(Finding {
                rule: MIN_CAPACITY,
                message: format!(
                    "EC2 Auto Scaling group {id:?} stayed at its configured minimum of {min} in-service instances across {days} fully observed UTC days. Peak CPU across the instances was {peak_cpu}%."
                ),
                review: "Check Availability Zone coverage, failover and deployment capacity, seasonal demand, memory, network and storage utilization, and scaling policies before lowering the minimum.",
            });
        }
        (longest_pressure_minutes >= MIN_PRESSURE_MINUTES).then(|| Finding {
            rule: MAX_CAPACITY,
            message: format!(
                "EC2 Auto Scaling group {id:?} ran at its configured maximum of {max} in-service instances with fleet-average CPU at or above {HIGH_CPU_PERCENT:.0}% for {longest_pressure_minutes} consecutive minutes during {days} observed UTC days."
            ),
            review: "Check service latency, load distribution, scaling policies, AWS quotas and capacity, and workload constraints before changing the maximum.",
        })
    }
}

fn whole_count(value: f64) -> bool {
    (0.0..=f64::from(u32::MAX)).contains(&value) && value.fract() == 0.0
}

fn valid_name(name: &str) -> bool {
    (1..=255).contains(&name.chars().count())
        && name.chars().all(|character| {
            matches!(character, '\t' | '\r' | '\n' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::cloud_utilization::MIN_DAYS;

    fn uniform(value: u32, buckets: usize) -> Series {
        Series(Some(vec![Some(f64::from(value)); buckets]))
    }

    fn fill(series: &mut Series, buckets: std::ops::Range<usize>, value: Option<f64>) {
        series.0.as_mut().unwrap()[buckets].fill(value);
    }

    fn group(min: u32, max: u32, period: usize, size: u32, cpu: u32) -> AutoscalingGroup {
        let minutes = MIN_DAYS * (SECONDS_PER_DAY / GROUP_PERIOD_SECONDS);
        let buckets = MIN_DAYS * (SECONDS_PER_DAY / period);
        AutoscalingGroup {
            resource: ObservedResource {
                id: "api-żywy".into(),
                representative: Some(true),
                configuration_stable: Some(true),
                metrics_complete: Some(true),
            },
            homogeneous_instance_capacity: Some(true),
            cpu_in_service_only: Some(true),
            min_size: Some(min),
            max_size: Some(max),
            monitoring_period_seconds: Some(period),
            metrics: Some(GroupMetrics {
                group_min_size: uniform(min, minutes),
                group_max_size: uniform(max, minutes),
                group_desired_capacity: uniform(size, minutes),
                group_in_service_instances: uniform(size, minutes),
                cpu_average_percent: uniform(cpu, buckets),
                cpu_max_percent: uniform(cpu, buckets),
                cpu_sample_count: uniform(size, buckets),
            }),
        }
    }

    fn rule(group: &AutoscalingGroup) -> Option<&'static str> {
        group.finding(MIN_DAYS).map(|finding| finding.rule)
    }

    #[test]
    fn floor_requires_low_peak_with_exact_participation() {
        let mut group = group(2, 4, 300, 2, 0);
        assert!(group.valid(MIN_DAYS));
        assert_eq!(rule(&group), Some(MIN_CAPACITY));

        {
            let metrics = group.metrics.as_mut().unwrap();
            fill(&mut metrics.cpu_average_percent, 4..5, Some(10.0));
            fill(&mut metrics.cpu_max_percent, 4..5, Some(20.0));
        }
        assert_eq!(rule(&group), None);

        for samples in [Some(1.0), Some(3.0), Some(0.0), None] {
            {
                let metrics = group.metrics.as_mut().unwrap();
                fill(&mut metrics.cpu_max_percent, 4..5, Some(10.0));
                fill(&mut metrics.cpu_sample_count, 4..5, samples);
            }
            assert_eq!(rule(&group), None);
        }
        fill(
            &mut group.metrics.as_mut().unwrap().cpu_sample_count,
            4..5,
            Some(2.0),
        );
        assert_eq!(rule(&group), Some(MIN_CAPACITY));
    }

    #[test]
    fn floor_requires_a_nontrivial_adjustable_minimum() {
        for (min, max) in [(0, 4), (1, 4), (2, 2)] {
            assert_eq!(rule(&group(min, max, 60, min, 0)), None);
        }
        assert_eq!(rule(&group(2, 4, 60, 2, 0)), Some(MIN_CAPACITY));
    }

    #[test]
    fn minute_capacity_evidence_cannot_be_averaged_into_a_matching_bucket() {
        for field in ["min", "max", "desired", "in-service"] {
            let mut group = group(2, 4, 300, 2, 5);
            let metrics = group.metrics.as_mut().unwrap();
            let series = match field {
                "min" => &mut metrics.group_min_size,
                "max" => &mut metrics.group_max_size,
                "desired" => &mut metrics.group_desired_capacity,
                _ => &mut metrics.group_in_service_instances,
            };
            let value = if field == "max" { 4.0 } else { 2.0 };
            fill(series, 1..2, Some(value - 1.0));
            fill(series, 2..3, Some(value + 1.0));
            assert!(group.valid(MIN_DAYS));
            assert_eq!(rule(&group), None, "{field}");
        }
    }

    #[test]
    fn needs_explicit_evidence_for_configuration_and_participation() {
        for flag in [None, Some(false)] {
            for field in 0..5 {
                let mut group = group(2, 4, 60, 2, 5);
                *match field {
                    0 => &mut group.resource.representative,
                    1 => &mut group.resource.configuration_stable,
                    2 => &mut group.resource.metrics_complete,
                    3 => &mut group.homogeneous_instance_capacity,
                    _ => &mut group.cpu_in_service_only,
                } = flag;
                assert_eq!(rule(&group), None, "flag {field}");
            }
        }
    }

    #[test]
    fn ceiling_uses_sustained_fleet_average_and_requires_real_serving_capacity() {
        for period in [60, 300] {
            let mut group = group(0, 4, period, 4, 75);
            let hour = 3600 / period;
            {
                let metrics = group.metrics.as_mut().unwrap();
                fill(&mut metrics.cpu_average_percent, 1..hour, Some(80.0));
                fill(&mut metrics.cpu_max_percent, 1..hour + 1, Some(98.0));
            }
            assert_eq!(rule(&group), None);

            fill(
                &mut group.metrics.as_mut().unwrap().cpu_average_percent,
                hour..hour + 1,
                Some(80.0),
            );
            let finding = group.finding(MIN_DAYS).unwrap();
            assert_eq!(finding.rule, MAX_CAPACITY);
            assert!(finding.message.contains("60 consecutive minutes"));

            let minute = period / GROUP_PERIOD_SECONDS;
            fill(
                &mut group.metrics.as_mut().unwrap().group_in_service_instances,
                minute..minute + 1,
                Some(3.0),
            );
            assert_eq!(rule(&group), None);
        }
        assert_eq!(rule(&group(0, 0, 60, 0, 95)), None);
        assert_eq!(rule(&group(2, 2, 60, 2, 95)), Some(MAX_CAPACITY));
        assert_eq!(rule(&group(2, 5, 60, 2, 95)), None);
    }

    #[test]
    fn missing_or_inconsistent_data_cannot_supply_a_pressure_interval() {
        let mut group = group(2, 5, 300, 5, 90);
        let metrics = group.metrics.as_mut().unwrap();
        fill(&mut metrics.cpu_average_percent, 100..101, Some(95.0));
        assert_eq!(rule(&group), None);

        let metrics = group.metrics.as_mut().unwrap();
        fill(&mut metrics.cpu_average_percent, 100..101, Some(90.0));
        fill(&mut metrics.group_in_service_instances, 100..101, None);
        assert_eq!(rule(&group), None);
    }

    #[test]
    fn contradicting_sample_counts_disqualify_an_otherwise_complete_capture() {
        let mut group = group(2, 5, 300, 5, 75);
        let metrics = group.metrics.as_mut().unwrap();
        fill(&mut metrics.cpu_average_percent, 0..12, Some(90.0));
        fill(&mut metrics.cpu_max_percent, 0..12, Some(90.0));
        assert_eq!(rule(&group), Some(MAX_CAPACITY));

        for samples in [0.0, 4.0, 6.0] {
            let metrics = group.metrics.as_mut().unwrap();
            fill(&mut metrics.cpu_sample_count, 12..13, Some(samples));
            assert_eq!(rule(&group), None, "{samples} samples for 5 members");
        }

        let metrics = group.metrics.as_mut().unwrap();
        fill(&mut metrics.cpu_sample_count, 12..13, Some(4.0));
        fill(&mut metrics.group_in_service_instances, 60..61, Some(4.0));
        assert_eq!(rule(&group), Some(MAX_CAPACITY));
    }

    #[test]
    fn rejects_malformed_constants_and_metric_values() {
        let mut group = group(2, 4, 300, 2, 5);
        group.min_size = Some(5);
        assert!(!group.valid(MIN_DAYS));
        group.min_size = Some(2);
        group.monitoring_period_seconds = Some(120);
        assert!(!group.valid(MIN_DAYS));
        group.monitoring_period_seconds = Some(300);
        for value in [-1.0, 1.5, f64::from(u32::MAX) + 1.0] {
            fill(
                &mut group.metrics.as_mut().unwrap().cpu_sample_count,
                1..2,
                Some(value),
            );
            assert!(!group.valid(MIN_DAYS));
        }
        assert!(valid_name("api\t\n😀"));
        assert!(!valid_name(""));
        assert!(!valid_name("api\0"));
        assert!(!valid_name(&"λ".repeat(256)));
    }
}
