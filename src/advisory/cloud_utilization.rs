//! Review AWS resource utilization from exported CloudWatch observations.

#[path = "cloud_scaling.rs"]
mod cloud_scaling;

use super::{diagnostic, json_location::JsonLocations};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::HashSet;
use std::path::Path;

const INVALID: &str = "cloud.aws.invalid_artifact";
const EC2_IDLE: &str = "cloud.aws.ec2_idle_candidate";
const GP3_HEADROOM: &str = "cloud.aws.ebs_gp3_iops_headroom";
const SECONDS_PER_DAY: usize = 86_400;
const MIN_DAYS: usize = 14;
const EC2_CPU_LIMIT_PERCENT: f64 = 5.0;
const EC2_NETWORK_LIMIT_BYTES_PER_DAY: f64 = 5_000_000.0;
const EBS_PERIOD_SECONDS: usize = 60;
const GP3_BASELINE_IOPS: u32 = 3_000;

#[derive(Deserialize)]
struct Artifact<'a> {
    version: u32,
    account_id: String,
    region: String,
    observation: Observation,
    #[serde(borrow)]
    resources: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct Observation {
    started_at: Timestamp,
    ended_at: Timestamp,
}

impl Observation {
    fn days(&self) -> Option<usize> {
        let day = SECONDS_PER_DAY as i64;
        let start = self.started_at.as_second();
        let end = self.ended_at.as_second();
        if end <= start
            || start % day != 0
            || end % day != 0
            || self.started_at.subsec_nanosecond() != 0
            || self.ended_at.subsec_nanosecond() != 0
        {
            return None;
        }
        let days = usize::try_from((end - start) / day).ok()?;
        days.checked_mul(SECONDS_PER_DAY / EBS_PERIOD_SECONDS)?;
        Some(days)
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Resource {
    Ec2Instance(Instance),
    EbsVolume(Volume),
    AutoscalingGroup(cloud_scaling::AutoscalingGroup),
}

#[derive(Deserialize)]
struct ObservedResource {
    id: String,
    representative: Option<bool>,
    configuration_stable: Option<bool>,
    metrics_complete: Option<bool>,
}

impl ObservedResource {
    fn eligible(&self) -> bool {
        self.representative == Some(true)
            && self.configuration_stable == Some(true)
            && self.metrics_complete == Some(true)
    }
}

#[derive(Deserialize)]
struct Instance {
    #[serde(flatten)]
    resource: ObservedResource,
    instance_type: Option<String>,
    continuously_running: Option<bool>,
    standalone: Option<bool>,
    accelerator_free: Option<bool>,
    monitoring_period_seconds: Option<usize>,
    metrics: Option<InstanceMetrics>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct InstanceMetrics {
    cpu_max_percent: Series,
    network_in_sum_bytes: Series,
    network_out_sum_bytes: Series,
}

#[derive(Deserialize)]
struct Volume {
    #[serde(flatten)]
    resource: ObservedResource,
    volume_type: Option<String>,
    provisioned_iops: Option<u32>,
    continuously_attached: Option<bool>,
    attached_instance_id: Option<String>,
    metrics: Option<VolumeMetrics>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct VolumeMetrics {
    iops_average_max: Series,
    volume_iops_exceeded_max: Series,
    volume_throughput_exceeded_max: Series,
    instance_iops_exceeded_max: Series,
    instance_throughput_exceeded_max: Series,
}

#[derive(Default, Deserialize)]
#[serde(transparent)]
struct Series(Option<Vec<Option<f64>>>);

impl Series {
    fn valid(&self, expected: Option<usize>, value_is_valid: impl Fn(f64) -> bool) -> bool {
        self.0.as_ref().is_none_or(|values| {
            expected.is_none_or(|count| values.len() <= count)
                && values.iter().flatten().copied().all(value_is_valid)
        })
    }

    fn complete(&self, expected: usize) -> Option<impl Iterator<Item = f64> + '_> {
        let values = self.0.as_deref()?;
        (values.len() == expected && values.iter().all(Option::is_some))
            .then(|| values.iter().copied().flatten())
    }
}

pub(super) fn valid_resource_id(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix).is_some_and(|suffix| {
        matches!(suffix.len(), 8 | 17)
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

pub(super) fn valid_region(region: &str) -> bool {
    let Some((name, number)) = region.rsplit_once('-') else {
        return false;
    };
    !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && name.contains('-')
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn valid_instance_type(kind: &str) -> bool {
    let Some((family, size)) = kind.split_once('.') else {
        return false;
    };
    !family.is_empty()
        && !size.is_empty()
        && family
            .bytes()
            .chain(size.bytes())
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn nonnegative(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

fn whole_bytes(value: f64) -> bool {
    nonnegative(value) && value.fract() == 0.0
}

impl Instance {
    fn valid(&self, days: usize) -> bool {
        if !valid_resource_id(&self.resource.id, "i-")
            || !self
                .instance_type
                .as_deref()
                .is_none_or(valid_instance_type)
            || !matches!(self.monitoring_period_seconds, None | Some(60 | 300))
        {
            return false;
        }
        let expected = self
            .monitoring_period_seconds
            .map(|period| days * (SECONDS_PER_DAY / period));
        self.metrics.as_ref().is_none_or(|metrics| {
            metrics
                .cpu_max_percent
                .valid(expected, |value| (0.0..=100.0).contains(&value))
                && metrics.network_in_sum_bytes.valid(expected, whole_bytes)
                && metrics.network_out_sum_bytes.valid(expected, whole_bytes)
        })
    }

    fn finding(&self, days: usize) -> Option<Finding> {
        if !self.resource.eligible()
            || self.continuously_running != Some(true)
            || self.standalone != Some(true)
            || self.accelerator_free != Some(true)
        {
            return None;
        }
        let instance_type = self.instance_type.as_deref()?;
        let per_day = SECONDS_PER_DAY / self.monitoring_period_seconds?;
        let expected = days * per_day;
        let metrics = self.metrics.as_ref()?;
        let peak_cpu = maximum(metrics.cpu_max_percent.complete(expected)?);
        let inbound = metrics.network_in_sum_bytes.complete(expected)?;
        let outbound = metrics.network_out_sum_bytes.complete(expected)?;
        let mut network = inbound
            .zip(outbound)
            .map(|(received, sent)| received + sent);
        let peak_daily_bytes = maximum((0..days).map(|_| network.by_ref().take(per_day).sum()));
        if peak_cpu >= EC2_CPU_LIMIT_PERCENT || peak_daily_bytes >= EC2_NETWORK_LIMIT_BYTES_PER_DAY
        {
            return None;
        }
        let id = &self.resource.id;
        Some(Finding {
            rule: EC2_IDLE,
            message: format!(
                "EC2 instance {id} ({instance_type}) peaked at {peak_cpu}% CPU and {peak_daily_bytes:.0} total network bytes on its busiest UTC day across {days} fully observed days."
            ),
            review: "Check the instance's purpose, memory and storage activity, and rare or standby workloads with its owner before changing capacity.",
        })
    }
}

impl VolumeMetrics {
    fn exceeded_checks(&self) -> [&Series; 4] {
        [
            &self.volume_iops_exceeded_max,
            &self.volume_throughput_exceeded_max,
            &self.instance_iops_exceeded_max,
            &self.instance_throughput_exceeded_max,
        ]
    }
}

impl Volume {
    fn valid(&self, days: usize) -> bool {
        if !valid_resource_id(&self.resource.id, "vol-")
            || !self
                .attached_instance_id
                .as_deref()
                .is_none_or(|id| valid_resource_id(id, "i-"))
            || (self.volume_type.as_deref() == Some("gp3")
                && self
                    .provisioned_iops
                    .is_some_and(|iops| iops < GP3_BASELINE_IOPS))
        {
            return false;
        }
        let expected = Some(days * (SECONDS_PER_DAY / EBS_PERIOD_SECONDS));
        self.metrics.as_ref().is_none_or(|metrics| {
            metrics.iops_average_max.valid(expected, nonnegative)
                && metrics
                    .exceeded_checks()
                    .into_iter()
                    .all(|series| series.valid(expected, |value| value == 0.0 || value == 1.0))
        })
    }

    fn finding(&self, days: usize) -> Option<Finding> {
        if !self.resource.eligible()
            || self.continuously_attached != Some(true)
            || self.volume_type.as_deref() != Some("gp3")
        {
            return None;
        }
        let provisioned = self
            .provisioned_iops
            .filter(|&iops| iops > GP3_BASELINE_IOPS)?;
        let instance = self.attached_instance_id.as_deref()?;
        let metrics = self.metrics.as_ref()?;
        let expected = days * (SECONDS_PER_DAY / EBS_PERIOD_SECONDS);
        let peak_iops = maximum(metrics.iops_average_max.complete(expected)?);
        if peak_iops > f64::from(GP3_BASELINE_IOPS) || 2.0 * peak_iops > f64::from(provisioned) {
            return None;
        }
        for series in metrics.exceeded_checks() {
            if series.complete(expected)?.any(|value| value != 0.0) {
                return None;
            }
        }
        let id = &self.resource.id;
        Some(Finding {
            rule: GP3_HEADROOM,
            message: format!(
                "EBS gp3 volume {id} on {instance} provisioned {provisioned} IOPS. The highest one-minute average was {peak_iops:.1} IOPS across {days} fully observed days. The volume and instance IOPS and throughput exceeded checks stayed at zero."
            ),
            review: "Compare shorter I/O bursts, throughput and latency requirements, instance limits, and expected demand before adjusting provisioned IOPS.",
        })
    }
}

fn maximum(values: impl Iterator<Item = f64>) -> f64 {
    values.fold(0.0, f64::max)
}

struct Finding {
    rule: &'static str,
    message: String,
    review: &'static str,
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let invalid = |line, col, message| {
        vec![diagnostic(
            path,
            line,
            col,
            INVALID,
            Confidence::High,
            message,
        )]
    };
    let Ok(artifact) = serde_json::from_slice::<Artifact<'_>>(bytes) else {
        return invalid(1, 1, "Expected an AWS utilization artifact in JSON format.");
    };
    if artifact.version != 1 {
        return invalid(1, 1, "Unsupported AWS utilization artifact version.");
    }
    if artifact.account_id.len() != 12
        || !artifact
            .account_id
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        || !valid_region(&artifact.region)
    {
        return invalid(
            1,
            1,
            "Expected a 12-digit AWS account ID and an AWS region.",
        );
    }
    let Some(days) = artifact.observation.days() else {
        return invalid(
            1,
            1,
            "Expected ordered AWS observation boundaries at midnight UTC.",
        );
    };
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    let mut locations = None;
    for (ordinal, raw) in artifact.resources.iter().enumerate() {
        let mut position = || {
            locations
                .get_or_insert_with(|| JsonLocations::new(bytes))
                .position(raw.get())
        };
        let Ok(resource) = serde_json::from_str::<Resource>(raw.get()) else {
            let (line, col) = position();
            return invalid(
                line,
                col,
                "Expected an EC2 instance, EBS volume, or EC2 Auto Scaling group observation.",
            );
        };
        let (id, valid, group_name) = match &resource {
            Resource::Ec2Instance(instance) => (&instance.resource.id, instance.valid(days), false),
            Resource::EbsVolume(volume) => (&volume.resource.id, volume.valid(days), false),
            Resource::AutoscalingGroup(group) => (&group.resource.id, group.valid(days), true),
        };
        if !valid || !seen.insert((group_name, id.clone())) {
            let (line, col) = position();
            return invalid(
                line,
                col,
                "An AWS resource record has an invalid or duplicate identity, configuration, or metric value or length.",
            );
        }
        if days < MIN_DAYS {
            continue;
        }
        let finding = match &resource {
            Resource::Ec2Instance(instance) => instance.finding(days),
            Resource::EbsVolume(volume) => volume.finding(days),
            Resource::AutoscalingGroup(group) => group.finding(days),
        };
        if let Some(finding) = finding {
            let (line, col) = position();
            let mut diag = diagnostic(
                path,
                line,
                col,
                finding.rule,
                Confidence::Medium,
                finding.message,
            );
            diag.labels.extend([
                ("AWS account".into(), artifact.account_id.clone()),
                ("AWS region".into(), artifact.region.clone()),
                (
                    "Resource ID".into(),
                    if group_name {
                        id.escape_debug().to_string()
                    } else {
                        id.clone()
                    },
                ),
                ("JSON pointer".into(), format!("/resources/{ordinal}")),
                (
                    "Observed interval".into(),
                    format!(
                        "[{}, {})",
                        artifact.observation.started_at, artifact.observation.ended_at
                    ),
                ),
                ("Review".into(), finding.review.into()),
            ]);
            findings.push(diag);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const INSTANCE: &str = "i-0123456789abcdef0";
    const VOLUME: &str = "vol-0123456789abcdef0";
    const LIMIT_METRICS: [&str; 4] = [
        "volume_iops_exceeded_max",
        "volume_throughput_exceeded_max",
        "instance_iops_exceeded_max",
        "instance_throughput_exceeded_max",
    ];

    fn artifact(resources: Vec<Value>) -> Value {
        json!({
            "version": 1,
            "account_id": "123456789012",
            "region": "us-east-1",
            "observation": {
                "started_at": "2026-01-01T00:00:00Z",
                "ended_at": "2026-01-15T00:00:00Z"
            },
            "resources": resources,
        })
    }

    fn instance(period: usize, days: usize) -> Value {
        let buckets = days * (SECONDS_PER_DAY / period);
        json!({
            "kind": "ec2_instance",
            "id": INSTANCE,
            "representative": true,
            "configuration_stable": true,
            "metrics_complete": true,
            "instance_type": "m7i.large",
            "continuously_running": true,
            "standalone": true,
            "accelerator_free": true,
            "monitoring_period_seconds": period,
            "metrics": {
                "cpu_max_percent": vec![1.25; buckets],
                "network_in_sum_bytes": vec![150; buckets],
                "network_out_sum_bytes": vec![175; buckets],
            }
        })
    }

    fn volume() -> Value {
        let buckets = MIN_DAYS * (SECONDS_PER_DAY / EBS_PERIOD_SECONDS);
        json!({
            "kind": "ebs_volume",
            "id": VOLUME,
            "representative": true,
            "configuration_stable": true,
            "metrics_complete": true,
            "volume_type": "gp3",
            "provisioned_iops": 5500,
            "continuously_attached": true,
            "attached_instance_id": INSTANCE,
            "metrics": {
                "iops_average_max": vec![900.5; buckets],
                "volume_iops_exceeded_max": vec![0; buckets],
                "volume_throughput_exceeded_max": vec![0; buckets],
                "instance_iops_exceeded_max": vec![0; buckets],
                "instance_throughput_exceeded_max": vec![0; buckets],
            }
        })
    }

    fn findings(artifact: &Value) -> Vec<Diag> {
        scan(
            Path::new("capture.aws-utilization.json"),
            &serde_json::to_vec(artifact).unwrap(),
        )
    }

    #[test]
    fn reports_both_resources_at_their_json_records() {
        let data = artifact(vec![instance(300, MIN_DAYS), volume()]);
        let serialized = serde_json::to_string_pretty(&data).unwrap();
        let findings = scan(
            Path::new("capture.aws-utilization.json"),
            serialized.as_bytes(),
        );
        assert_eq!(findings.len(), 2);
        for (index, (finding, rule)) in findings.iter().zip([EC2_IDLE, GP3_HEADROOM]).enumerate() {
            assert_eq!(finding.id, rule);
            assert!(finding.line > 1);
            let source = serialized.lines().nth(finding.line - 1).unwrap();
            assert_eq!(source.as_bytes()[finding.col - 1], b'{');
            assert!(
                finding
                    .labels
                    .contains(&("JSON pointer".into(), format!("/resources/{index}")))
            );
        }
        let message = findings[0].message.as_deref().unwrap();
        assert!(message.contains("1.25% CPU"));
        assert!(message.contains("93600 total network bytes"));
        assert!(
            findings[1]
                .message
                .as_deref()
                .unwrap()
                .contains("900.5 IOPS")
        );
    }

    #[test]
    fn ec2_requires_low_peak_cpu_and_bidirectional_network_on_every_day() {
        let mut resource = instance(300, MIN_DAYS);
        let busy_sample = 8 * (SECONDS_PER_DAY / 300) + 1;
        resource["metrics"]["cpu_max_percent"][busy_sample] = json!(5);
        assert!(findings(&artifact(vec![resource.clone()])).is_empty());

        resource["metrics"]["cpu_max_percent"][busy_sample] = json!(0.0);
        resource["metrics"]["network_in_sum_bytes"][busy_sample] = json!(2_500_000);
        resource["metrics"]["network_out_sum_bytes"][busy_sample + 1] = json!(2_500_000);
        assert!(findings(&artifact(vec![resource])).is_empty());
    }

    #[test]
    fn ec2_requires_native_bucket_coverage_and_representative_configuration() {
        let mut data = artifact(vec![instance(60, MIN_DAYS)]);
        assert_eq!(findings(&data)[0].id, EC2_IDLE);
        for field in [
            "representative",
            "configuration_stable",
            "metrics_complete",
            "continuously_running",
            "standalone",
            "accelerator_free",
        ] {
            let resource = &mut data["resources"][0];
            resource[field] = json!(false);
            assert!(findings(&data).is_empty(), "false {field}");
            data["resources"][0][field] = Value::Null;
            assert!(findings(&data).is_empty(), "unknown {field}");
            data["resources"][0][field] = json!(true);
        }
        data["resources"][0]["metrics"]["network_out_sum_bytes"][500] = Value::Null;
        assert!(findings(&data).is_empty());
        data["resources"][0]["metrics"]["network_out_sum_bytes"] = json!(vec![0; MIN_DAYS * 288]);
        assert!(findings(&data).is_empty());
    }

    #[test]
    fn ec2_requires_fourteen_complete_days_and_distinguishes_zero_from_missing() {
        let mut data = artifact(vec![instance(300, MIN_DAYS - 1)]);
        data["observation"]["ended_at"] = json!("2026-01-14T00:00:00Z");
        assert!(findings(&data).is_empty());

        let mut data = artifact(vec![instance(300, MIN_DAYS)]);
        data["resources"][0]["metrics"]["network_in_sum_bytes"] = json!(vec![0; MIN_DAYS * 288]);
        assert_eq!(findings(&data)[0].id, EC2_IDLE);
        data["resources"][0]["metrics"]
            .as_object_mut()
            .unwrap()
            .remove("network_in_sum_bytes");
        assert!(findings(&data).is_empty());
    }

    #[test]
    fn gp3_checks_both_iops_thresholds_and_excludes_baseline_provisioning() {
        let mut data = artifact(vec![volume()]);
        data["resources"][0]["metrics"]["iops_average_max"][400] = json!(2750.0);
        assert_eq!(findings(&data)[0].id, GP3_HEADROOM);
        data["resources"][0]["metrics"]["iops_average_max"][400] = json!(2750.1);
        assert!(findings(&data).is_empty());
        data["resources"][0]["provisioned_iops"] = json!(7000);
        data["resources"][0]["metrics"]["iops_average_max"][400] = json!(3000.1);
        assert!(findings(&data).is_empty());
        data["resources"][0]["metrics"]["iops_average_max"][400] = json!(0);
        data["resources"][0]["provisioned_iops"] = json!(3000);
        assert!(findings(&data).is_empty());
        data["resources"][0]["provisioned_iops"] = json!(5500);
        data["resources"][0]["volume_type"] = json!("io2");
        assert!(findings(&data).is_empty());
    }

    #[test]
    fn gp3_suppresses_unknown_attachment_or_saturation() {
        let mut data = artifact(vec![volume()]);
        for metric in LIMIT_METRICS {
            data["resources"][0]["metrics"][metric][60] = Value::Null;
            assert!(findings(&data).is_empty(), "missing {metric}");
            data["resources"][0]["metrics"][metric][60] = json!(1);
            assert!(findings(&data).is_empty(), "saturated {metric}");
            data["resources"][0]["metrics"][metric][60] = json!(0);
        }
        data["resources"][0]["attached_instance_id"] = Value::Null;
        assert!(findings(&data).is_empty());
        data["resources"][0]["attached_instance_id"] = json!(INSTANCE);
        data["resources"][0]["continuously_attached"] = json!(false);
        assert!(findings(&data).is_empty());
    }

    #[test]
    fn malformed_metadata_metrics_and_duplicate_identities_are_invalid() {
        let mut data = artifact(vec![instance(300, MIN_DAYS)]);
        data["version"] = json!(2);
        assert_eq!(findings(&data)[0].id, INVALID);
        data["version"] = json!(1);
        data["observation"]["started_at"] = json!("2026-01-01T00:00:00.001Z");
        assert_eq!(findings(&data)[0].id, INVALID);
        data["observation"]["started_at"] = json!("2026-01-01T00:00:00Z");
        data["resources"][0]["monitoring_period_seconds"] = json!(0);
        assert_eq!(findings(&data)[0].id, INVALID);
        data["resources"][0]["monitoring_period_seconds"] = json!(300);
        data["resources"][0]["metrics"]["network_in_sum_bytes"][0] = json!(-1);
        assert_eq!(findings(&data)[0].id, INVALID);
        data["resources"][0]["metrics"]["network_in_sum_bytes"][0] = json!(0);
        data["resources"][0]["metrics"]["network_out_sum_bytes"]
            .as_array_mut()
            .unwrap()
            .push(json!(0));
        assert_eq!(findings(&data)[0].id, INVALID);
        let data = artifact(vec![instance(60, MIN_DAYS), instance(300, MIN_DAYS)]);
        let findings = findings(&data);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, INVALID);
    }
}
