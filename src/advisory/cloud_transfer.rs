//! Review measured traffic from zonal AWS NAT gateways to supported gateway endpoints.

use super::{
    cloud_utilization::{valid_region, valid_resource_id},
    diagnostic,
    json_location::JsonLocations,
};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::hash::Hash;
use std::path::Path;

const KIND: &str = "cloud.aws.transfer";
const INVALID: &str = "cloud.aws.invalid_artifact";
const ENDPOINT_CANDIDATE: &str = "cloud.aws.nat_gateway_endpoint_candidate";
const SECONDS_PER_DAY: i64 = 86_400;
const MIN_DAYS: usize = 14;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact<'a> {
    kind: String,
    version: u32,
    account_id: String,
    region: String,
    observation: Observation,
    #[serde(borrow)]
    paths: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    started_at: Timestamp,
    ended_at: Timestamp,
    representative: Option<bool>,
    complete: Option<bool>,
    configuration_stable: Option<bool>,
}

impl Observation {
    fn days(&self) -> Option<usize> {
        let start = self.started_at.as_second();
        let end = self.ended_at.as_second();
        if end <= start
            || start % SECONDS_PER_DAY != 0
            || end % SECONDS_PER_DAY != 0
            || self.started_at.subsec_nanosecond() != 0
            || self.ended_at.subsec_nanosecond() != 0
        {
            return None;
        }
        usize::try_from((end - start) / SECONDS_PER_DAY).ok()
    }

    fn covered(&self, days: usize) -> bool {
        days >= MIN_DAYS
            && self.representative == Some(true)
            && self.complete == Some(true)
            && self.configuration_stable == Some(true)
    }
}

#[derive(Clone, Copy, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Service {
    S3,
    #[serde(rename = "dynamodb")]
    DynamoDb,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Service::S3 => "Amazon S3",
            Service::DynamoDb => "Amazon DynamoDB",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferPath {
    service: Service,
    service_region: String,
    vpc_id: String,
    route_table_id: String,
    nat_gateway_id: String,
    nat_interface_id: String,
    endpoint: Option<Endpoint>,
    traffic: Option<Traffic>,
    eligibility: Option<Eligibility>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    id: String,
    vpc_id: String,
    region: String,
    service: Service,
    #[serde(rename = "type")]
    kind: String,
    state: String,
    prefix_list_id: String,
    associated: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Traffic {
    source: Option<String>,
    counting_point: Option<String>,
    evidence_ref: Option<String>,
    service_attribution_evidence_ref: Option<String>,
    complete: Option<bool>,
    days: Option<Vec<Day>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Day {
    request_bytes: Option<u64>,
    response_bytes: Option<u64>,
    skipped_records: Option<u64>,
    unattributed_records: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Eligibility {
    route_evidence_ref: Option<String>,
    network_access_evidence_ref: Option<String>,
    service_access_evidence_ref: Option<String>,
    route_coverage_verified: Option<bool>,
    network_access_verified: Option<bool>,
    service_access_verified: Option<bool>,
}

fn reference(value: &Option<String>) -> Option<&str> {
    let value = value.as_deref()?;
    let [first, rest @ ..] = value.as_bytes() else {
        return None;
    };
    (value.len() <= 128
        && first.is_ascii_alphanumeric()
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
    .then_some(value)
}

impl Endpoint {
    fn valid(&self) -> bool {
        valid_resource_id(&self.id, "vpce-")
            && valid_resource_id(&self.vpc_id, "vpc-")
            && valid_resource_id(&self.prefix_list_id, "pl-")
            && valid_region(&self.region)
    }

    fn available_for(&self, path: &TransferPath, region: &str) -> bool {
        self.vpc_id == path.vpc_id
            && self.region == region
            && self.service == path.service
            && self.kind == "gateway"
            && self.state == "available"
            && self.associated == Some(false)
    }
}

struct MeasuredTraffic<'a> {
    request_bytes: u64,
    response_bytes: u64,
    flow_logs: &'a str,
    attribution: &'a str,
}

impl Traffic {
    fn measured(&self, expected_days: usize) -> Option<MeasuredTraffic<'_>> {
        if self.source.as_deref() != Some("aws_vpc_flow_logs")
            || self.counting_point.as_deref() != Some("zonal_nat_workload_side")
            || self.complete != Some(true)
        {
            return None;
        }
        let flow_logs = reference(&self.evidence_ref)?;
        let attribution = reference(&self.service_attribution_evidence_ref)?;
        if flow_logs == attribution {
            return None;
        }
        let days = self.days.as_deref()?;
        if days.len() != expected_days {
            return None;
        }
        // A zonal NAT gateway logs both sides of each translation on the same ENI.
        // The export counts only its workload-facing ingress and egress.
        let mut request_bytes = 0_u64;
        let mut response_bytes = 0_u64;
        for day in days {
            if day.skipped_records != Some(0) || day.unattributed_records != Some(0) {
                return None;
            }
            request_bytes = request_bytes.checked_add(day.request_bytes?)?;
            response_bytes = response_bytes.checked_add(day.response_bytes?)?;
        }
        (request_bytes != 0 && response_bytes != 0).then_some(MeasuredTraffic {
            request_bytes,
            response_bytes,
            flow_logs,
            attribution,
        })
    }
}

struct VerifiedEligibility<'a> {
    routes: &'a str,
    network_access: &'a str,
    service_access: &'a str,
}

impl Eligibility {
    fn verified(&self) -> Option<VerifiedEligibility<'_>> {
        if self.route_coverage_verified != Some(true)
            || self.network_access_verified != Some(true)
            || self.service_access_verified != Some(true)
        {
            return None;
        }
        Some(VerifiedEligibility {
            routes: reference(&self.route_evidence_ref)?,
            network_access: reference(&self.network_access_evidence_ref)?,
            service_access: reference(&self.service_access_evidence_ref)?,
        })
    }
}

impl TransferPath {
    fn valid(&self, days: usize) -> bool {
        valid_region(&self.service_region)
            && valid_resource_id(&self.vpc_id, "vpc-")
            && valid_resource_id(&self.route_table_id, "rtb-")
            && valid_resource_id(&self.nat_gateway_id, "nat-")
            && valid_resource_id(&self.nat_interface_id, "eni-")
            && self.endpoint.as_ref().is_none_or(Endpoint::valid)
            && self
                .traffic
                .as_ref()
                .and_then(|traffic| traffic.days.as_ref())
                .is_none_or(|counts| counts.len() <= days)
    }

    fn finding(
        &self,
        artifact: &Artifact<'_>,
        days: usize,
        path: &Path,
        ordinal: usize,
        position: impl FnOnce() -> (usize, usize),
    ) -> Option<Diag> {
        let endpoint = self.endpoint.as_ref()?;
        if self.service_region != artifact.region || !endpoint.available_for(self, &artifact.region)
        {
            return None;
        }
        let traffic = self.traffic.as_ref()?.measured(days)?;
        let eligibility = self.eligibility.as_ref()?.verified()?;
        let service = self.service.name();
        let nat = &self.nat_gateway_id;
        let endpoint_id = &endpoint.id;
        let route_table = &self.route_table_id;
        let request_bytes = traffic.request_bytes;
        let response_bytes = traffic.response_bytes;
        let (line, col) = position();
        let mut diag = diagnostic(
            path,
            line,
            col,
            ENDPOINT_CANDIDATE,
            Confidence::Medium,
            format!(
                "NAT gateway {nat} recorded {request_bytes} request bytes and {response_bytes} response bytes for same-region {service} traffic from route table {route_table} across {days} UTC days. Associating gateway endpoint {endpoint_id} with {route_table} could reduce NAT data processing charges for this traffic."
            ),
        );
        diag.labels.extend([
            ("AWS account".into(), artifact.account_id.clone()),
            ("AWS region".into(), artifact.region.clone()),
            ("VPC".into(), self.vpc_id.clone()),
            ("NAT gateway".into(), nat.clone()),
            (
                "NAT network interface".into(),
                self.nat_interface_id.clone(),
            ),
            ("Route table".into(), route_table.clone()),
            ("Gateway endpoint".into(), endpoint_id.clone()),
            (
                "AWS-managed prefix list".into(),
                endpoint.prefix_list_id.clone(),
            ),
            ("JSON pointer".into(), format!("/paths/{ordinal}")),
            (
                "Observed interval".into(),
                format!(
                    "[{}, {})",
                    artifact.observation.started_at, artifact.observation.ended_at
                ),
            ),
            ("VPC Flow Logs evidence".into(), traffic.flow_logs.into()),
            (
                "Service attribution evidence".into(),
                traffic.attribution.into(),
            ),
            ("Route coverage evidence".into(), eligibility.routes.into()),
            (
                "Network access evidence".into(),
                eligibility.network_access.into(),
            ),
            (
                "Service access evidence".into(),
                eligibility.service_access.into(),
            ),
        ]);
        Some(diag)
    }
}

#[derive(Default)]
struct Topology<'a> {
    paths: HashSet<(&'a str, Service)>,
    route_tables: HashMap<&'a str, &'a str>,
    gateways: HashMap<&'a str, (&'a str, &'a str)>,
    interfaces: HashMap<&'a str, &'a str>,
    endpoints: HashMap<&'a str, EndpointConfiguration<'a>>,
    prefix_lists: HashMap<&'a str, (&'a str, Service)>,
}

#[derive(PartialEq)]
struct EndpointConfiguration<'a> {
    vpc: &'a str,
    region: &'a str,
    service: Service,
    kind: &'a str,
    state: &'a str,
    prefix_list: &'a str,
}

fn consistent<K: Eq + Hash, V: PartialEq>(index: &mut HashMap<K, V>, key: K, value: V) -> bool {
    match index.entry(key) {
        Entry::Occupied(existing) => existing.get() == &value,
        Entry::Vacant(empty) => {
            empty.insert(value);
            true
        }
    }
}

impl<'a> Topology<'a> {
    fn record(&mut self, path: &'a TransferPath) -> bool {
        self.paths.insert((&path.route_table_id, path.service))
            && consistent(&mut self.route_tables, &path.route_table_id, &path.vpc_id)
            && consistent(
                &mut self.gateways,
                &path.nat_gateway_id,
                (&path.vpc_id, &path.nat_interface_id),
            )
            && consistent(
                &mut self.interfaces,
                &path.nat_interface_id,
                &path.nat_gateway_id,
            )
            && path.endpoint.as_ref().is_none_or(|endpoint| {
                consistent(
                    &mut self.endpoints,
                    &endpoint.id,
                    EndpointConfiguration {
                        vpc: &endpoint.vpc_id,
                        region: &endpoint.region,
                        service: endpoint.service,
                        kind: &endpoint.kind,
                        state: &endpoint.state,
                        prefix_list: &endpoint.prefix_list_id,
                    },
                ) && consistent(
                    &mut self.prefix_lists,
                    &endpoint.prefix_list_id,
                    (&endpoint.region, endpoint.service),
                )
            })
    }
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let invalid = |(line, col), message| {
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
        return invalid((1, 1), "Expected an AWS transfer artifact in JSON format.");
    };
    if artifact.kind != KIND || artifact.version != 1 {
        return invalid((1, 1), "Unsupported AWS transfer artifact kind or version.");
    }
    if artifact.account_id.len() != 12
        || !artifact
            .account_id
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        || !valid_region(&artifact.region)
    {
        return invalid(
            (1, 1),
            "Expected a 12-digit AWS account ID and an AWS region.",
        );
    }
    let Some(days) = artifact.observation.days() else {
        return invalid(
            (1, 1),
            "Expected ordered AWS observation boundaries at midnight UTC.",
        );
    };

    let mut findings = Vec::new();
    let mut locations = None;
    let mut paths = Vec::with_capacity(artifact.paths.len());
    for raw in &artifact.paths {
        let Ok(transfer) = serde_json::from_str::<TransferPath>(raw.get()) else {
            let location = locations.get_or_insert_with(|| JsonLocations::new(bytes));
            return invalid(
                location.position(raw.get()),
                "Expected an AWS transfer path.",
            );
        };
        paths.push(transfer);
    }
    let mut topology = Topology::default();
    for (ordinal, (transfer, raw)) in paths.iter().zip(&artifact.paths).enumerate() {
        let mut position = || {
            locations
                .get_or_insert_with(|| JsonLocations::new(bytes))
                .position(raw.get())
        };
        if !transfer.valid(days) || !topology.record(transfer) {
            return invalid(
                position(),
                "An AWS transfer path has an invalid, duplicate, or conflicting identity or traffic series length.",
            );
        }
        if artifact.observation.covered(days)
            && let Some(finding) = transfer.finding(&artifact, days, path, ordinal, position)
        {
            findings.push(finding);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const FILE: &str = "capture.aws-transfer.json";

    fn transfer() -> Value {
        json!({
            "service": "s3",
            "service_region": "us-east-1",
            "vpc_id": "vpc-11111111",
            "route_table_id": "rtb-11111111",
            "nat_gateway_id": "nat-11111111",
            "nat_interface_id": "eni-11111111",
            "endpoint": {
                "id": "vpce-11111111",
                "vpc_id": "vpc-11111111",
                "region": "us-east-1",
                "service": "s3",
                "type": "gateway",
                "state": "available",
                "prefix_list_id": "pl-11111111",
                "associated": false
            },
            "traffic": {
                "source": "aws_vpc_flow_logs",
                "counting_point": "zonal_nat_workload_side",
                "evidence_ref": "flow-logs-window-1",
                "service_attribution_evidence_ref": "service-resource-region-1",
                "complete": true,
                "days": vec![json!({
                    "request_bytes": 10,
                    "response_bytes": 90,
                    "skipped_records": 0,
                    "unattributed_records": 0,
                }); MIN_DAYS],
            },
            "eligibility": {
                "route_evidence_ref": "routes-review-1",
                "network_access_evidence_ref": "sg-nacl-review-1",
                "service_access_evidence_ref": "service-policy-review-1",
                "route_coverage_verified": true,
                "network_access_verified": true,
                "service_access_verified": true
            }
        })
    }

    fn artifact(paths: Vec<Value>) -> Value {
        json!({
            "kind": KIND,
            "version": 1,
            "account_id": "123456789012",
            "region": "us-east-1",
            "observation": {
                "started_at": "2026-01-01T00:00:00Z",
                "ended_at": "2026-01-15T00:00:00Z",
                "representative": true,
                "complete": true,
                "configuration_stable": true
            },
            "paths": paths,
        })
    }

    fn findings(artifact: &Value) -> Vec<Diag> {
        scan(Path::new(FILE), &serde_json::to_vec(artifact).unwrap())
    }

    #[test]
    fn reports_directional_observations_and_eligible_endpoints_at_their_paths() {
        let mut s3 = transfer();
        s3["traffic"]["days"][0]["request_bytes"] = json!(0);
        s3["traffic"]["days"][0]["response_bytes"] = json!(0);
        let mut ddb = transfer();
        ddb["service"] = json!("dynamodb");
        ddb["endpoint"]["service"] = json!("dynamodb");
        ddb["endpoint"]["id"] = json!("vpce-22222222");
        ddb["endpoint"]["prefix_list_id"] = json!("pl-22222222");
        let serialized = serde_json::to_string_pretty(&artifact(vec![s3, ddb])).unwrap();
        let findings = scan(Path::new(FILE), serialized.as_bytes());
        assert_eq!(findings.len(), 2);
        for (ordinal, finding) in findings.iter().enumerate() {
            assert_eq!(finding.id, ENDPOINT_CANDIDATE);
            let source = serialized.lines().nth(finding.line - 1).unwrap();
            assert_eq!(source.as_bytes()[finding.col - 1], b'{');
            assert!(
                finding
                    .labels
                    .contains(&("JSON pointer".into(), format!("/paths/{ordinal}")))
            );
            assert!(finding.labels.contains(&(
                "Service access evidence".into(),
                "service-policy-review-1".into()
            )));
        }
        let s3_message = findings[0].message.as_deref().unwrap();
        assert!(s3_message.contains("130 request bytes and 1170 response bytes"));
        assert!(s3_message.contains("same-region Amazon S3"));
        assert!(s3_message.contains("could reduce NAT data processing charges"));
        let ddb_message = findings[1].message.as_deref().unwrap();
        assert!(ddb_message.contains("140 request bytes and 1260 response bytes"));
        assert!(ddb_message.contains("same-region Amazon DynamoDB"));
    }

    #[test]
    fn fails_closed_for_incomplete_or_ambiguous_traffic_and_provenance() {
        let complete = artifact(vec![transfer()]);
        for (pointer, value) in [
            ("/observation/representative", json!(false)),
            ("/observation/configuration_stable", Value::Null),
            ("/observation/complete", Value::Null),
            ("/paths/0/traffic/complete", json!(false)),
            ("/paths/0/traffic/days/0/request_bytes", Value::Null),
            ("/paths/0/traffic/days/0/response_bytes", Value::Null),
            ("/paths/0/traffic/days/0/skipped_records", json!(1)),
            ("/paths/0/traffic/days/0/unattributed_records", json!(1)),
            ("/paths/0/traffic/days/0/skipped_records", Value::Null),
            ("/paths/0/traffic/days/0/unattributed_records", Value::Null),
            ("/paths/0/traffic/days/0/request_bytes", json!(u64::MAX)),
            ("/paths/0/traffic/source", json!("aws_cloudwatch")),
            ("/paths/0/traffic/counting_point", json!("all_nat_legs")),
            (
                "/paths/0/traffic/evidence_ref",
                json!("https://example.com/logs"),
            ),
            ("/paths/0/traffic/evidence_ref", json!("")),
            ("/paths/0/traffic/evidence_ref", json!("a".repeat(129))),
            (
                "/paths/0/traffic/service_attribution_evidence_ref",
                json!("flow-logs-window-1"),
            ),
        ] {
            let mut data = complete.clone();
            *data.pointer_mut(pointer).unwrap() = value;
            assert!(findings(&data).is_empty(), "{pointer}");
        }

        let mut data = complete.clone();
        data["paths"][0]["traffic"]["days"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(findings(&data).is_empty());
        data["observation"]["ended_at"] = json!("2026-01-14T00:00:00Z");
        assert!(findings(&data).is_empty());

        let mut data = complete;
        for day in data["paths"][0]["traffic"]["days"].as_array_mut().unwrap() {
            day["request_bytes"] = json!(0);
        }
        assert!(findings(&data).is_empty());
    }

    #[test]
    fn requires_same_region_available_gateway_and_verified_association_coverage() {
        let complete = artifact(vec![transfer()]);
        for (pointer, value) in [
            ("/paths/0/service_region", json!("us-east-2")),
            ("/paths/0/endpoint/region", json!("us-east-2")),
            ("/paths/0/endpoint/vpc_id", json!("vpc-22222222")),
            ("/paths/0/endpoint/service", json!("dynamodb")),
            ("/paths/0/endpoint/state", json!("pending")),
            ("/paths/0/endpoint/type", json!("interface")),
            ("/paths/0/endpoint/associated", json!(true)),
            ("/paths/0/endpoint/associated", Value::Null),
            ("/paths/0/eligibility/route_coverage_verified", json!(false)),
            ("/paths/0/eligibility/network_access_verified", Value::Null),
            ("/paths/0/eligibility/service_access_verified", json!(false)),
            ("/paths/0/eligibility/route_evidence_ref", Value::Null),
            (
                "/paths/0/eligibility/network_access_evidence_ref",
                Value::Null,
            ),
            (
                "/paths/0/eligibility/service_access_evidence_ref",
                Value::Null,
            ),
        ] {
            let mut data = complete.clone();
            *data.pointer_mut(pointer).unwrap() = value;
            assert!(findings(&data).is_empty(), "{pointer}");
        }
    }

    #[test]
    fn reports_invalid_artifacts_without_partial_candidates() {
        let path = transfer();
        let mut repeated = path.clone();
        let duplicate = artifact(vec![path.clone(), repeated.clone()]);
        let findings_for = |data: Value| {
            findings(&data)
                .into_iter()
                .map(|diag| diag.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(findings_for(duplicate), [INVALID]);

        repeated["route_table_id"] = json!("rtb-22222222");
        repeated["endpoint"]["state"] = json!("pending");
        let conflicting = artifact(vec![path.clone(), repeated]);
        assert_eq!(findings_for(conflicting), [INVALID]);

        let mut data = artifact(vec![path.clone()]);
        data["observation"]["started_at"] = json!("2026-01-01T00:00:00.001Z");
        assert_eq!(findings_for(data), [INVALID]);

        let mut data = artifact(vec![path.clone()]);
        data["version"] = json!(2);
        assert_eq!(findings_for(data), [INVALID]);

        let mut data = artifact(vec![path]);
        data["paths"][0]["traffic"]["days"][0]["request_bytes"] = json!(-1);
        assert_eq!(findings_for(data), [INVALID]);
    }
}
