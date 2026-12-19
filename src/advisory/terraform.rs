//! Local review of the changes in `terraform show -json` plan artifacts.

use std::{cmp::Ordering, collections::HashMap, path::Path};

use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::Value;

use crate::{commands::scan::Diag, evidence::Confidence};

use super::{diagnostic, terraform_nat_routing};

const INVALID_PLAN: &str = "terraform.reliability.invalid_plan";
const INCOMPLETE_PLAN: &str = "terraform.reliability.incomplete_plan";
const STATEFUL_DELETE: &str = "terraform.reliability.stateful_delete";
const STATEFUL_REPLACE: &str = "terraform.reliability.stateful_replace";
const REDUCED_PROTECTION: &str = "terraform.reliability.reduced_protection";
const CAPACITY_CHANGE: &str = "terraform.cost.capacity_change";

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let plan: Value = match serde_json::from_slice(bytes) {
        Ok(plan) => plan,
        Err(err) => {
            return vec![diagnostic(
                path,
                err.line().max(1),
                err.column().max(1),
                INVALID_PLAN,
                Confidence::High,
                "Could not parse this Terraform plan as JSON.",
            )];
        }
    };
    let version = plan["format_version"]
        .as_str()
        .and_then(|v| v.split_once('.'));
    if !matches!(version, Some(("1", minor)) if !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()))
    {
        return vec![diagnostic(
            path,
            1,
            1,
            INVALID_PLAN,
            Confidence::High,
            "Expected a Terraform JSON plan with format version 1.x.",
        )];
    }

    let changes = match plan.get("resource_changes") {
        Some(Value::Array(changes)) => changes.as_slice(),
        None if ["planned_values", "configuration", "errored", "complete"]
            .iter()
            .any(|field| plan.get(field).is_some()) =>
        {
            &[]
        }
        _ => {
            return vec![diagnostic(
                path,
                1,
                1,
                INVALID_PLAN,
                Confidence::High,
                "Expected the JSON plan output of `terraform show -json`.",
            )];
        }
    };

    let mut findings = Vec::new();
    let errored = plan["errored"].as_bool() == Some(true);
    if errored || plan["complete"].as_bool() == Some(false) {
        let message = if errored {
            "Terraform planning failed. The listed changes may be incomplete."
        } else {
            "Terraform marked this plan incomplete. Review the remaining changes in a subsequent plan."
        };
        findings.push(diagnostic(
            path,
            1,
            1,
            INCOMPLETE_PLAN,
            Confidence::High,
            message,
        ));
    }

    let review_topology = !errored
        && plan["complete"].as_bool() != Some(false)
        && plan.pointer("/planned_values/root_module").is_some();
    let mut positions = HashMap::new();
    if !changes.is_empty() {
        let line_starts: Vec<_> = std::iter::once(0)
            .chain(
                bytes
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| **b == b'\n')
                    .map(|(i, _)| i + 1),
            )
            .collect();
        let mut locations = resource_offsets(bytes);
        for resource in changes {
            let offset = locations.next().unwrap_or(0);
            let line = line_starts.partition_point(|start| *start <= offset);
            let col = offset - line_starts[line - 1] + 1;
            if review_topology
                && resource["deposed"].is_null()
                && let Some(address) = resource["address"].as_str()
            {
                positions.insert(address, (line, col));
            }
            review_resource(path, line, col, resource, &mut findings);
        }
    }
    if review_topology {
        findings.extend(terraform_nat_routing::scan(path, &plan, &positions));
    }
    findings
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Create,
    Update,
    Delete,
    DeleteFirst,
    CreateFirst,
}

impl Action {
    fn from_change(change: &Value) -> Option<Self> {
        let actions = change["actions"].as_array()?;
        match actions.as_slice() {
            [one] => match one.as_str()? {
                "create" => Some(Self::Create),
                "update" => Some(Self::Update),
                "delete" => Some(Self::Delete),
                _ => None,
            },
            [first, second] => match (first.as_str()?, second.as_str()?) {
                ("delete", "create") => Some(Self::DeleteFirst),
                ("create", "delete") => Some(Self::CreateFirst),
                _ => None,
            },
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update in place",
            Self::Delete => "delete",
            Self::DeleteFirst => "delete before creating replacement",
            Self::CreateFirst => "create replacement before deleting original",
        }
    }
}

fn review_resource(
    path: &Path,
    line: usize,
    col: usize,
    resource: &Value,
    findings: &mut Vec<Diag>,
) {
    if resource["mode"].as_str() != Some("managed") {
        return;
    }
    let Some(resource_type) = resource["type"].as_str() else {
        return;
    };
    if !matches_provider(resource, resource_type) {
        return;
    }
    let Some(action) = Action::from_change(&resource["change"]) else {
        return;
    };
    let change = &resource["change"];
    let mut emit = |id, confidence, message: &str, labels: Vec<(String, String)>| {
        let mut finding = diagnostic(path, line, col, id, confidence, message);
        if let Some(address) = resource["address"]
            .as_str()
            .filter(|s| !s.chars().any(char::is_control))
        {
            finding.labels.push(("Resource".into(), address.into()));
        }
        finding
            .labels
            .push(("Plan action".into(), action.label().into()));
        finding.labels.extend(labels);
        findings.push(finding);
    };

    if is_stateful(resource_type) {
        let destructive = match action {
            Action::Delete => Some((
                STATEFUL_DELETE,
                "Terraform plans to delete a stateful resource. Verify how its data will be preserved or recovered.",
            )),
            Action::DeleteFirst => Some((
                STATEFUL_REPLACE,
                "Terraform plans to delete a stateful resource before creating its replacement. Verify data recovery and expected downtime.",
            )),
            Action::CreateFirst => Some((
                STATEFUL_REPLACE,
                "Terraform plans to replace a stateful resource. Verify data migration and cutover before deletion of the original.",
            )),
            _ => None,
        };
        if let Some((id, message)) = destructive {
            let mut labels = Vec::new();
            if resource.get("deposed").and_then(Value::as_str).is_some() {
                labels.push(("Instance".into(), "deposed object".into()));
            }
            if is_rds(resource_type) && visible_bool(previous(change, "skip_final_snapshot"), true)
            {
                labels.push((
                    "Snapshot".into(),
                    "plan state has skip_final_snapshot enabled".into(),
                ));
            }
            emit(id, Confidence::High, message, labels);
        }

        if matches!(
            action,
            Action::Update | Action::DeleteFirst | Action::CreateFirst
        ) {
            let protections = reduced_protections(resource_type, change);
            if !protections.is_empty() {
                let message = if action == Action::Update {
                    "Terraform plans to reduce data protection on a stateful resource."
                } else {
                    "Terraform plans lower data protection on the replacement resource."
                };
                emit(
                    REDUCED_PROTECTION,
                    Confidence::High,
                    message,
                    vec![("Protection changes".into(), protections.join(", "))],
                );
            }
        }
    }

    if action != Action::Delete {
        let (changes, unknowns) = capacity_changes(resource_type, action, change);
        if !changes.is_empty() || !unknowns.is_empty() {
            let confidence = if changes.is_empty() {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            let message = if changes.is_empty() {
                "Terraform leaves potential cost drivers unknown until apply."
            } else {
                "Terraform plans changes to capacity or configuration that can affect cost."
            };
            let mut labels = Vec::new();
            if !changes.is_empty() {
                labels.push(("Cost drivers".into(), changes.join(", ")));
            }
            if !unknowns.is_empty() {
                labels.push(("Unknown until apply".into(), unknowns.join(", ")));
            }
            emit(CAPACITY_CHANGE, confidence, message, labels);
        }
    }
}

pub(super) fn matches_provider(resource: &Value, resource_type: &str) -> bool {
    let Some(provider) = resource.get("provider_name") else {
        // Older or reduced plan exports can omit the provider name.
        return true;
    };
    let Some(provider) = provider.as_str() else {
        return false;
    };
    let Some((local_name, _)) = resource_type.split_once('_') else {
        return false;
    };
    let source = provider
        .strip_prefix("registry.terraform.io/")
        .or_else(|| provider.strip_prefix("registry.opentofu.org/"))
        .unwrap_or(provider);
    match local_name {
        "aws" => matches!(source, "aws" | "hashicorp/aws"),
        "azurerm" => matches!(source, "azurerm" | "hashicorp/azurerm"),
        "google" => matches!(
            source,
            "google" | "google-beta" | "hashicorp/google" | "hashicorp/google-beta"
        ),
        "kubernetes" => matches!(source, "kubernetes" | "hashicorp/kubernetes"),
        "postgresql" => matches!(source, "postgresql" | "cyrilgdn/postgresql"),
        _ => false,
    }
}

fn is_rds(resource_type: &str) -> bool {
    matches!(resource_type, "aws_db_instance" | "aws_rds_cluster")
}

fn is_stateful(resource_type: &str) -> bool {
    is_rds(resource_type)
        || matches!(
            resource_type,
            "aws_dynamodb_table"
                | "aws_ebs_volume"
                | "aws_efs_file_system"
                | "aws_elasticache_cluster"
                | "aws_elasticache_replication_group"
                | "aws_fsx_lustre_file_system"
                | "aws_kinesis_stream"
                | "aws_msk_cluster"
                | "aws_redshift_cluster"
                | "aws_s3_bucket"
                | "azurerm_cosmosdb_account"
                | "azurerm_managed_disk"
                | "azurerm_mssql_database"
                | "azurerm_mysql_flexible_server"
                | "azurerm_postgresql_flexible_server"
                | "azurerm_postgresql_flexible_server_database"
                | "azurerm_storage_account"
                | "azurerm_storage_container"
                | "google_compute_disk"
                | "google_compute_region_disk"
                | "google_spanner_database"
                | "google_sql_database"
                | "google_sql_database_instance"
                | "google_storage_bucket"
                | "kubernetes_persistent_volume"
                | "kubernetes_persistent_volume_v1"
                | "kubernetes_persistent_volume_claim"
                | "kubernetes_persistent_volume_claim_v1"
                | "postgresql_database"
        )
}

fn reduced_protections(resource_type: &str, change: &Value) -> Vec<&'static str> {
    let mut changes = Vec::new();
    let protections: &[(&str, bool, &str)] = match resource_type {
        "aws_db_instance" | "aws_rds_cluster" => &[
            ("deletion_protection", true, "deletion_protection disabled"),
            ("skip_final_snapshot", false, "skip_final_snapshot enabled"),
        ],
        "aws_dynamodb_table" => &[
            (
                "deletion_protection_enabled",
                true,
                "deletion_protection_enabled disabled",
            ),
            (
                "point_in_time_recovery.0.enabled",
                true,
                "point-in-time recovery disabled",
            ),
        ],
        "google_sql_database_instance" => &[
            ("deletion_protection", true, "deletion_protection disabled"),
            (
                "settings.0.backup_configuration.0.enabled",
                true,
                "backups disabled",
            ),
        ],
        _ => &[],
    };
    for &(setting, protected, description) in protections {
        if visible_bool(previous(change, setting), protected)
            && visible_bool(planned(change, setting), !protected)
        {
            changes.push(description);
        }
    }
    if is_rds(resource_type)
        && let (Field::Value(before), Field::Value(after)) = (
            previous(change, "backup_retention_period"),
            planned(change, "backup_retention_period"),
        )
        && let (Some(before), Some(after)) = (before.as_u64(), after.as_u64())
        && after < before
    {
        changes.push(if after == 0 {
            "backup_retention_period set to zero"
        } else {
            "backup_retention_period shortened"
        });
    }
    changes
}

fn visible_bool(field: Field<'_>, expected: bool) -> bool {
    matches!(field, Field::Value(value) if value.as_bool() == Some(expected))
}

// Provider attributes that directly describe provisioned capacity, a SKU, or a
// purchasing model. The direction of the field never implies a price direction.
fn cost_drivers(resource_type: &str) -> &'static [&'static str] {
    match resource_type {
        "aws_instance" => &[
            "instance_type",
            "root_block_device.0.volume_size",
            "root_block_device.0.volume_type",
        ],
        "aws_autoscaling_group" => &["desired_capacity", "min_size", "max_size"],
        "aws_ecs_service" => &["desired_count"],
        "aws_ecs_task_definition" => &["cpu", "memory"],
        "aws_ebs_volume" => &["size", "type", "iops", "throughput"],
        "aws_db_instance" => &[
            "instance_class",
            "allocated_storage",
            "max_allocated_storage",
            "storage_type",
            "iops",
            "storage_throughput",
            "multi_az",
            "license_model",
        ],
        "aws_rds_cluster" => &[
            "allocated_storage",
            "storage_type",
            "iops",
            "db_cluster_instance_class",
            "serverlessv2_scaling_configuration.0.min_capacity",
            "serverlessv2_scaling_configuration.0.max_capacity",
        ],
        "aws_rds_cluster_instance" => &["instance_class"],
        "aws_dynamodb_table" => &[
            "billing_mode",
            "read_capacity",
            "write_capacity",
            "table_class",
        ],
        "aws_elasticache_cluster" => &["node_type", "num_cache_nodes"],
        "aws_elasticache_replication_group" => &[
            "node_type",
            "num_cache_clusters",
            "num_node_groups",
            "replicas_per_node_group",
        ],
        "aws_nat_gateway" => &["connectivity_type"],
        "aws_redshift_cluster" => &["node_type", "number_of_nodes"],
        "azurerm_linux_virtual_machine" | "azurerm_windows_virtual_machine" => &["size"],
        "azurerm_managed_disk" => &["disk_size_gb", "storage_account_type"],
        "azurerm_mssql_database" => &["sku_name", "max_size_gb", "zone_redundant"],
        "azurerm_mysql_flexible_server" => &[
            "sku_name",
            "storage.0.size_gb",
            "storage.0.iops",
            "high_availability.0.mode",
        ],
        "azurerm_postgresql_flexible_server" => &[
            "sku_name",
            "storage_mb",
            "storage_tier",
            "high_availability.0.mode",
        ],
        "google_compute_disk" | "google_compute_region_disk" => &["size", "type"],
        "google_compute_instance" => &["machine_type"],
        "google_compute_instance_group_manager"
        | "google_compute_region_instance_group_manager" => &["target_size"],
        "google_container_node_pool" => &[
            "node_count",
            "node_config.0.machine_type",
            "node_config.0.disk_size_gb",
        ],
        "google_sql_database_instance" => &[
            "settings.0.tier",
            "settings.0.disk_size",
            "settings.0.disk_type",
            "settings.0.availability_type",
        ],
        _ => &[],
    }
}

fn capacity_changes(
    resource_type: &str,
    action: Action,
    change: &Value,
) -> (Vec<String>, Vec<&'static str>) {
    let mut changes = Vec::new();
    let mut unknowns = Vec::new();
    for &driver in cost_drivers(resource_type) {
        let before = previous(change, driver);
        let after = planned(change, driver);
        let status = match (before, after) {
            (Field::Sensitive, _) | (_, Field::Sensitive) => None,
            (Field::Value(_), Field::Unknown) => {
                unknowns.push(driver);
                None
            }
            (_, Field::Unknown)
                if action == Action::Create
                    && at_path(&change["after_unknown"], driver).and_then(Value::as_bool)
                        == Some(true) =>
            {
                unknowns.push(driver);
                None
            }
            (_, Field::Value(v)) if action == Action::Create && !v.is_null() => Some("configured"),
            (Field::Value(before), Field::Value(after)) if before != after => {
                field_change(before, after, resource_type == "aws_ecs_task_definition")
            }
            _ => None,
        };
        if let Some(status) = status {
            changes.push(format!("{driver} {status}"));
        }
    }
    (changes, unknowns)
}

fn field_change(before: &Value, after: &Value, numeric_strings: bool) -> Option<&'static str> {
    let order = match (before, after) {
        (Value::Null, _) => return Some("configured"),
        (_, Value::Null) => return Some("cleared"),
        (Value::Number(before), Value::Number(after)) => match (before.as_u64(), after.as_u64()) {
            (Some(before), Some(after)) => Some(after.cmp(&before)),
            _ => after
                .as_f64()
                .zip(before.as_f64())
                .and_then(|(after, before)| after.partial_cmp(&before)),
        },
        (Value::String(before), Value::String(after)) if numeric_strings => after
            .parse::<u64>()
            .ok()
            .zip(before.parse::<u64>().ok())
            .map(|(after, before)| after.cmp(&before)),
        _ => None,
    };
    match order {
        Some(Ordering::Greater) => Some("increased"),
        Some(Ordering::Less) => Some("decreased"),
        Some(Ordering::Equal) => None,
        None => Some("changed"),
    }
}

enum Field<'a> {
    Value(&'a Value),
    Unknown,
    Sensitive,
    Missing,
}

fn previous<'a>(change: &'a Value, path: &str) -> Field<'a> {
    if masked(&change["before_sensitive"], path) {
        Field::Sensitive
    } else {
        visible_scalar(&change["before"], path)
    }
}

fn planned<'a>(change: &'a Value, path: &str) -> Field<'a> {
    if masked(&change["after_sensitive"], path) {
        Field::Sensitive
    } else if masked(&change["after_unknown"], path) {
        Field::Unknown
    } else {
        visible_scalar(&change["after"], path)
    }
}

fn visible_scalar<'a>(value: &'a Value, path: &str) -> Field<'a> {
    match at_path(value, path) {
        Some(value) if !value.is_array() && !value.is_object() => Field::Value(value),
        _ => Field::Missing,
    }
}

fn at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, child)
}

fn child<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    if value.is_array() {
        value.get(key.parse::<usize>().ok()?)
    } else {
        value.get(key)
    }
}

fn masked(mut mask: &Value, path: &str) -> bool {
    for key in path.split('.') {
        if mask.as_bool() == Some(true) {
            return true;
        }
        let Some(nested) = child(mask, key) else {
            return false;
        };
        mask = nested;
    }
    mask.as_bool() == Some(true)
}

// The plan has already parsed successfully. Walk the relevant array in source
// order so repeated addresses and nested JSON strings cannot move a location.
fn resource_offsets(bytes: &[u8]) -> impl Iterator<Item = usize> {
    let mut cursor = JsonCursor { bytes, offset: 0 };
    if cursor.member("resource_changes").is_none() || !cursor.take(b'[') {
        cursor.offset = bytes.len();
    }
    std::iter::from_fn(move || {
        cursor.take(b',');
        cursor.skip_space();
        let start = cursor.offset;
        if cursor.bytes.get(start).is_none_or(|b| *b == b']') {
            return None;
        }
        cursor.value::<IgnoredAny>()?;
        let mut object = JsonCursor {
            bytes,
            offset: start,
        };
        Some(object.member("address").unwrap_or(start))
    })
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl JsonCursor<'_> {
    fn skip_space(&mut self) {
        while self
            .bytes
            .get(self.offset)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.offset += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        self.skip_space();
        if self.bytes.get(self.offset) == Some(&byte) {
            self.offset += 1;
            return true;
        }
        false
    }

    fn value<T: DeserializeOwned>(&mut self) -> Option<T> {
        let mut values =
            serde_json::Deserializer::from_slice(&self.bytes[self.offset..]).into_iter::<T>();
        let value = values.next()?.ok()?;
        self.offset += values.byte_offset();
        Some(value)
    }

    fn member(&mut self, wanted: &str) -> Option<usize> {
        if !self.take(b'{') {
            return None;
        }
        loop {
            self.skip_space();
            let start = self.offset;
            let key = self.value::<String>()?;
            if !self.take(b':') {
                return None;
            }
            if key == wanted {
                return Some(start);
            }
            self.value::<IgnoredAny>()?;
            if !self.take(b',') {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PATH: &str = "deployment.tfplan.json";

    fn review(resource_changes: Value) -> Vec<Diag> {
        let plan = json!({"format_version": "1.2", "resource_changes": resource_changes});
        scan(Path::new(PATH), &serde_json::to_vec(&plan).unwrap())
    }

    fn managed(resource_type: &str, change: Value) -> Value {
        json!({
            "address": format!("module.service.{resource_type}.example"),
            "type": resource_type,
            "mode": "managed",
            "change": change,
        })
    }

    fn label<'a>(diagnostic: &'a Diag, name: &str) -> Option<&'a str> {
        diagnostic
            .labels
            .iter()
            .find_map(|(label, value)| (label == name).then_some(value.as_str()))
    }

    #[test]
    fn recognizes_both_replacement_orders_and_stateful_deletion() {
        let findings = review(json!([
            managed("aws_db_instance", json!({"actions": ["delete", "create"]})),
            managed(
                "google_compute_disk",
                json!({"actions": ["create", "delete"]})
            ),
            managed(
                "azurerm_postgresql_flexible_server",
                json!({"actions": ["delete"]})
            ),
        ]));
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].id, STATEFUL_REPLACE);
        assert!(findings[0].message.as_ref().unwrap().contains("downtime"));
        assert_eq!(findings[1].id, STATEFUL_REPLACE);
        assert!(findings[1].message.as_ref().unwrap().contains("cutover"));
        assert_eq!(findings[2].id, STATEFUL_DELETE);
        assert_eq!(findings[2].confidence, Some(Confidence::High));
    }

    #[test]
    fn ignores_data_sources_drift_forget_import_and_stateless_deletion() {
        let plan = json!({
            "format_version": "1.0",
            "resource_drift": [managed("aws_db_instance", json!({"actions": ["delete"]}))],
            "resource_changes": [
                {"address": "data.aws_db_instance.example", "type": "aws_db_instance", "mode": "data", "change": {"actions": ["delete"]}},
                managed("aws_db_instance", json!({"actions": ["forget"]})),
                managed("aws_db_instance", json!({"actions": ["no-op"], "importing": {"id": "example"}})),
                managed("aws_instance", json!({"actions": ["delete"]})),
            ]
        });
        assert!(scan(Path::new(PATH), &serde_json::to_vec(&plan).unwrap()).is_empty());
    }

    #[test]
    fn reports_known_capacity_directions_and_skips_unrelated_changes() {
        let findings = review(json!([
            managed(
                "aws_db_instance",
                json!({
                    "actions": ["update"],
                    "before": {"allocated_storage": 20, "instance_class": "db.t3.medium", "tags": {"name": "old"}},
                    "after": {"allocated_storage": 40, "instance_class": "db.m6g.large", "tags": {"name": "new"}},
                })
            ),
            managed(
                "aws_autoscaling_group",
                json!({
                    "actions": ["update"],
                    "before": {"desired_capacity": 4, "max_size": 5},
                    "after": {"desired_capacity": 1, "max_size": 5},
                })
            ),
            managed(
                "aws_ebs_volume",
                json!({
                    "actions": ["create"],
                    "after": {"size": 50},
                })
            ),
            managed(
                "aws_ebs_volume",
                json!({
                    "actions": ["update"],
                    "before": {"size": 50, "name": "old"},
                    "after": {"size": 50, "name": "new", "iops": 5000},
                })
            ),
        ]));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|d| d.id == CAPACITY_CHANGE));
        assert_eq!(
            label(&findings[0], "Cost drivers"),
            Some("instance_class changed, allocated_storage increased")
        );
        assert_eq!(
            label(&findings[1], "Cost drivers"),
            Some("desired_capacity decreased")
        );
        assert_eq!(label(&findings[2], "Cost drivers"), Some("size configured"));
    }

    #[test]
    fn compares_ecs_task_capacity_strings_as_numbers() {
        let findings = review(json!([
            managed(
                "aws_ecs_task_definition",
                json!({
                    "actions": ["create", "delete"],
                    "before": {"cpu": "256", "memory": "1024"},
                    "after": {"cpu": "512", "memory": "512"},
                })
            ),
            managed(
                "aws_ecs_task_definition",
                json!({
                    "actions": ["create", "delete"],
                    "before": {"cpu": "0256", "memory": "512"},
                    "after": {"cpu": "256", "memory": "512"},
                })
            ),
        ]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, CAPACITY_CHANGE);
        assert_eq!(
            label(&findings[0], "Cost drivers"),
            Some("cpu increased, memory decreased")
        );
    }

    #[test]
    fn reviews_only_the_expected_provider_when_the_plan_identifies_it() {
        let changes: Vec<_> = [
            ("aws_db_instance", "registry.terraform.io/hashicorp/aws"),
            ("aws_db_instance", "registry.opentofu.org/hashicorp/aws"),
            (
                "google_sql_database_instance",
                "registry.terraform.io/hashicorp/google-beta",
            ),
            (
                "postgresql_database",
                "registry.terraform.io/cyrilgdn/postgresql",
            ),
            ("aws_db_instance", "registry.terraform.io/custom/aws"),
            (
                "google_sql_database_instance",
                "example.com/hashicorp/google",
            ),
            ("postgresql_database", "registry.terraform.io/hashicorp/aws"),
        ]
        .into_iter()
        .map(|(resource_type, provider)| {
            let mut resource = managed(resource_type, json!({"actions": ["delete"]}));
            resource["provider_name"] = json!(provider);
            resource
        })
        .collect();
        let findings = review(json!(changes));
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|finding| finding.id == STATEFUL_DELETE));
    }

    #[test]
    fn respects_root_nested_sensitive_and_unknown_masks() {
        let findings = review(json!([
            managed(
                "aws_db_instance",
                json!({
                    "actions": ["update"],
                    "before": {"deletion_protection": true, "backup_retention_period": 7, "instance_class": "SECRET_BEFORE"},
                    "after": {"deletion_protection": false, "backup_retention_period": 0, "instance_class": "SECRET_AFTER"},
                    "after_unknown": {"deletion_protection": true},
                    "before_sensitive": true,
                    "after_sensitive": {"instance_class": true},
                })
            ),
            managed(
                "google_sql_database_instance",
                json!({
                    "actions": ["update"],
                    "before": {"settings": [{"tier": "db-original", "disk_size": 20}]},
                    "after": {"settings": [{"tier": "SECRET_NESTED", "disk_size": 50}]},
                    "after_sensitive": {"settings": [{"tier": true}]},
                    "after_unknown": {"settings": [{"disk_size": true}]},
                })
            ),
            managed(
                "aws_ebs_volume",
                json!({
                    "actions": ["create"],
                    "after": {"size": null},
                    "after_unknown": {"size": true},
                })
            ),
        ]));
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].confidence, Some(Confidence::Low));
        assert_eq!(
            label(&findings[0], "Unknown until apply"),
            Some("settings.0.disk_size")
        );
        assert_eq!(label(&findings[0], "Cost drivers"), None);
        assert_eq!(label(&findings[1], "Unknown until apply"), Some("size"));
        assert!(!serde_json::to_string(&findings).unwrap().contains("SECRET"));
    }

    #[test]
    fn reports_only_explicit_protection_reductions() {
        let findings = review(json!([
            managed(
                "aws_db_instance",
                json!({
                    "actions": ["update"],
                    "before": {"deletion_protection": true, "backup_retention_period": 7, "skip_final_snapshot": false},
                    "after": {"deletion_protection": false, "backup_retention_period": 0, "skip_final_snapshot": true},
                    "after_unknown": {"deletion_protection": true},
                })
            ),
            managed(
                "aws_dynamodb_table",
                json!({
                    "actions": ["update"],
                    "before": {"deletion_protection_enabled": true, "point_in_time_recovery": [{"enabled": true}]},
                    "after": {"deletion_protection_enabled": false, "point_in_time_recovery": [{"enabled": false}]},
                    "before_sensitive": {"point_in_time_recovery": true},
                })
            ),
            managed(
                "aws_db_instance",
                json!({
                    "actions": ["delete"],
                    "before": {"skip_final_snapshot": true},
                    "before_sensitive": {"skip_final_snapshot": true},
                })
            ),
        ]));
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].id, REDUCED_PROTECTION);
        assert_eq!(
            label(&findings[0], "Protection changes"),
            Some("skip_final_snapshot enabled, backup_retention_period set to zero")
        );
        assert_eq!(
            label(&findings[1], "Protection changes"),
            Some("deletion_protection_enabled disabled")
        );
        assert_eq!(findings[2].id, STATEFUL_DELETE);
        assert_eq!(label(&findings[2], "Snapshot"), None);
    }

    #[test]
    fn reports_protection_reductions_on_stateful_replacements() {
        for actions in [["delete", "create"], ["create", "delete"]] {
            let findings = review(json!([managed(
                "aws_db_instance",
                json!({
                    "actions": actions,
                    "before": {"deletion_protection": true, "backup_retention_period": 7},
                    "after": {"deletion_protection": false, "backup_retention_period": 0},
                })
            )]));
            assert_eq!(findings.len(), 2);
            assert_eq!(findings[0].id, STATEFUL_REPLACE);
            assert_eq!(findings[1].id, REDUCED_PROTECTION);
            assert_eq!(
                label(&findings[1], "Protection changes"),
                Some("deletion_protection disabled, backup_retention_period set to zero")
            );
        }
    }

    #[test]
    fn locates_matching_address_even_when_deposed_instance_and_other_objects_share_it() {
        let bytes = br#"{
  "format_version": "1.0",
  "resource_drift": [{"address": "aws_ebs_volume.example"}],
  "resource_changes": [
    {"nested": {"address": "aws_ebs_volume.example"},
      "address": "aws_ebs_volume.example", "type": "aws_ebs_volume", "mode": "managed", "change": {"actions": ["delete"]}},
    {"address": "aws_ebs_volume.example", "type": "aws_ebs_volume", "mode": "managed", "deposed": "1256beef", "change": {"actions": ["delete"]}}
  ]
}"#;
        let findings = scan(Path::new(PATH), bytes);
        assert_eq!(findings.len(), 2);
        assert_eq!((findings[0].line, findings[0].col), (6, 7));
        assert_eq!((findings[1].line, findings[1].col), (7, 6));
        assert_eq!(label(&findings[1], "Instance"), Some("deposed object"));
    }

    #[test]
    fn distinguishes_empty_incomplete_and_invalid_plans() {
        let path = Path::new(PATH);
        assert!(scan(path, br#"{"format_version":"1.1","planned_values":{}}"#).is_empty());
        for input in [
            br#"{"format_version":"1.9","complete":false,"resource_changes":[]}"#.as_slice(),
            br#"{"format_version":"1.0","errored":true}"#,
        ] {
            assert_eq!(scan(path, input)[0].id, INCOMPLETE_PLAN);
        }
        for input in [
            br#"{"format_version":"1.0","values":{}}"#.as_slice(),
            br#"{"format_version":"2.0","resource_changes":[]}"#,
            br#"{"format_version":"1.0","resource_changes":{}}"#,
            br#"{"variables":"SECRET_RAW_VALUE""#,
        ] {
            let findings = scan(path, input);
            assert_eq!(findings[0].id, INVALID_PLAN);
            assert!(
                !serde_json::to_string(&findings)
                    .unwrap()
                    .contains("SECRET_RAW_VALUE")
            );
        }
    }
}
