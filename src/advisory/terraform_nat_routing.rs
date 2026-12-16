//! Review known AWS subnet routing in a Terraform plan's final inventory.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
};

use serde_json::Value;

use crate::{commands::scan::Diag, evidence::Confidence};

use super::{diagnostic, terraform::matches_provider};

pub(super) const RULE_ID: &str = "terraform.cost.cross_az_nat_routing";

const DEFAULT_IPV4: (&str, &str) = ("ipv4", "0.0.0.0/0");

pub(super) fn scan(
    path: &Path,
    plan: &Value,
    locations: &HashMap<&str, (usize, usize)>,
) -> Vec<Diag> {
    if plan["errored"].as_bool() == Some(true) || plan["complete"].as_bool() == Some(false) {
        return Vec::new();
    }

    let resource_changes = &plan["resource_changes"];
    let changes: HashMap<_, _> = entries(resource_changes)
        .filter(|resource| resource["deposed"].is_null())
        .filter_map(|resource| Some((resource["address"].as_str()?, resource)))
        .collect();
    let mut resources = Vec::new();
    collect_resources(
        &plan["planned_values"]["root_module"],
        &changes,
        &mut resources,
    );
    review_topology(path, &resources, resource_changes, locations)
}

fn entries(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

#[derive(Clone, Copy)]
struct Attributes<'a> {
    values: &'a Value,
    masks: [&'a Value; 3],
}

impl<'a> Attributes<'a> {
    fn visible(values: &'a Value) -> Self {
        Self {
            values,
            masks: [&Value::Null; 3],
        }
    }

    fn get(self, key: &str) -> Option<&'a Value> {
        (self.values.is_object()
            && !self
                .masks
                .iter()
                .any(|mask| mask.as_bool() == Some(true) || has_mask(&mask[key])))
        .then(|| &self.values[key])
    }

    fn text(self, key: &str) -> Option<&'a str> {
        self.get(key)?.as_str().filter(|s| printable(s))
    }

    fn is_unset(self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|value| value.is_null() || value.as_str() == Some(""))
    }

    fn is_computed(self, key: &str) -> bool {
        self.masks[2][key].as_bool() == Some(true)
            && self.masks[..2]
                .iter()
                .all(|mask| mask.as_bool() != Some(true) && !has_mask(&mask[key]))
    }
}

fn printable(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

fn has_mask(value: &Value) -> bool {
    match value {
        Value::Bool(hidden) => *hidden,
        Value::Array(elements) => elements.iter().any(has_mask),
        Value::Object(fields) => fields.values().any(has_mask),
        _ => false,
    }
}

#[derive(Clone, Copy)]
struct Resource<'a> {
    address: &'a str,
    kind: &'a str,
    attrs: Attributes<'a>,
}

fn collect_resources<'a>(
    module: &'a Value,
    changes: &HashMap<&str, &'a Value>,
    resources: &mut Vec<Resource<'a>>,
) {
    for resource in entries(&module["resources"]) {
        if resource["mode"].as_str() != Some("managed") {
            continue;
        }
        let (Some(address), Some(kind)) = (
            resource["address"].as_str().filter(|s| printable(s)),
            resource["type"].as_str(),
        ) else {
            continue;
        };
        if !matches_provider(resource, kind)
            || !matches!(
                kind,
                "aws_subnet"
                    | "aws_route_table"
                    | "aws_route_table_association"
                    | "aws_route"
                    | "aws_nat_gateway"
                    | "aws_internet_gateway"
                    | "aws_internet_gateway_attachment"
            )
        {
            continue;
        }
        let change = changes
            .get(address)
            .map_or(&Value::Null, |entry| &entry["change"]);
        resources.push(Resource {
            address,
            kind,
            attrs: Attributes {
                values: &resource["values"],
                masks: [
                    &resource["sensitive_values"],
                    &change["after_sensitive"],
                    &change["after_unknown"],
                ],
            },
        });
    }
    for child in entries(&module["child_modules"]) {
        collect_resources(child, changes, resources);
    }
}

// Multiple records for an identity leave its final topology ambiguous.
type Index<'a, T> = BTreeMap<&'a str, Option<T>>;

fn insert_unique<'a, T>(index: &mut Index<'a, T>, id: &'a str, value: T) {
    index
        .entry(id)
        .and_modify(|old| *old = None)
        .or_insert(Some(value));
}

fn index_by<'a>(resources: &[Resource<'a>], kind: &str, key: &str) -> Index<'a, Resource<'a>> {
    let mut index = BTreeMap::new();
    for resource in resources.iter().filter(|resource| resource.kind == kind) {
        if let Some(id) = resource.attrs.text(key) {
            insert_unique(&mut index, id, *resource);
        }
    }
    index
}

fn previous_attributes<'a>(changes: &'a Value, kind: &str) -> impl Iterator<Item = Attributes<'a>> {
    entries(changes)
        .filter(move |resource| {
            resource["mode"].as_str() == Some("managed")
                && resource["type"].as_str() == Some(kind)
                && matches_provider(resource, kind)
                // Forgetting a resource leaves it in AWS and in computed inventory.
                && !entries(&resource["change"]["actions"]).any(|action| action == "forget")
        })
        .map(|resource| Attributes::visible(&resource["change"]["before"]))
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Target<'a> {
    Nat(&'a str),
    Internet(&'a str),
    Other(&'static str, &'a str),
}

type Destination<'a> = (&'static str, &'a str);

fn destination<'a>(attrs: Attributes<'a>, inline: bool) -> Option<Destination<'a>> {
    let (ipv4, ipv6) = if inline {
        ("cidr_block", "ipv6_cidr_block")
    } else {
        ("destination_cidr_block", "destination_ipv6_cidr_block")
    };
    let mut selected = None;
    for (kind, key) in [
        ("ipv4", ipv4),
        ("ipv6", ipv6),
        ("prefix list", "destination_prefix_list_id"),
    ] {
        if let Some(cidr) = attrs.text(key) {
            if selected.replace((kind, cidr)).is_some() {
                return None;
            }
        } else if !attrs.is_unset(key) {
            return None;
        }
    }
    selected
}

fn target(attrs: Attributes<'_>, inline: bool) -> Option<Target<'_>> {
    let mut selected = None;
    for key in [
        "carrier_gateway_id",
        "core_network_arn",
        "egress_only_gateway_id",
        "gateway_id",
        "instance_id",
        "local_gateway_id",
        "nat_gateway_id",
        "network_interface_id",
        "odb_network_arn",
        "transit_gateway_id",
        "vpc_endpoint_id",
        "vpc_peering_connection_id",
    ] {
        if let Some(id) = attrs.text(key) {
            let target = match key {
                "nat_gateway_id" => Target::Nat(id),
                "gateway_id" if id.starts_with("igw-") => Target::Internet(id),
                "gateway_id" if id.starts_with("nat-") => Target::Nat(id),
                _ => Target::Other(key, id),
            };
            if selected.replace(target).is_some() {
                return None;
            }
        } else if !(attrs.is_unset(key)
            // The standalone AWS route resource can export these computed values
            // alongside its one configured target.
            || !inline && matches!(key, "instance_id" | "network_interface_id") && attrs.is_computed(key))
        {
            return None;
        }
    }
    selected
}

// Standalone routes may also appear in the route table's computed route list.
// Remove their prior entries before applying the planned standalone routes.
#[derive(Default)]
struct StandaloneRoutes<'a> {
    previous: HashMap<&'a str, HashSet<(Destination<'a>, Target<'a>)>>,
    planned: HashMap<&'a str, Vec<Resource<'a>>>,
}

impl<'a> StandaloneRoutes<'a> {
    fn new(resources: &[Resource<'a>], changes: &'a Value) -> Self {
        let mut routes = Self::default();
        for attrs in previous_attributes(changes, "aws_route") {
            if let (Some(table), Some(destination), Some(target)) = (
                attrs.text("route_table_id"),
                destination(attrs, false),
                target(attrs, false),
            ) {
                routes
                    .previous
                    .entry(table)
                    .or_default()
                    .insert((destination, target));
            }
        }
        for resource in resources
            .iter()
            .filter(|resource| resource.kind == "aws_route")
        {
            if let Some(table) = resource.attrs.text("route_table_id") {
                routes.planned.entry(table).or_default().push(*resource);
            }
        }
        routes
    }

    fn effective(&self, id: &str, table: Resource<'a>) -> Option<RouteSummary<'a>> {
        let mut targets = HashMap::new();
        for route in self.planned.get(id).into_iter().flatten() {
            if route.attrs.text("state") == Some("blackhole") {
                return None;
            }
            let destination = destination(route.attrs, false)?;
            if targets
                .insert(destination, (target(route.attrs, false)?, true))
                .is_some()
            {
                return None;
            }
        }
        let routes = table.attrs.get("route")?;
        if !routes.is_null() && !routes.is_array() {
            return None;
        }
        for route in entries(routes) {
            let attrs = Attributes::visible(route);
            let destination = destination(attrs, true)?;
            let target = target(attrs, true)?;
            if self
                .previous
                .get(id)
                .is_some_and(|old| old.contains(&(destination, target)))
            {
                continue;
            }
            if targets
                .insert(destination, (target, false))
                .is_some_and(|previous| previous != (target, true))
            {
                return None;
            }
        }
        Some(RouteSummary {
            default: targets.get(&DEFAULT_IPV4).map(|&(target, _)| target),
            has_internet_gateway: targets
                .values()
                .any(|(target, _)| matches!(target, Target::Internet(_))),
        })
    }
}

struct RouteSummary<'a> {
    default: Option<Target<'a>>,
    has_internet_gateway: bool,
}

struct RoutedSubnet<'a> {
    subnet: Resource<'a>,
    association: Resource<'a>,
    table: Resource<'a>,
    vpc: &'a str,
    routing: &'a RouteSummary<'a>,
}

impl<'a> RoutedSubnet<'a> {
    fn zone_pair(&self, other: &Self) -> Option<(&'a str, &'a str)> {
        let a = self.subnet.attrs;
        let b = other.subnet.attrs;
        if let Some(zones) = a
            .text("availability_zone_id")
            .zip(b.text("availability_zone_id"))
        {
            return Some(zones);
        }
        let owner = a.text("owner_id")?;
        (b.text("owner_id") == Some(owner))
            .then_some((a.text("availability_zone")?, b.text("availability_zone")?))
    }
}

fn review_topology<'a>(
    path: &Path,
    resources: &[Resource<'a>],
    changes: &'a Value,
    locations: &HashMap<&str, (usize, usize)>,
) -> Vec<Diag> {
    let subnets = index_by(resources, "aws_subnet", "id");
    let tables = index_by(resources, "aws_route_table", "id");
    let associations = index_by(resources, "aws_route_table_association", "subnet_id");
    let gateways = index_by(resources, "aws_internet_gateway", "id");
    let attachments = index_by(
        resources,
        "aws_internet_gateway_attachment",
        "internet_gateway_id",
    );
    let previous_attachments: HashSet<_> =
        previous_attributes(changes, "aws_internet_gateway_attachment")
            .filter_map(|attrs| attrs.text("internet_gateway_id"))
            .collect();
    let standalone = StandaloneRoutes::new(resources, changes);
    let routing: HashMap<_, _> = tables
        .iter()
        .filter_map(|(&id, table)| Some((id, standalone.effective(id, (*table)?)?)))
        .collect();
    let attached: BTreeMap<_, _> = subnets
        .into_iter()
        .filter_map(|(id, subnet)| {
            let subnet = subnet?;
            if !matches!(
                subnet.attrs.get("ipv6_native"),
                Some(Value::Null | Value::Bool(false))
            ) {
                return None;
            }
            let vpc = subnet.attrs.text("vpc_id")?;
            let association = (*associations.get(id)?)?;
            if !association.attrs.is_unset("gateway_id") {
                return None;
            }
            let table_id = association.attrs.text("route_table_id")?;
            let table = (*tables.get(table_id)?)?;
            (table.attrs.text("vpc_id") == Some(vpc)).then_some((
                id,
                RoutedSubnet {
                    subnet,
                    association,
                    table,
                    vpc,
                    routing: routing.get(table_id)?,
                },
            ))
        })
        .collect();

    let zonal_nats: BTreeMap<_, _> = index_by(resources, "aws_nat_gateway", "id")
        .into_iter()
        .filter_map(|(id, nat)| {
            let nat = nat?;
            let attrs = nat.attrs;
            if !matches!(attrs.text("availability_mode"), Some("zonal"))
                && !attrs.is_unset("availability_mode")
                || !matches!(attrs.text("connectivity_type"), Some("public"))
                    && !attrs.is_unset("connectivity_type")
            {
                return None;
            }
            let host = attached.get(attrs.text("subnet_id")?)?;
            if !attrs.is_unset("vpc_id") && attrs.text("vpc_id") != Some(host.vpc) {
                return None;
            }
            let Target::Internet(gateway_id) = host.routing.default? else {
                return None;
            };
            let gateway = (*gateways.get(gateway_id)?)?;
            let attached_vpc = match attachments.get(gateway_id) {
                Some(attachment) => (*attachment)?.attrs.text("vpc_id"),
                None if previous_attachments.contains(gateway_id) => None,
                None => gateway.attrs.text("vpc_id"),
            };
            (attached_vpc == Some(host.vpc)).then_some((id, (nat, host)))
        })
        .collect();

    let mut findings = Vec::new();
    for source in attached.values() {
        let Some(Target::Nat(nat_id)) = source.routing.default else {
            continue;
        };
        if source.routing.has_internet_gateway {
            continue;
        }
        let Some(&(nat, host)) = zonal_nats.get(nat_id) else {
            continue;
        };
        if source.vpc != host.vpc {
            continue;
        }
        let Some((source_zone, nat_zone)) = source.zone_pair(host) else {
            continue;
        };
        if source_zone == nat_zone {
            continue;
        }
        let Some(&(alternative, _)) = zonal_nats.values().find(|(_, host)| {
            source.vpc == host.vpc && source.zone_pair(host).is_some_and(|(a, b)| a == b)
        }) else {
            continue;
        };

        let (line, column) = locations
            .get(source.association.address)
            .copied()
            .unwrap_or((1, 1));
        let mut finding = diagnostic(
            path,
            line,
            column,
            RULE_ID,
            Confidence::Medium,
            "This subnet's IPv4 default route crosses Availability Zones, and the plan includes a public NAT gateway in the subnet's own zone. Review whether the subnet can use that gateway.",
        );
        finding.labels.extend([
            ("Resource".into(), source.subnet.address.into()),
            ("Route table".into(), source.table.address.into()),
            ("Routed NAT gateway".into(), nat.address.into()),
            (
                "Availability Zones".into(),
                format!("{source_zone} → {nat_zone}"),
            ),
            ("Same-zone NAT gateway".into(), alternative.address.into()),
        ]);
        findings.push(finding);
    }
    findings
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn resource(kind: &str, name: &str, values: Value) -> Value {
        json!({
            "address": format!("{kind}.{name}"),
            "mode": "managed",
            "type": kind,
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "values": values
        })
    }

    fn plan() -> Value {
        let mut resources = Vec::new();
        for (name, zone, table) in [
            ("workload", "use1-az1", "rtb-private"),
            ("public_a", "use1-az1", "rtb-public"),
            ("public_b", "use1-az2", "rtb-public"),
        ] {
            let subnet = format!("subnet-{name}");
            resources.push(resource(
                "aws_subnet",
                name,
                json!({
                    "id": subnet, "availability_zone_id": zone, "vpc_id": "vpc-main"
                }),
            ));
            resources.push(resource(
                "aws_route_table_association",
                name,
                json!({
                    "subnet_id": subnet, "route_table_id": table
                }),
            ));
        }
        for (name, subnet) in [("a", "subnet-public_a"), ("b", "subnet-public_b")] {
            resources.push(resource(
                "aws_nat_gateway",
                name,
                json!({
                    "id": format!("nat-{name}"),
                    "subnet_id": subnet,
                    "connectivity_type": "public",
                    "availability_mode": "zonal"
                }),
            ));
        }
        resources.extend([
            resource(
                "aws_route_table",
                "private",
                json!({
                    "id": "rtb-private",
                    "vpc_id": "vpc-main",
                    "route": [{"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-b"}]
                }),
            ),
            resource(
                "aws_route_table",
                "public",
                json!({
                    "id": "rtb-public",
                    "vpc_id": "vpc-main"
                }),
            ),
            resource(
                "aws_route",
                "public",
                json!({
                    "route_table_id": "rtb-public",
                    "destination_cidr_block": "0.0.0.0/0",
                    "gateway_id": "igw-main"
                }),
            ),
            resource(
                "aws_internet_gateway",
                "main",
                json!({
                    "id": "igw-main", "vpc_id": "vpc-main"
                }),
            ),
        ]);
        json!({
            "format_version": "1.2",
            "complete": true,
            "planned_values": {"root_module": {"resources": resources}},
        })
    }

    fn attributes<'a>(plan: &'a mut Value, address: &str) -> &'a mut Value {
        let resources = plan["planned_values"]["root_module"]["resources"]
            .as_array_mut()
            .unwrap();
        &mut resources
            .iter_mut()
            .find(|res| res["address"] == address)
            .unwrap()["values"]
    }

    fn findings(plan: &Value) -> Vec<Diag> {
        scan(
            Path::new("plan.json"),
            plan,
            &HashMap::from([("aws_route_table_association.workload", (14, 5))]),
        )
    }

    #[test]
    fn reviews_known_cross_zone_route_with_zonal_alternative() {
        let mut plan = plan();
        let module = &mut plan["planned_values"]["root_module"];
        let resources = module["resources"].as_array_mut().unwrap();
        let mut alternative = resources.remove(
            resources
                .iter()
                .position(|res| res["address"] == "aws_nat_gateway.a")
                .unwrap(),
        );
        alternative["address"] = json!("module.egress.aws_nat_gateway.a");
        module["child_modules"] = json!([{"address": "module.egress", "resources": [alternative]}]);

        let findings = findings(&plan);
        let [finding] = findings.as_slice() else {
            panic!("expected one cross-zone NAT finding, got {findings:?}");
        };
        assert_eq!(
            (finding.id.as_str(), finding.line, finding.col),
            (RULE_ID, 14, 5)
        );
        assert!(
            finding
                .labels
                .contains(&("Availability Zones".into(), "use1-az1 → use1-az2".into()))
        );
        assert!(finding.labels.contains(&(
            "Same-zone NAT gateway".into(),
            "module.egress.aws_nat_gateway.a".into()
        )));
    }

    #[test]
    fn requires_known_comparable_gateway_paths() {
        for (address, key, invalid) in [
            ("aws_nat_gateway.a", "availability_mode", json!("regional")),
            ("aws_nat_gateway.b", "availability_mode", json!("regional")),
            ("aws_nat_gateway.a", "connectivity_type", json!("private")),
            ("aws_nat_gateway.a", "subnet_id", json!(null)),
            ("aws_route.public", "gateway_id", json!("vgw-a")),
            ("aws_route.public", "state", json!("blackhole")),
            ("aws_subnet.public_a", "vpc_id", json!("vpc-unrelated")),
            ("aws_subnet.workload", "ipv6_native", json!(true)),
            ("aws_subnet.workload", "availability_zone_id", json!(null)),
            (
                "aws_subnet.public_b",
                "availability_zone_id",
                json!("use1-az1"),
            ),
            (
                "aws_route_table_association.workload",
                "route_table_id",
                json!(null),
            ),
        ] {
            let mut plan = plan();
            attributes(&mut plan, address)[key] = invalid;
            assert!(findings(&plan).is_empty(), "{address}.{key}");
        }

        let mut plan = plan();
        attributes(&mut plan, "aws_route_table.private")["route"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "cidr_block": "203.0.113.0/24", "gateway_id": "igw-main"
            }));
        assert!(findings(&plan).is_empty());
    }

    #[test]
    fn skips_unknown_or_incomplete_topology() {
        let mut plan = plan();
        attributes(&mut plan, "aws_nat_gateway.a")["availability_mode"] = json!(null);
        plan["resource_changes"] = json!([{
            "address": "aws_nat_gateway.a",
            "change": {"after_unknown": {"availability_mode": true}}
        }]);
        assert!(findings(&plan).is_empty());

        let mut plan = self::plan();
        plan["complete"] = json!(false);
        assert!(findings(&plan).is_empty());
    }

    #[test]
    fn accepts_planned_target_with_unknown_computed_route_attributes() {
        let mut plan = plan();
        plan["resource_changes"] = json!([{
            "address": "aws_route.public",
            "change": {"after_unknown": {"network_interface_id": true, "instance_id": true, "state": true}}
        }]);
        assert_eq!(findings(&plan).len(), 1);
    }

    #[test]
    fn ignores_computed_gateway_attachment_scheduled_for_removal() {
        let mut plan = plan();
        plan["resource_changes"] = json!([{
            "address": "aws_internet_gateway_attachment.main",
            "mode": "managed",
            "type": "aws_internet_gateway_attachment",
            "change": {
                "actions": ["delete"],
                "before": {"internet_gateway_id": "igw-main", "vpc_id": "vpc-main"}
            }
        }]);
        assert!(findings(&plan).is_empty());
    }

    #[test]
    fn preserves_computed_topology_for_resources_removed_only_from_state() {
        for (kind, before) in [
            (
                "aws_route",
                json!({"route_table_id": "rtb-private", "destination_cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-b"}),
            ),
            (
                "aws_internet_gateway_attachment",
                json!({"internet_gateway_id": "igw-main", "vpc_id": "vpc-main"}),
            ),
        ] {
            let mut plan = plan();
            let mut forgotten = resource(kind, "forgotten", Value::Null);
            // Terraform emits a planned resource record without values for a forget action.
            forgotten.as_object_mut().unwrap().remove("values");
            plan["planned_values"]["root_module"]["resources"]
                .as_array_mut()
                .unwrap()
                .push(forgotten.clone());
            forgotten["change"] = json!({
                "actions": ["forget"],
                "before": before,
                "after": null,
            });
            plan["resource_changes"] = json!([forgotten]);
            assert_eq!(findings(&plan).len(), 1, "{kind}");
        }
    }

    #[test]
    fn ignores_computed_snapshot_of_deleted_or_retargeted_standalone_route() {
        let mut plan = plan();
        plan["resource_changes"] = json!([{
            "address": "aws_route.private",
            "mode": "managed",
            "type": "aws_route",
            "change": {
                "actions": ["delete"],
                "before": {"route_table_id": "rtb-private", "destination_cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-b"}
            }
        }]);
        assert!(findings(&plan).is_empty());

        plan["resource_changes"][0]["change"]["actions"] = json!(["update"]);
        plan["planned_values"]["root_module"]["resources"]
            .as_array_mut()
            .unwrap()
            .push(resource(
                "aws_route",
                "private",
                json!({
                    "route_table_id": "rtb-private",
                    "destination_cidr_block": "0.0.0.0/0",
                    "nat_gateway_id": "nat-a"
                }),
            ));
        assert!(findings(&plan).is_empty());
    }
}
