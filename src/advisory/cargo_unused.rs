//! Review saved Cargo check and rustc unused-extern evidence for a declared configuration matrix.
//!
//! Cargo's compiler artifacts establish which workspace units completed. The per-invocation
//! rustc records establish which externs each unit received and which rustc reported unused.
//! Only direct, unconditional declarations with complete target coverage in their role are
//! eligible. Cargo check leaves doctests and configurations outside the capture for review.

use super::{
    diagnostic,
    json_location::{JsonLocations, starts_with_object},
};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

const INVALID: &str = "perf.cargo.unused_dependency_invalid_artifact";
const UNUSED: &str = "perf.cargo.unused_dependency";

#[derive(Deserialize)]
struct Capture<'a> {
    schema_version: u32,
    #[serde(borrow)]
    metadata: Metadata<'a>,
    configurations: Vec<Configuration>,
}

#[derive(Deserialize)]
struct Metadata<'a> {
    version: u32,
    #[serde(borrow)]
    packages: Vec<Package<'a>>,
    workspace_members: Vec<String>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct Package<'a> {
    id: String,
    name: String,
    version: String,
    manifest_path: String,
    #[serde(deserialize_with = "Option::deserialize")]
    links: Option<String>,
    #[serde(borrow)]
    dependencies: Vec<&'a RawValue>,
    features: HashMap<String, Vec<String>>,
    targets: Vec<Target>,
}

#[derive(Deserialize, PartialEq, Eq, Hash)]
struct Target {
    name: String,
    kind: Vec<String>,
    src_path: String,
    test: bool,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
}

impl Target {
    fn is(&self, kind: &str) -> bool {
        self.kind.iter().any(|value| value == kind)
    }

    fn is_library(&self) -> bool {
        self.kind.iter().any(|kind| {
            matches!(
                kind.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
            )
        })
    }

    fn profiles(&self) -> &'static [bool] {
        if self.is("custom-build") {
            &[false]
        } else if self.is("test") || self.is("bench") {
            &[true]
        } else if self.is("bin") || self.is_library() || self.is("example") {
            &[false, true]
        } else {
            &[]
        }
    }

    fn required_profiles(&self) -> &'static [bool] {
        // Cargo metadata exposes the test setting but omits bench. Cargo can
        // still emit a test-profile artifact for a benchmark when test is off.
        if !self.test && self.profiles() == [false, true] {
            &[false]
        } else {
            self.profiles()
        }
    }

    fn in_role(&self, role: Role) -> bool {
        match role {
            Role::Build => self.is("custom-build"),
            Role::Normal => !self.is("custom-build"),
            Role::Dev => {
                !self.is("custom-build") && (self.is("example") || self.profiles().contains(&true))
            }
        }
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Role {
    Normal,
    Dev,
    Build,
}

impl Role {
    fn overlaps(self, other: Self) -> bool {
        (self == Self::Build) == (other == Self::Build)
    }

    fn table(self) -> &'static str {
        match self {
            Self::Normal => "dependencies",
            Self::Dev => "dev-dependencies",
            Self::Build => "build-dependencies",
        }
    }
}

#[derive(Deserialize, Eq, PartialEq)]
struct Condition {
    #[serde(deserialize_with = "Option::deserialize")]
    kind: Option<Role>,
    #[serde(deserialize_with = "Option::deserialize")]
    target: Option<String>,
}

impl Condition {
    fn role(&self) -> Role {
        self.kind.unwrap_or(Role::Normal)
    }
}

#[derive(Deserialize)]
struct Declaration {
    name: String,
    rename: Option<String>,
    optional: bool,
    features: Vec<String>,
    uses_default_features: bool,
    #[serde(flatten)]
    condition: Condition,
}

impl Declaration {
    fn key(&self) -> &str {
        self.rename.as_deref().unwrap_or(&self.name)
    }

    fn matches(&self, edge: &Edge, package: &Package<'_>) -> bool {
        self.name == package.name
            && edge.dep_kinds.contains(&self.condition)
            && match &self.rename {
                Some(alias) => crate_name(alias) == edge.name,
                None => package
                    .targets
                    .iter()
                    .any(|target| target.is_library() && crate_name(&target.name) == edge.name),
            }
    }
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Edge>,
}

#[derive(Deserialize)]
struct Edge {
    name: String,
    pkg: String,
    dep_kinds: Vec<Condition>,
}

struct Workspace<'a> {
    packages: HashMap<&'a str, &'a Package<'a>>,
    members: BTreeSet<&'a str>,
    nodes: HashMap<&'a str, &'a Node>,
    native: HashSet<&'a str>,
    dependents: HashMap<&'a str, Vec<&'a str>>,
}

impl<'a> Workspace<'a> {
    fn new(metadata: &'a Metadata<'a>) -> Result<Self, &'static str> {
        if metadata.version != 1 {
            return Err("The capture needs Cargo metadata format version 1.");
        }
        let mut packages = HashMap::new();
        for package in &metadata.packages {
            if package.id.is_empty()
                || !valid_label(&package.name)
                || !valid_label(&package.version)
                || package.manifest_path.is_empty()
                || packages.insert(package.id.as_str(), package).is_some()
            {
                return Err("A Cargo package record has an invalid or duplicate identity.");
            }
        }
        let mut nodes = HashMap::new();
        let mut dependents = HashMap::<_, Vec<_>>::new();
        for node in &metadata.resolve.nodes {
            if !packages.contains_key(node.id.as_str())
                || nodes.insert(node.id.as_str(), node).is_some()
            {
                return Err("The Cargo resolve graph contains an invalid or duplicate package.");
            }
            for edge in &node.deps {
                if !packages.contains_key(edge.pkg.as_str()) || edge.dep_kinds.is_empty() {
                    return Err("A Cargo resolve edge lacks a package or dependency role.");
                }
                dependents
                    .entry(edge.pkg.as_str())
                    .or_default()
                    .push(node.id.as_str());
            }
        }
        let members: BTreeSet<_> = metadata
            .workspace_members
            .iter()
            .map(String::as_str)
            .collect();
        if members.is_empty()
            || members.len() != metadata.workspace_members.len()
            || nodes.len() != packages.len()
            || members.iter().any(|id| !nodes.contains_key(id))
        {
            return Err("The capture needs a complete Cargo resolve graph for its workspace.");
        }
        let mut pending: VecDeque<_> = packages
            .values()
            .filter(|package| package.links.is_some())
            .map(|package| package.id.as_str())
            .collect();
        let mut native = HashSet::new();
        while let Some(id) = pending.pop_front() {
            if native.insert(id)
                && let Some(callers) = dependents.get(id)
            {
                pending.extend(callers);
            }
        }
        Ok(Self {
            packages,
            members,
            nodes,
            native,
            dependents,
        })
    }
}

#[derive(Deserialize)]
struct Configuration {
    name: String,
    target: String,
    default_features: bool,
    features: Vec<String>,
    all_features: bool,
    success: bool,
    artifacts: Vec<CargoArtifact>,
    units: Vec<Unit>,
}

impl Configuration {
    fn label(&self) -> String {
        let mut features = if self.all_features {
            "all features"
        } else if self.default_features {
            "default features"
        } else {
            "no default features"
        }
        .to_owned();
        if !self.all_features && !self.features.is_empty() {
            features.push_str(" + ");
            features.push_str(&self.features.join(", "));
        }
        format!("{} ({}, {features})", self.name, self.target)
    }
}

#[derive(Deserialize)]
struct CargoArtifact {
    reason: String,
    manifest_path: String,
    profile: Profile,
    fresh: bool,
    #[serde(flatten)]
    identity: Identity,
}

#[derive(Deserialize)]
struct Profile {
    test: bool,
}

#[derive(Deserialize)]
struct Unit {
    #[serde(flatten)]
    identity: Identity,
    test: bool,
    externs: Vec<String>,
    unused: Vec<String>,
}

#[derive(Deserialize, PartialEq, Eq, Hash)]
struct Identity {
    package_id: String,
    target: Target,
    features: Vec<String>,
}

type MemberUnits<'a> = HashMap<&'a str, Vec<&'a Unit>>;

fn validate_configuration<'a>(
    config: &'a Configuration,
    workspace: &Workspace<'_>,
) -> Result<MemberUnits<'a>, &'static str> {
    if !config.success {
        return Err(
            "A Cargo check configuration failed. Capture successful checks for the full matrix.",
        );
    }
    let mut expected = HashMap::new();
    for artifact in &config.artifacts {
        let id = &artifact.identity;
        let pkg = workspace
            .packages
            .get(id.package_id.as_str())
            .filter(|_| workspace.members.contains(id.package_id.as_str()))
            .ok_or("A Cargo compiler artifact references an unknown workspace member.")?;
        if artifact.reason != "compiler-artifact"
            || artifact.fresh
            || artifact.manifest_path != pkg.manifest_path
            || !pkg.targets.contains(&id.target)
            || !id.target.profiles().contains(&artifact.profile.test)
            || id
                .features
                .iter()
                .any(|feature| !pkg.features.contains_key(feature))
        {
            return Err(
                "A Cargo compiler artifact is stale or inconsistent with the workspace metadata.",
            );
        }
        *expected.entry((id, artifact.profile.test)).or_insert(0) += 1;
    }

    let mut members = MemberUnits::new();
    for unit in &config.units {
        let count = expected
            .get_mut(&(&unit.identity, unit.test))
            .filter(|count| **count > 0)
            .ok_or("A rustc unit has no matching Cargo compiler artifact.")?;
        *count -= 1;
        let externs = unique_set(&unit.externs).ok_or("A rustc unit repeats an extern name.")?;
        let unused =
            unique_set(&unit.unused).ok_or("A rustc unit repeats an unused extern name.")?;
        if !unused.is_subset(&externs) || externs.iter().any(|name| !valid_label(name)) {
            return Err("A rustc unit lists invalid or unrecognized extern names.");
        }
        members
            .entry(unit.identity.package_id.as_str())
            .or_default()
            .push(unit);
    }
    if expected.values().any(|count| *count > 0) {
        return Err(
            "A completed Cargo compiler artifact is missing its rustc unused-extern evidence.",
        );
    }

    for &id in &workspace.members {
        let units = members.get(id).map_or(&[][..], Vec::as_slice);
        for target in &workspace.packages[id].targets {
            if target.profiles().is_empty() {
                return Err("The capture contains an unsupported Cargo target kind.");
            }
            if units.is_empty() && target.is("custom-build") {
                continue;
            }
            let observed = units.iter().any(|unit| &unit.identity.target == target);
            // Host and target instances can enable different features under Cargo's
            // resolver. An observed feature on the host need not enable a target binary.
            let enabled = target.required_features.is_empty()
                || !units.is_empty()
                    && units.iter().all(|unit| {
                        target
                            .required_features
                            .iter()
                            .all(|feature| unit.identity.features.contains(feature))
                    });
            if (observed || enabled)
                && target.required_profiles().iter().any(|test| {
                    !units
                        .iter()
                        .any(|unit| &unit.identity.target == target && &unit.test == test)
                })
            {
                return Err(
                    "The Cargo check capture is missing a required workspace target profile.",
                );
            }
        }
    }
    Ok(members)
}

fn unique_set(values: &[String]) -> Option<HashSet<&str>> {
    let set: HashSet<_> = values.iter().map(String::as_str).collect();
    (set.len() == values.len()).then_some(set)
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.chars().all(|character| {
            character.is_alphanumeric() || matches!(character, '-' | '_' | '.' | '+')
        })
}

fn valid_target(target: &str) -> bool {
    target != "host-tuple"
        && target.contains('-')
        && target.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn valid_feature(feature: &str) -> bool {
    !feature.is_empty()
        && !feature.chars().any(|character| {
            character.is_whitespace() || character.is_control() || character == ','
        })
}

fn crate_name(name: &str) -> String {
    name.replace('-', "_")
}

fn names_dependency(feature: &str, key: &str) -> bool {
    feature.strip_prefix("dep:") == Some(key)
        || feature
            .split_once('/')
            .is_some_and(|(dependency, _)| dependency.trim_end_matches('?') == key)
}

fn candidate<'a>(
    declaration: &Declaration,
    declarations: &[Declaration],
    package: &Package<'_>,
    workspace: &'a Workspace<'_>,
) -> Option<&'a Edge> {
    let key = declaration.key();
    let role = declaration.condition.role();
    if declaration.optional
        || declaration.condition.target.is_some()
        || !declaration.features.is_empty()
        || !valid_label(key)
        || package
            .features
            .values()
            .flatten()
            .chain(
                package
                    .targets
                    .iter()
                    .flat_map(|target| &target.required_features),
            )
            .any(|feature| names_dependency(feature, key))
        || declarations
            .iter()
            .filter(|other| {
                other.condition.role().overlaps(role) && crate_name(other.key()) == crate_name(key)
            })
            .count()
            != 1
    {
        return None;
    }

    let node = workspace.nodes[package.id.as_str()];
    let mut edges = node
        .deps
        .iter()
        .filter(|edge| declaration.matches(edge, workspace.packages[edge.pkg.as_str()]));
    let edge = edges.next()?;
    let dependency = workspace.packages[edge.pkg.as_str()];
    if edges.next().is_some()
        || !valid_label(&edge.name)
        || workspace.native.contains(edge.pkg.as_str())
        || dependency
            .targets
            .iter()
            .any(|target| target.is("custom-build"))
        || declaration.uses_default_features
            && dependency.features.contains_key("default")
            && workspace.dependents[edge.pkg.as_str()].len() > 1
        || node
            .deps
            .iter()
            .filter(|other| other.name == edge.name)
            .flat_map(|other| &other.dep_kinds)
            .filter(|condition| condition.role().overlaps(role))
            .count()
            != 1
        || role != Role::Build
            && package
                .targets
                .iter()
                .any(|target| target.is_library() && crate_name(&target.name) == edge.name)
    {
        return None;
    }
    Some(edge)
}

fn unused_units(
    package: &Package<'_>,
    role: Role,
    alias: &str,
    evidence: &[MemberUnits<'_>],
) -> Option<usize> {
    let units: Vec<_> = evidence
        .iter()
        .filter_map(|members| members.get(package.id.as_str()))
        .flatten()
        .filter(|unit| {
            let target = &unit.identity.target;
            target.in_role(role) && (role != Role::Dev || unit.test || target.is("example"))
        })
        .collect();
    if units.is_empty()
        || package
            .targets
            .iter()
            .filter(|target| {
                target.in_role(role)
                    && (role != Role::Dev
                        || target.is("example")
                        || target.required_profiles().contains(&true))
            })
            .any(|target| !units.iter().any(|unit| &unit.identity.target == target))
        || units
            .iter()
            .any(|unit| !unit.unused.iter().any(|name| name == alias))
    {
        return None;
    }
    Some(units.len())
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    match review(path, bytes) {
        Ok(findings) => findings,
        Err(message) => vec![diagnostic(path, 1, 1, INVALID, Confidence::High, message)],
    }
}

fn review(path: &Path, bytes: &[u8]) -> Result<Vec<Diag>, &'static str> {
    let expected =
        "Expected a Cargo unused-dependency capture with metadata and compiler evidence.";
    if !starts_with_object(bytes) {
        return Err(expected);
    }
    let capture: Capture<'_> = serde_json::from_slice(bytes).map_err(|_| expected)?;
    if capture.schema_version != 1 {
        return Err("Unsupported Cargo unused-dependency capture version.");
    }
    if capture.configurations.is_empty() {
        return Err("The capture has no Cargo check configurations.");
    }
    let mut names = HashSet::new();
    let mut labels = Vec::new();
    let workspace = Workspace::new(&capture.metadata)?;
    let mut evidence = Vec::new();
    for config in &capture.configurations {
        if config.name.trim().is_empty()
            || config.name.chars().any(char::is_control)
            || !valid_target(&config.target)
            || config
                .features
                .iter()
                .any(|feature| !valid_feature(feature))
            || unique_set(&config.features).is_none()
            || !names.insert(&config.name)
        {
            return Err("The Cargo configuration matrix has an invalid or duplicate entry.");
        }
        evidence.push(validate_configuration(config, &workspace)?);
        labels.push(config.label());
    }
    let more = labels.len().saturating_sub(6);
    labels.truncate(6);
    if more > 0 {
        labels.push(format!("{more} more"));
    }
    let matrix_label = labels.join(", ");
    let locations = JsonLocations::new(bytes);
    let mut findings = Vec::new();
    for id in &workspace.members {
        let package = workspace.packages[id];
        let declarations: Vec<Declaration> = package
            .dependencies
            .iter()
            .map(|row| serde_json::from_str(row.get()))
            .collect::<Result<_, _>>()
            .map_err(|_| "A workspace dependency declaration in the capture is invalid.")?;
        for (declaration, row) in declarations.iter().zip(&package.dependencies) {
            let role = declaration.condition.role();
            let Some(edge) = candidate(declaration, &declarations, package, &workspace) else {
                continue;
            };
            let Some(count) = unused_units(package, role, &edge.name, &evidence) else {
                continue;
            };
            let (line, col) = locations.position(row.get());
            let units = if count == 1 {
                "the sole applicable compilation unit".into()
            } else {
                format!("all {count} applicable compilation units")
            };
            let mut finding = diagnostic(
                path,
                line,
                col,
                UNUSED,
                Confidence::Medium,
                format!(
                    "Rustc reported `{}` unused for {}@{} in {units}.",
                    edge.name, package.name, package.version
                ),
            );
            let dependency = workspace.packages[edge.pkg.as_str()];
            finding.labels.push((
                "Declaration".into(),
                format!(
                    "[{}] {} ({}@{})",
                    role.table(),
                    declaration.key(),
                    dependency.name,
                    dependency.version
                ),
            ));
            finding
                .labels
                .push(("Checked configurations".into(), matrix_label.clone()));
            finding.labels.push((
                "Review".into(),
                "Before removing the dependency, check doctests, configurations outside the capture, and intentional feature or linking effects.".into(),
            ));
            findings.push(finding);
        }
    }
    findings.sort_unstable_by_key(|finding| (finding.line, finding.col));
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn target(name: &str, kind: &str) -> Value {
        json!({
            "name": name,
            "kind": [kind],
            "src_path": format!("/workspace/{name}.rs"),
            "test": matches!(kind, "lib" | "bin" | "test")
        })
    }

    fn add_unit(
        config: &mut Value,
        target: &Value,
        test: bool,
        features: &[&str],
        externs: &[&str],
        unused: &[&str],
    ) {
        let mut artifact = json!({
            "package_id": "app",
            "target": target,
            "features": features
        });
        let mut unit = artifact.clone();
        for (key, value) in [
            ("reason", json!("compiler-artifact")),
            ("manifest_path", json!("/workspace/Cargo.toml")),
            ("fresh", json!(false)),
            ("profile", json!({ "test": test })),
        ] {
            artifact[key] = value;
        }
        unit["test"] = json!(test);
        unit["externs"] = json!(externs);
        unit["unused"] = json!(unused);
        config["artifacts"].as_array_mut().unwrap().push(artifact);
        config["units"].as_array_mut().unwrap().push(unit);
    }

    fn config() -> Value {
        json!({
            "name": "host",
            "target": "aarch64-apple-darwin",
            "default_features": true,
            "all_features": false,
            "features": [],
            "success": true,
            "artifacts": [],
            "units": []
        })
    }

    fn capture(role: Option<&str>, app_target: &Value) -> Value {
        let mut config = config();
        let roles = match role {
            Some("dev") => [&[][..], ["alias"].as_slice()],
            _ => [["alias"].as_slice(), ["alias"].as_slice()],
        };
        for (test, externs) in [false, true].into_iter().zip(roles) {
            add_unit(&mut config, app_target, test, &[], externs, externs);
        }
        json!({
            "schema_version": 1,
            "metadata": {
                "version": 1,
                "workspace_members": ["app"],
                "packages": [{
                    "id": "app",
                    "name": "app",
                    "version": "1.0.0",
                    "manifest_path": "/workspace/Cargo.toml",
                    "links": null,
                    "targets": [app_target],
                    "features": { "extra": [] },
                    "dependencies": [{
                        "name": "external",
                        "rename": "alias",
                        "optional": false,
                        "features": [],
                        "uses_default_features": true,
                        "kind": role,
                        "target": null
                    }]
                }, {
                    "id": "external",
                    "name": "external",
                    "version": "0.2.0",
                    "manifest_path": "/deps/external/Cargo.toml",
                    "links": null,
                    "targets": [target("custom_lib_name", "lib")],
                    "features": {},
                    "dependencies": []
                }],
                "resolve": {
                    "nodes": [{
                        "id": "app",
                        "deps": [{
                            "name": "alias",
                            "pkg": "external",
                            "dep_kinds": [{"kind": role, "target": null}]
                        }]
                    }, {
                        "id": "external",
                        "deps": []
                    }]
                }
            },
            "configurations": [config]
        })
    }

    fn run(capture: &Value) -> Vec<Diag> {
        scan(
            Path::new("app.cargo-unused.json"),
            &serde_json::to_vec_pretty(capture).unwrap(),
        )
    }

    #[test]
    fn flags_renamed_dependency_and_anchors_the_declaration() {
        let capture = capture(None, &target("app", "lib"));
        let findings = run(&capture);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, UNUSED);
        assert!(findings[0].line > 1);
        assert!(
            findings[0]
                .labels
                .iter()
                .any(|(_, value)| value.contains("external@0.2.0"))
        );
    }

    #[test]
    fn honors_disabled_test_harnesses_and_checks_observed_benchmarks() {
        let mut lib = target("app", "lib");
        lib["test"] = json!(false);
        let mut artifact = capture(None, &lib);
        let config = &mut artifact["configurations"][0];
        config["artifacts"].as_array_mut().unwrap().pop();
        config["units"].as_array_mut().unwrap().pop();
        assert_eq!(run(&artifact)[0].id, UNUSED);

        add_unit(
            &mut artifact["configurations"][0],
            &lib,
            true,
            &[],
            &["alias"],
            &[],
        );
        assert!(run(&artifact).is_empty());
    }

    #[test]
    fn a_single_target_or_configuration_using_the_dependency_prevents_a_finding() {
        let lib = target("app", "lib");
        let mut capture = capture(None, &lib);
        let mut feature_config = capture["configurations"][0].clone();
        feature_config["name"] = json!("extra");
        feature_config["features"] = json!(["app/extra"]);
        for artifact in feature_config["artifacts"].as_array_mut().unwrap() {
            artifact["features"] = json!(["extra"]);
        }
        for unit in feature_config["units"].as_array_mut().unwrap() {
            unit["features"] = json!(["extra"]);
        }
        feature_config["units"][1]["unused"] = json!([]);
        capture["configurations"]
            .as_array_mut()
            .unwrap()
            .push(feature_config);
        assert!(run(&capture).is_empty());

        capture["configurations"].as_array_mut().unwrap().pop();
        let binary = target("app_cli", "bin");
        capture["metadata"]["packages"][0]["targets"]
            .as_array_mut()
            .unwrap()
            .push(binary.clone());
        for test in [false, true] {
            add_unit(
                &mut capture["configurations"][0],
                &binary,
                test,
                &[],
                &["alias"],
                &[],
            );
        }
        assert!(run(&capture).is_empty());
    }

    #[test]
    fn dev_and_build_dependencies_use_their_own_compilation_roles() {
        let lib = target("app", "lib");
        let mut dev = capture(Some("dev"), &lib);
        let example = target("example", "example");
        dev["metadata"]["packages"][0]["targets"]
            .as_array_mut()
            .unwrap()
            .push(example.clone());
        add_unit(
            &mut dev["configurations"][0],
            &example,
            false,
            &[],
            &["alias"],
            &["alias"],
        );
        assert_eq!(run(&dev)[0].id, UNUSED);
        dev["configurations"][0]["units"][2]["unused"] = json!([]);
        assert!(run(&dev).is_empty());

        let mut build = capture(Some("build"), &lib);
        for unit in build["configurations"][0]["units"].as_array_mut().unwrap() {
            unit["externs"] = json!([]);
            unit["unused"] = json!([]);
        }
        let script = target("build-script-build", "custom-build");
        build["metadata"]["packages"][0]["targets"]
            .as_array_mut()
            .unwrap()
            .push(script.clone());
        add_unit(
            &mut build["configurations"][0],
            &script,
            false,
            &[],
            &["alias"],
            &["alias"],
        );
        assert_eq!(run(&build)[0].id, UNUSED);
        build["configurations"][0]["units"][2]["unused"] = json!([]);
        assert!(run(&build).is_empty());
    }

    #[test]
    fn missing_units_or_invalid_evidence_cannot_be_used() {
        let original = capture(None, &target("app", "lib"));
        let mut capture = original.clone();
        capture["configurations"][0]["units"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert_eq!(run(&capture)[0].id, INVALID);
        capture["configurations"][0]["artifacts"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert_eq!(run(&capture)[0].id, INVALID);

        let mut capture = original.clone();
        capture["configurations"][0]["units"][0]["unused"] = json!(["unknown"]);
        assert_eq!(run(&capture)[0].id, INVALID);

        let mut capture = original.clone();
        capture["configurations"][0]["artifacts"][0]["fresh"] = json!(true);
        assert_eq!(run(&capture)[0].id, INVALID);

        let mut capture = original;
        capture["configurations"][0]["success"] = json!(false);
        assert_eq!(run(&capture)[0].id, INVALID);
    }

    #[test]
    fn gated_target_without_coverage_suppresses_candidate() {
        let mut capture = capture(None, &target("app", "lib"));
        let mut gated = target("gated", "bin");
        gated["required-features"] = json!(["extra"]);
        capture["metadata"]["packages"][0]["targets"]
            .as_array_mut()
            .unwrap()
            .push(gated);
        assert!(run(&capture).is_empty());
    }

    #[test]
    fn feature_condition_and_native_effects_suppress_candidates() {
        let original = capture(None, &target("app", "lib"));
        let mut capture = original.clone();
        capture["metadata"]["packages"][0]["dependencies"][0]["optional"] = json!(true);
        assert!(run(&capture).is_empty());

        let mut capture = original.clone();
        capture["metadata"]["packages"][0]["dependencies"][0]["target"] = json!("cfg(unix)");
        assert!(run(&capture).is_empty());

        let mut capture = original.clone();
        capture["metadata"]["packages"][0]["features"]["extra"] = json!(["alias?/text"]);
        assert!(run(&capture).is_empty());

        let mut capture = original;
        capture["metadata"]["packages"][1]["links"] = json!("native_lib");
        assert!(run(&capture).is_empty());
    }
}
