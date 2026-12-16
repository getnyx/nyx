//! Dependency evidence from an offline `cargo metadata --format-version 1` capture.

use super::{
    diagnostic,
    json_location::{JsonLocations, starts_with_object},
};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;

const INVALID: &str = "perf.cargo.invalid_artifact";
const DUPLICATE: &str = "perf.cargo.duplicate_dependency_version";
const SPLIT: &str = "perf.cargo.split_dependency_role";

#[derive(Deserialize)]
struct Metadata<'a> {
    version: u32,
    #[serde(borrow)]
    packages: Vec<&'a RawValue>,
    workspace_members: Vec<String>,
    resolve: Option<Resolve>,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    #[serde(deserialize_with = "Option::deserialize")]
    source: Option<String>,
    dependencies: Vec<Declaration>,
    features: HashMap<String, Vec<String>>,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
}

#[derive(Deserialize)]
struct Declaration {
    name: String,
    rename: Option<String>,
    req: String,
    optional: bool,
    uses_default_features: bool,
    features: Vec<String>,
    #[serde(flatten)]
    condition: DependencyKind,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Dependency>,
    #[serde(default)]
    features: Vec<String>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
    pkg: String,
    dep_kinds: Vec<DependencyKind>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct DependencyKind {
    #[serde(deserialize_with = "Option::deserialize")]
    kind: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    target: Option<String>,
}

impl Package {
    fn label(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    fn has_target(&self, kind: &str) -> bool {
        self.targets
            .iter()
            .any(|target| target.kind.iter().any(|value| value == kind))
    }

    fn has_normal_root_target(&self, enabled: impl Fn(&str) -> bool) -> bool {
        self.targets.iter().any(|target| {
            target.kind.iter().any(|kind| {
                matches!(
                    kind.as_str(),
                    "lib" | "rlib" | "dylib" | "cdylib" | "staticlib"
                ) || kind == "bin"
                    && target
                        .required_features
                        .iter()
                        .all(|feature| enabled(feature))
            })
        })
    }

    fn enables_feature<'a>(
        &'a self,
        requested: impl Iterator<Item = &'a str>,
        feature: &str,
    ) -> bool {
        let mut pending: Vec<_> = requested.collect();
        let mut seen = BTreeSet::new();
        while let Some(request) = pending.pop() {
            if request == feature {
                return true;
            }
            if seen.insert(request)
                && let Some(implied) = self.features.get(request)
            {
                pending.extend(implied.iter().map(String::as_str));
            }
        }
        false
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Role {
    Target = 0,
    Host = 1,
}

#[derive(Clone, Copy)]
struct Occurrence {
    package: usize,
    role: Role,
}

#[derive(Clone, Copy)]
struct Edge {
    package: usize,
    declaration: usize,
    host: bool,
}

#[derive(Clone, Copy)]
struct Incoming {
    caller: Occurrence,
    declaration: usize,
}

#[derive(Default)]
struct Paths<'a> {
    seen: bool,
    incoming: Option<Incoming>,
    features: BTreeSet<&'a str>,
}

struct Graph<'a> {
    packages: Vec<Package>,
    rows: Vec<&'a RawValue>,
    edges: Vec<Vec<Edge>>,
    roots: Vec<usize>,
}

impl<'a> Graph<'a> {
    fn new(metadata: Metadata<'a>) -> Result<Self, &'static str> {
        let resolve = metadata.resolve.ok_or(
            "Capture Cargo metadata with dependency resolution enabled using cargo metadata --format-version 1.",
        )?;
        let packages: Vec<Package> = metadata
            .packages
            .iter()
            .map(|row| serde_json::from_str(row.get()))
            .collect::<Result<_, _>>()
            .map_err(|_| "A package record in the Cargo metadata artifact is invalid.")?;
        let mut ids = HashMap::with_capacity(packages.len());
        for (index, package) in packages.iter().enumerate() {
            if package.id.is_empty()
                || !valid_label(&package.name)
                || !valid_label(&package.version)
                || ids.insert(package.id.as_str(), index).is_some()
            {
                return Err("A package record has an invalid or duplicate identity.");
            }
        }
        let package_index = |id: &str| {
            ids.get(id)
                .copied()
                .ok_or("The Cargo resolve graph references an unknown package identity.")
        };
        let by_package = |&index: &usize| {
            let package = &packages[index];
            (&package.name, &package.version, &package.id)
        };
        let mut roots = metadata
            .workspace_members
            .iter()
            .map(|id| package_index(id))
            .collect::<Result<Vec<_>, _>>()?;
        if roots.is_empty() {
            return Err("The Cargo metadata artifact has no workspace members.");
        }
        roots.sort_unstable_by_key(by_package);
        roots.dedup();
        let mut nodes = HashMap::with_capacity(resolve.nodes.len());
        let mut edges = vec![Vec::new(); packages.len()];
        for node in resolve.nodes {
            let caller = package_index(&node.id)?;
            if nodes.insert(caller, node.features).is_some() {
                return Err("The Cargo resolve graph repeats a package node.");
            }
            for dependency in node.deps {
                let package = package_index(&dependency.pkg)?;
                for kind in &dependency.dep_kinds {
                    if let Some((declaration, host)) =
                        resolve_edge(&packages[caller], &packages[package], &dependency, kind)
                    {
                        edges[caller].push(Edge {
                            package,
                            declaration,
                            host,
                        });
                    }
                }
            }
            edges[caller].sort_unstable_by_key(|edge| (by_package(&edge.package), edge.host));
        }
        if roots.iter().any(|root| !nodes.contains_key(root))
            || edges
                .iter()
                .flatten()
                .any(|edge| !nodes.contains_key(&edge.package))
        {
            return Err("The Cargo metadata artifact is missing nodes from its resolve graph.");
        }
        roots.retain(|&root| {
            let package = &packages[root];
            let features = &nodes[&root];
            package.has_normal_root_target(|required| {
                let Some((key, name)) = required.split_once('/') else {
                    return features.iter().any(|enabled| enabled == required);
                };
                // Resolved features are a union across roles and platforms. Look for a
                // request from this root before using a dependency feature as a witness.
                edges[root].iter().any(|edge| {
                    let declaration = &package.dependencies[edge.declaration];
                    if declaration.rename.as_deref().unwrap_or(&declaration.name) != key
                        || !nodes[&edge.package].iter().any(|feature| feature == name)
                    {
                        return false;
                    }
                    let dependency = &packages[edge.package];
                    let default = (declaration.uses_default_features
                        && dependency.features.contains_key("default"))
                    .then_some("default");
                    let forwarded = features
                        .iter()
                        .filter_map(|feature| package.features.get(feature))
                        .flatten()
                        .filter_map(|entry| {
                            let (alias, enabled) = entry.split_once('/')?;
                            (alias.trim_end_matches('?') == key).then_some(enabled)
                        });
                    dependency.enables_feature(
                        declaration
                            .features
                            .iter()
                            .map(String::as_str)
                            .chain(default)
                            .chain(forwarded),
                        name,
                    )
                })
            })
        });
        Ok(Self {
            packages,
            rows: metadata.packages,
            edges,
            roots,
        })
    }

    fn reachable(&self, root: usize) -> Vec<[Paths<'_>; 2]> {
        let mut reached: Vec<[Paths<'_>; 2]> = (0..self.packages.len())
            .map(|_| [Paths::default(), Paths::default()])
            .collect();
        let start = Occurrence {
            package: root,
            role: Role::Target,
        };
        let mut queue = VecDeque::from([start]);
        reached[root][Role::Target as usize].seen = true;
        while let Some(caller) = queue.pop_front() {
            for edge in &self.edges[caller.package] {
                let role = if edge.host || caller.role == Role::Host {
                    Role::Host
                } else {
                    Role::Target
                };
                let paths = &mut reached[edge.package][role as usize];
                let declaration = &self.packages[caller.package].dependencies[edge.declaration];
                paths.features.extend(
                    declaration
                        .features
                        .iter()
                        .map(String::as_str)
                        .filter(|name| valid_label(name)),
                );
                if declaration.uses_default_features
                    && self.packages[edge.package].features.contains_key("default")
                {
                    paths.features.insert("default");
                }
                if !paths.seen {
                    paths.seen = true;
                    paths.incoming = Some(Incoming {
                        caller,
                        declaration: edge.declaration,
                    });
                    queue.push_back(Occurrence {
                        package: edge.package,
                        role,
                    });
                }
            }
        }
        reached
    }

    fn path_label(&self, reached: &[[Paths<'_>; 2]], mut current: Occurrence) -> String {
        let mut labels = Vec::new();
        for _ in 0..8 {
            labels.push(self.packages[current.package].label());
            let Some(incoming) = reached[current.package][current.role as usize].incoming else {
                return labels.into_iter().rev().collect::<Vec<_>>().join(" → ");
            };
            current = incoming.caller;
        }
        labels.push("…".into());
        labels.into_iter().rev().collect::<Vec<_>>().join(" → ")
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.chars().all(|character| {
            character.is_alphanumeric() || matches!(character, '-' | '_' | '.' | '+')
        })
}

fn resolve_edge(
    caller: &Package,
    package: &Package,
    dependency: &Dependency,
    kind: &DependencyKind,
) -> Option<(usize, bool)> {
    // The metadata graph can include all platforms and the union of features from multiple
    // contexts. Unconditional, non-optional manifest edges give a conservative witness.
    if kind.target.is_some() {
        return None;
    }
    let host = match kind.kind.as_deref() {
        None => package.has_target("proc-macro"),
        Some("build") if caller.has_target("custom-build") => true,
        _ => return None,
    };
    let mut declarations = caller.dependencies.iter().enumerate().filter(|(_, entry)| {
        entry.name == package.name
            && &entry.condition == kind
            && match &entry.rename {
                Some(alias) => {
                    alias == &dependency.name || alias.replace('-', "_") == dependency.name
                }
                None => package
                    .targets
                    .iter()
                    .any(|target| target.name == dependency.name),
            }
    });
    let (index, declaration) = declarations.next()?;
    (!declaration.optional && declarations.next().is_none()).then_some((index, host))
}

type Release = [u64; 3];

fn stable_release(version: &str) -> Option<Release> {
    let (major, rest) = version.split_once('.')?;
    let (minor, patch) = rest.split_once('.')?;
    let component = |value: &str| {
        (value.as_bytes().iter().all(u8::is_ascii_digit)
            && (value.len() == 1 || !value.starts_with('0')))
        .then(|| value.parse().ok())
        .flatten()
    };
    Some([component(major)?, component(minor)?, component(patch)?])
}

fn compatible_release_line([major, minor, patch]: Release) -> Release {
    match (major, minor) {
        (0, 0) => [0, 0, patch],
        (0, _) => [0, minor, 0],
        _ => [major, 0, 0],
    }
}

fn version_groups(packages: &[Package]) -> Vec<Vec<usize>> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (index, package) in packages.iter().enumerate() {
        if let Some(source) = &package.source
            && (source.starts_with("registry+") || source.starts_with("sparse+"))
            && let Some(release) = stable_release(&package.version)
        {
            groups
                .entry((&package.name, source))
                .or_default()
                .push((release, index));
        }
    }
    groups
        .into_values()
        .filter_map(|mut group| {
            group.sort_unstable();
            if group.len() < 2
                || group.windows(2).any(|pair| {
                    compatible_release_line(pair[0].0) == compatible_release_line(pair[1].0)
                })
            {
                return None;
            }
            Some(group.into_iter().map(|(_, index)| index).collect())
        })
        .collect()
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    match review(path, bytes) {
        Ok(findings) => findings,
        Err(message) => vec![diagnostic(path, 1, 1, INVALID, Confidence::High, message)],
    }
}

fn review(path: &Path, bytes: &[u8]) -> Result<Vec<Diag>, &'static str> {
    let expected = "Expected a Cargo metadata artifact with packages and a resolve graph.";
    if !starts_with_object(bytes) {
        return Err(expected);
    }
    let metadata: Metadata<'_> = serde_json::from_slice(bytes).map_err(|_| expected)?;
    if metadata.version != 1 {
        return Err("Unsupported Cargo metadata artifact version.");
    }
    let graph = Graph::new(metadata)?;
    let locations = JsonLocations::new(bytes);
    let groups = version_groups(&graph.packages);
    let mut versions = vec![None; groups.len()];
    let mut split = BTreeMap::new();
    for &root in &graph.roots {
        let reached = graph.reachable(root);
        for (group, result) in groups.iter().zip(&mut versions) {
            let present: Vec<_> = group
                .iter()
                .copied()
                .filter(|&index| reached[index][Role::Target as usize].incoming.is_some())
                .collect();
            if present.len() >= 2
                && result
                    .as_ref()
                    .is_none_or(|(count, _)| present.len() > *count)
            {
                let finding = duplicate_finding(path, &locations, &graph, &reached, root, &present);
                *result = Some((present.len(), finding));
            }
        }
        for (index, [target, host]) in reached.iter().enumerate() {
            if target.incoming.is_some()
                && host.incoming.is_some()
                && target.features != host.features
            {
                split.entry(index).or_insert_with(|| {
                    split_finding(path, &locations, &graph, &reached, root, index)
                });
            }
        }
    }
    let mut findings: Vec<_> = versions
        .into_iter()
        .flatten()
        .map(|(_, finding)| finding)
        .chain(split.into_values())
        .collect();
    findings.sort_unstable_by(|a, b| (a.line, a.col, &a.id).cmp(&(b.line, b.col, &b.id)));
    Ok(findings)
}

fn duplicate_finding(
    path: &Path,
    locations: &JsonLocations<'_>,
    graph: &Graph<'_>,
    reached: &[[Paths<'_>; 2]],
    root: usize,
    present: &[usize],
) -> Diag {
    let (line, col) = locations.position(graph.rows[present[0]].get());
    let name = &graph.packages[present[0]].name;
    let mut finding = diagnostic(
        path,
        line,
        col,
        DUPLICATE,
        Confidence::High,
        format!(
            "{} reaches {} SemVer-incompatible releases of {name} through regular dependency paths.",
            graph.packages[root].label(),
            present.len(),
        ),
    );
    for &package in present {
        let label = graph.path_label(
            reached,
            Occurrence {
                package,
                role: Role::Target,
            },
        );
        finding.labels.push(("Dependency path".into(), label));
        if let Some(incoming) = reached[package][Role::Target as usize].incoming {
            let caller = &graph.packages[incoming.caller.package];
            let requirement = &caller.dependencies[incoming.declaration].req;
            if !requirement.is_empty()
                && requirement.chars().all(|character| {
                    character.is_ascii_alphanumeric() || " .-+^~*=<>,".contains(character)
                })
            {
                finding.labels.push((
                    "Manifest requirement".into(),
                    format!("{} requires {name} {requirement}", caller.label()),
                ));
            }
        }
    }
    finding.labels.push((
        "Review".into(),
        "Check whether the callers of the older releases can move to one supported release line. Use Cargo timings to measure build impact.".into(),
    ));
    finding
}

fn split_finding(
    path: &Path,
    locations: &JsonLocations<'_>,
    graph: &Graph<'_>,
    reached: &[[Paths<'_>; 2]],
    root: usize,
    package: usize,
) -> Diag {
    let (line, col) = locations.position(graph.rows[package].get());
    let mut finding = diagnostic(
        path,
        line,
        col,
        SPLIT,
        Confidence::Medium,
        format!(
            "{} reaches {} through target and host dependency paths with different feature requests.",
            graph.packages[root].label(),
            graph.packages[package].label(),
        ),
    );
    for (role, label) in [(Role::Target, "Target"), (Role::Host, "Host")] {
        let path = graph.path_label(reached, Occurrence { package, role });
        let features: Vec<_> = reached[package][role as usize]
            .features
            .iter()
            .copied()
            .collect();
        let features = if features.is_empty() {
            "none".into()
        } else {
            features.join(", ")
        };
        finding
            .labels
            .push((format!("{label} dependency path"), path));
        finding
            .labels
            .push((format!("{label} explicit features"), features));
    }
    finding.labels.push((
        "Review".into(),
        "Cargo can compile distinct host and target units for the same package. Check the feature requirements and capture a representative build with Cargo timings.".into(),
    ));
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const APP: &str = "path+file:///private/workspace#app@0.1.0";
    const OTHER_APP: &str = "path+file:///private/workspace/other#other@0.1.0";
    const LEGACY: &str = "opaque-id-for-first-caller";
    const MODERN: &str = "opaque-id-for-second-caller";
    const OLD_SHARED: &str = "opaque-id-for-shared-0.9.5";
    const NEW_SHARED: &str = "opaque-id-for-shared-0.10.2";
    const REGISTRY: &str = "registry+https://private.registry.example/index";

    fn edge(
        package: &str,
        name: &str,
        req: &str,
        kind: Option<&str>,
        features: &[&str],
    ) -> (Value, Value) {
        (
            json!({
                "name": name,
                "kind": kind,
                "target": null,
                "req": req,
                "optional": false,
                "uses_default_features": false,
                "features": features,
            }),
            json!({
                "name": name.replace('-', "_"),
                "pkg": package,
                "dep_kinds": [{"kind": kind, "target": null}],
            }),
        )
    }

    fn package(
        id: &str,
        name: &str,
        version: &str,
        kinds: &[&str],
        dependencies: Vec<(Value, Value)>,
    ) -> (Value, Value) {
        let (declarations, edges): (Vec<_>, Vec<_>) = dependencies.into_iter().unzip();
        let source = (!id.starts_with("path+")).then_some(REGISTRY);
        let targets: Vec<_> = kinds
            .iter()
            .map(|kind| json!({"kind": [kind], "name":name.replace('-', "_")}))
            .collect();
        (
            json!({
                "id": id,
                "name": name,
                "version": version,
                "source": source,
                "features": {"default": ["std"], "std": [], "derive": []},
                "targets": targets,
                "dependencies": declarations,
                "manifest_path": "/private/workspace/Cargo.toml",
                "metadata": {"private-payload": "private-build-metadata"},
            }),
            json!({"id": id, "deps": edges}),
        )
    }

    fn artifact(members: &[&str], packages: Vec<(Value, Value)>) -> Value {
        let (packages, nodes): (Vec<_>, Vec<_>) = packages.into_iter().unzip();
        json!({"version": 1, "packages": packages, "workspace_members": members, "resolve": {"nodes": nodes}})
    }

    fn duplicate_artifact() -> Value {
        let (mut legacy, mut renamed) = edge(LEGACY, "legacy-wrapper", "^1", None, &[]);
        legacy["rename"] = json!("legacy-alias");
        renamed["name"] = json!("legacy_alias");
        artifact(
            &[APP],
            vec![
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &["bin"],
                    vec![
                        (legacy, renamed),
                        edge(MODERN, "modern-wrapper", "^1", None, &[]),
                    ],
                ),
                package(
                    LEGACY,
                    "legacy-wrapper",
                    "1.1.0",
                    &["lib"],
                    vec![edge(OLD_SHARED, "shared", "^0.9", None, &[])],
                ),
                package(
                    MODERN,
                    "modern-wrapper",
                    "1.2.0",
                    &["lib"],
                    vec![edge(NEW_SHARED, "shared", "^0.10", None, &[])],
                ),
                package(OLD_SHARED, "shared", "0.9.5", &["lib"], vec![]),
                package(NEW_SHARED, "shared", "0.10.2", &["lib"], vec![]),
            ],
        )
    }

    fn role_artifact() -> Value {
        artifact(
            &[APP],
            vec![
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &["bin", "custom-build"],
                    vec![
                        edge(NEW_SHARED, "shared", "^0.10", None, &["std"]),
                        edge(MODERN, "derive-helper", "^1", None, &[]),
                    ],
                ),
                package(
                    MODERN,
                    "derive-helper",
                    "1.2.0",
                    &["proc-macro"],
                    vec![edge(NEW_SHARED, "shared", "^0.10", None, &["derive"])],
                ),
                package(NEW_SHARED, "shared", "0.10.2", &["lib"], vec![]),
            ],
        )
    }

    fn scan_artifact(metadata: &Value) -> Vec<Diag> {
        let bytes = serde_json::to_vec_pretty(metadata).unwrap();
        scan(Path::new("build.cargo-metadata.json"), &bytes)
    }

    #[test]
    fn duplicate_releases_show_root_paths_requirements_and_artifact_position() {
        let metadata = duplicate_artifact();
        let findings = scan_artifact(&metadata);
        let [finding] = findings.as_slice() else {
            panic!("expected one duplicate finding, got {findings:?}");
        };
        assert_eq!(finding.id, DUPLICATE);
        assert_eq!(finding.confidence, Some(Confidence::High));
        let raw = serde_json::to_string_pretty(&metadata).unwrap();
        assert_eq!(raw.lines().nth(finding.line - 1).unwrap().trim(), "{");
        assert!(finding.line > 1);
        assert!(finding.labels.contains(&(
            "Dependency path".into(),
            "app@0.1.0 → legacy-wrapper@1.1.0 → shared@0.9.5".into(),
        )));
        assert!(finding.labels.contains(&(
            "Dependency path".into(),
            "app@0.1.0 → modern-wrapper@1.2.0 → shared@0.10.2".into(),
        )));
        assert!(finding.labels.contains(&(
            "Manifest requirement".into(),
            "legacy-wrapper@1.1.0 requires shared ^0.9".into(),
        )));
        let output = serde_json::to_string(finding).unwrap();
        for private in [
            "/private/workspace",
            REGISTRY,
            "private-build-metadata",
            LEGACY,
        ] {
            assert!(!output.contains(private));
        }
    }

    #[test]
    fn excludes_conditional_optional_dev_host_and_unreachable_branches() {
        let original = duplicate_artifact();
        let mut conditional = original.clone();
        conditional["packages"][1]["dependencies"][0]["target"] = json!("cfg(windows)");
        conditional["resolve"]["nodes"][1]["deps"][0]["dep_kinds"][0]["target"] =
            json!("cfg(windows)");
        assert!(scan_artifact(&conditional).is_empty());

        let mut optional = original.clone();
        optional["packages"][1]["dependencies"][0]["optional"] = json!(true);
        assert!(scan_artifact(&optional).is_empty());

        let mut dev = original.clone();
        dev["packages"][0]["dependencies"][0]["kind"] = json!("dev");
        dev["resolve"]["nodes"][0]["deps"][0]["dep_kinds"][0]["kind"] = json!("dev");
        assert!(scan_artifact(&dev).is_empty());

        let mut host = original.clone();
        host["packages"][1]["targets"][0]["kind"] = json!(["proc-macro"]);
        assert!(scan_artifact(&host).is_empty());

        let mut unreachable = original;
        unreachable["resolve"]["nodes"][0]["deps"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        assert!(scan_artifact(&unreachable).is_empty());
    }

    #[test]
    fn reviews_a_required_feature_when_enabled_in_the_captured_graph() {
        let mut metadata = duplicate_artifact();
        metadata["packages"][0]["targets"][0]["required-features"] = json!(["std"]);
        assert!(scan_artifact(&metadata).is_empty());
        metadata["resolve"]["nodes"][0]["features"] = json!(["std"]);
        assert_eq!(scan_artifact(&metadata)[0].id, DUPLICATE);
    }

    #[test]
    fn reviews_binary_gated_by_an_enabled_dependency_feature() {
        let mut metadata = duplicate_artifact();
        metadata["packages"][0]["targets"][0]["required-features"] = json!(["legacy-alias/std"]);
        metadata["packages"][0]["dependencies"][0]["uses_default_features"] = json!(true);
        metadata["resolve"]["nodes"][1]["features"] = json!(["default", "std"]);
        assert_eq!(scan_artifact(&metadata)[0].id, DUPLICATE);

        metadata["packages"][0]["dependencies"][0]["uses_default_features"] = json!(false);
        assert!(scan_artifact(&metadata).is_empty());

        metadata["packages"][0]["features"]["forward"] = json!(["legacy-alias?/std"]);
        metadata["resolve"]["nodes"][0]["features"] = json!(["forward"]);
        assert_eq!(scan_artifact(&metadata)[0].id, DUPLICATE);
    }

    #[test]
    fn requires_a_common_workspace_member_and_same_resolved_source() {
        let mut separate = duplicate_artifact();
        let (member, node) = package(
            OTHER_APP,
            "other-app",
            "0.1.0",
            &["bin"],
            vec![edge(LEGACY, "legacy-wrapper", "^1", None, &[])],
        );
        separate["resolve"]["nodes"][0]["deps"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        separate["workspace_members"] = json!([APP, OTHER_APP]);
        separate["packages"].as_array_mut().unwrap().push(member);
        separate["resolve"]["nodes"]
            .as_array_mut()
            .unwrap()
            .push(node);
        assert!(scan_artifact(&separate).is_empty());

        let mut other_source = duplicate_artifact();
        other_source["packages"][4]["source"] = json!("registry+https://other.registry.example");
        assert!(scan_artifact(&other_source).is_empty());

        let mut path_dependencies = duplicate_artifact();
        path_dependencies["packages"][3]["source"] = Value::Null;
        path_dependencies["packages"][4]["source"] = Value::Null;
        assert!(scan_artifact(&path_dependencies).is_empty());

        let mut alternate_source = duplicate_artifact();
        for source in [
            "git+https://example.test/repository#revision",
            "sparse+https://example.test/",
        ] {
            alternate_source["packages"][3]["source"] = json!(source);
            alternate_source["packages"][4]["source"] = json!(source);
            assert_eq!(
                scan_artifact(&alternate_source).len(),
                usize::from(source.starts_with("sparse+"))
            );
        }
    }

    #[test]
    fn omits_versions_from_the_same_cargo_compatibility_line() {
        let mut compatible = duplicate_artifact();
        compatible["packages"][4]["version"] = json!("0.9.12");
        assert!(scan_artifact(&compatible).is_empty());

        compatible["packages"][3]["version"] = json!("0.0.5");
        compatible["packages"][4]["version"] = json!("0.0.12");
        assert_eq!(scan_artifact(&compatible)[0].id, DUPLICATE);
    }

    #[test]
    fn distinguishes_transitive_proc_macro_and_target_feature_requests() {
        let items = scan_artifact(&role_artifact());
        let [finding] = items.as_slice() else {
            panic!("expected one split-role finding, got {items:?}");
        };
        assert_eq!(finding.id, SPLIT);
        assert_eq!(finding.confidence, Some(Confidence::Medium));
        assert!(finding.labels.contains(&(
            "Host dependency path".into(),
            "app@0.1.0 → derive-helper@1.2.0 → shared@0.10.2".into(),
        )));
        assert!(
            finding
                .labels
                .contains(&("Target explicit features".into(), "std".into()))
        );
        assert!(
            finding
                .labels
                .contains(&("Host explicit features".into(), "derive".into()))
        );
    }

    #[test]
    fn requires_build_script_for_build_edge_and_skips_matching_feature_requests() {
        let mut build = role_artifact();
        build["packages"][1]["targets"][0]["kind"] = json!(["lib"]);
        build["packages"][0]["dependencies"][1]["kind"] = json!("build");
        build["resolve"]["nodes"][0]["deps"][1]["dep_kinds"][0]["kind"] = json!("build");
        assert_eq!(scan_artifact(&build)[0].id, SPLIT);

        build["packages"][0]["targets"]
            .as_array_mut()
            .unwrap()
            .remove(1);
        assert!(scan_artifact(&build).is_empty());

        let mut matching = role_artifact();
        matching["packages"][1]["dependencies"][0]["features"] = json!(["std"]);
        assert!(scan_artifact(&matching).is_empty());
    }

    #[test]
    fn role_split_requires_matching_exact_cargo_package_identity() {
        let mut split = role_artifact();
        let (other, node) = package(OLD_SHARED, "shared", "0.10.2", &["lib"], vec![]);
        split["packages"].as_array_mut().unwrap().push(other);
        split["packages"][3]["source"] = json!("registry+https://other.registry.example");
        split["resolve"]["nodes"].as_array_mut().unwrap().push(node);
        split["resolve"]["nodes"][1]["deps"][0]["pkg"] = json!(OLD_SHARED);
        assert!(scan_artifact(&split).is_empty());
    }

    #[test]
    fn invalid_metadata_reports_without_echoing_the_graph() {
        let mut no_resolve = duplicate_artifact();
        no_resolve["resolve"] = Value::Null;
        assert_eq!(scan_artifact(&no_resolve)[0].id, INVALID);

        let mut broken_edge = duplicate_artifact();
        broken_edge["resolve"]["nodes"][0]["deps"][0]["pkg"] = json!("private-unknown-id");
        let findings = scan_artifact(&broken_edge);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, INVALID);
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("private-unknown-id")
        );
    }
}
