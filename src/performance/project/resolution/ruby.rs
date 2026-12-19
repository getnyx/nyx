//! Resolve only direct top-level methods and singleton methods declared on
//! a known class or module. A name elsewhere in the project is insufficient
//! without a literal require_relative in this caller's file.
mod bindings;
mod classes;
pub(in crate::performance) use bindings::RubyBindings;
pub(in crate::performance::project) use classes::RubyClasses;

use super::*;
use syntax::{children, text};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::performance::project) struct RubyMethod {
    // An instance method can call Search.contains, but a value receiver
    // does not prove that a call targets this instance method.
    target: bool,
    requires: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    models: Vec<String>,
}

pub(in crate::performance::project) fn ruby_method(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
    facts: &FunctionFacts,
    reads: &[io::Source],
) -> Option<RubyMethod> {
    let bindings = RubyBindings::get(imports, function, bytes);
    if !bindings.unique(function, bytes) {
        return None;
    }
    // An override can target the model inside a helper rather than the
    // helper itself. Keep only model names from the exported query sites.
    let mut models = Vec::new();
    for read in reads {
        if read.kind != io::Kind::RubyQuery || read.input.params == 0 {
            continue;
        }
        let span = facts.operations.get(usize::from(read.op))?.span;
        let node =
            function.named_descendant_for_byte_range(span.start as usize, span.end as usize)?;
        let model = bindings::constant(node.child_by_field_name("receiver")?, bytes)?;
        // The declaration scan keys overrides by the receiver root.
        let model = model.split("::").next()?;
        if !models.iter().any(|name| name == model) {
            if models.len() >= 16 {
                return None;
            }
            models.push(model.into());
        }
    }
    Some(RubyMethod {
        target: direct(function)
            && function
                .child_by_field_name("parameters")
                .is_none_or(|params| children(params).all(|p| p.kind() == "identifier")),
        requires: bindings.requires(function),
        models,
    })
}

fn direct(function: Node<'_>) -> bool {
    match function.kind() {
        "method" => function.parent().is_some_and(|p| p.kind() == "program"),
        "singleton_method" => {
            function
                .child_by_field_name("object")
                .is_some_and(|n| n.kind() == "self")
                && function.parent().and_then(|p| p.parent()).is_some_and(|n| {
                    matches!(n.kind(), "module" | "class")
                        && n.child_by_field_name("superclass").is_none()
                })
        }
        _ => false,
    }
}

#[derive(Default)]
pub(super) struct Methods<'a> {
    targets: HashMap<(&'a str, &'a str), Option<(NodeIndex, &'a str)>>,
}

impl<'a> Methods<'a> {
    pub(super) fn new(scan: &ProjectScan<'a>, functions: &Functions<'a>) -> Self {
        let mut methods = Self::default();
        if !functions.values().any(|f| f.project.ruby_method.is_some()) {
            return methods;
        }
        // Include even cheap and unsupported definitions. A later definition
        // replaces a method regardless of its arity.
        for (key, summary) in scan.summaries.iter() {
            if summary.lang != "ruby" {
                continue;
            }
            methods
                .targets
                .entry((&summary.container, &summary.name))
                .and_modify(|slot| *slot = None)
                .or_insert_with(|| {
                    let id = *scan.graph.index.get(key)?;
                    let function = functions.get(&id)?;
                    function
                        .project
                        .ruby_method
                        .as_ref()?
                        .target
                        .then_some((id, function.path))
                });
        }
        methods
    }

    pub(super) fn resolve(
        &self,
        caller: &Function<'_>,
        owner: Option<&str>,
        name: &str,
    ) -> Option<NodeIndex> {
        let method = caller.project.ruby_method.as_ref()?;
        let &(id, target) = self.targets.get(&(owner.unwrap_or(""), name))?.as_ref()?;
        let path = Path::new(caller.path);
        (caller.path == target
            || method
                .requires
                .iter()
                .any(|s| required_file(path, s).as_deref() == Some(Path::new(target))))
        .then_some(id)
    }
}

// Resolve relative to the caller, without probing the load path, following
// aliases or escaping from the files represented in this scan.
fn required_file(caller: &Path, spec: &str) -> Option<PathBuf> {
    let mut path = caller.parent()?.to_owned();
    let mut prefix = true;
    for part in spec.split('/') {
        match part {
            "." if prefix => {}
            ".." if prefix && path.pop() => {}
            "" | "." | ".." => return None,
            _ => {
                path.push(part);
                prefix = false;
            }
        }
    }
    if prefix {
        return None;
    }
    match path.extension() {
        None => Some(path.with_extension("rb")),
        Some(ext) if ext == "rb" => Some(path),
        _ => None,
    }
}
