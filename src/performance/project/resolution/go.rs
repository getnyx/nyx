//! Go imports belong to a file. Top-level functions belong to a package.
//! Keep lexical identities in the parsed-file pass, then join only concrete
//! package references across summaries.
mod collect;
mod packages;
pub(super) use packages::Packages;

use super::*;
use std::collections::HashSet;
use syntax::{children, peel, span, text};

type Range = (usize, usize);

enum Binding {
    Import(String),
    Declaration { name: Range, value: Option<Range> },
}

struct Entry {
    binding: Binding,
    visible: usize,
    written: bool,
}

#[derive(Default)]
pub(in crate::performance) struct GoBindings {
    package: Option<String>,
    scopes: HashMap<usize, HashMap<String, Entry>>,
    writes: HashSet<String>,
    dot_import: bool,
}

fn exact(scope: Node<'_>, (start, end): Range) -> Option<Node<'_>> {
    let node = scope.named_descendant_for_byte_range(start, end)?;
    (span(node) == (start, end)).then_some(node)
}

impl GoBindings {
    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.go.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            collect::bindings(root, bytes).unwrap_or_default()
        })
    }

    pub(in crate::performance) fn package(&self) -> Option<&str> {
        self.package.as_deref()
    }

    fn lookup<'t>(&self, at: Node<'t>, name: &str) -> Option<(Node<'t>, &Entry)> {
        std::iter::successors(Some(at), Node::parent).find_map(|scope| {
            let entry = self.scopes.get(&scope.id())?.get(name)?;
            // In `x := x` the right side still refers to the outer x.
            (at.start_byte() >= entry.visible
                || matches!(entry.binding, Binding::Declaration { name, .. } if name == span(at)))
            .then_some((scope, entry))
        })
    }

    pub(in crate::performance) fn unbound(&self, at: Node<'_>, name: &str) -> bool {
        self.package.is_some()
            && !self.dot_import
            && !self.writes.contains(name)
            && self.lookup(at, name).is_none()
    }

    pub(in crate::performance) fn unchanged(&self, at: Node<'_>, name: &str) -> bool {
        self.lookup(at, name)
            .is_some_and(|(_, entry)| !entry.written)
    }

    pub(in crate::performance) fn import(&self, at: Node<'_>, name: &str) -> Option<&str> {
        let (_, entry) = self.lookup(at, name)?;
        match &entry.binding {
            Binding::Import(path) if !entry.written => Some(path),
            _ => None,
        }
    }

    pub(in crate::performance) fn declaration<'t>(
        &self,
        at: Node<'t>,
        name: &str,
    ) -> Option<Node<'t>> {
        let (scope, entry) = self.lookup(at, name)?;
        let Binding::Declaration { name, .. } = entry.binding else {
            return None;
        };
        exact(scope, name)
    }

    pub(in crate::performance) fn initializer<'t>(
        &self,
        at: Node<'t>,
        name: &str,
    ) -> Option<Node<'t>> {
        let (scope, entry) = self.lookup(at, name)?;
        let Binding::Declaration {
            value: Some(value), ..
        } = entry.binding
        else {
            return None;
        };
        // Other files can reassign a package-level function variable.
        if entry.written || scope.kind() == "source_file" {
            return None;
        }
        exact(scope, value)
    }

    fn local_function<'t>(&self, at: Node<'t>, name: &str) -> Option<Node<'t>> {
        let (scope, entry) = self.lookup(at, name)?;
        if entry.written || scope.kind() != "source_file" {
            return None;
        }
        let Binding::Declaration { name, .. } = entry.binding else {
            return None;
        };
        exact(scope, name)?
            .parent()
            .filter(|f| f.kind() == "function_declaration")
    }

    pub(in crate::performance) fn resolves_to(
        &self,
        at: Node<'_>,
        _bytes: &[u8],
        name: &str,
        function: Node<'_>,
    ) -> bool {
        self.local_function(at, name) == Some(function)
    }

    pub(super) fn reference(&self, call: &syntax::Call<'_, '_>, bytes: &[u8]) -> Option<Reference> {
        let mut target = peel(call.function);
        for _ in 0..8 {
            match target.kind() {
                "identifier" => {
                    let name = text(target, bytes);
                    if name.is_empty() || name.len() > 256 || matches!(name, "_" | "init") {
                        return None;
                    }
                    if let Some(value) = self.initializer(target, name) {
                        target = peel(value);
                        continue;
                    }
                    // A bare call may refer to a function in another file
                    // of this package. Local values and types block it.
                    if !self.unbound(target, name) && self.local_function(target, name).is_none() {
                        return None;
                    }
                    return Some(Reference::Go {
                        module: None,
                        package: self.package()?.into(),
                        name: name.into(),
                    });
                }
                "selector_expression" => {
                    let receiver = target.child_by_field_name("operand")?;
                    if receiver.kind() != "identifier" {
                        return None;
                    }
                    let module = self.import(receiver, text(receiver, bytes))?;
                    let name = text(target.child_by_field_name("field")?, bytes);
                    if name.len() > 256 || !name.chars().next()?.is_uppercase() {
                        return None;
                    }
                    return Some(Reference::Go {
                        module: Some(module.into()),
                        package: module.rsplit('/').next()?.into(),
                        name: name.into(),
                    });
                }
                _ => return None,
            }
        }
        None
    }
}
