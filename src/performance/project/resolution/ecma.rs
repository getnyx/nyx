//! One lexical index per parsed file, shared by project calls, recursive
//! calls and API recognition. Only a function offset or an import/export
//! pair survives in a project call fact.
mod collect;

use super::*;
use std::collections::HashSet;
use syntax::{children, peel, span, text};

enum Binding {
    Declaration((usize, usize)),
    Import {
        module: String,
        exported: String,
        common_js: bool,
        type_only: bool,
    },
    Unknown,
}

#[derive(Default)]
pub(in crate::performance) struct EcmaBindings {
    // Scope IDs refer to nodes in the current tree, never to persisted facts.
    scopes: HashMap<usize, HashMap<String, Binding>>,
    exports: HashMap<u32, Vec<String>>,
    modified: HashSet<usize>,
    modified_globals: HashSet<String>,
    complete: bool,
}

pub(in crate::performance::project) fn ecma_exports(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Vec<String> {
    EcmaBindings::get(imports, function, bytes)
        .exports
        .get(&(function.start_byte() as u32))
        .cloned()
        .unwrap_or_default()
}

impl EcmaBindings {
    fn type_position(at: Node<'_>) -> bool {
        at.kind() == "type_identifier"
            || at
                .parent()
                .is_some_and(|p| p.kind() == "nested_type_identifier")
    }

    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.ecma.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            collect::bindings(root, bytes).unwrap_or_default()
        })
    }

    fn lookup<'t>(&self, at: Node<'t>, name: &str) -> Option<(Node<'t>, &Binding)> {
        let type_position = Self::type_position(at);
        std::iter::successors(Some(at), Node::parent).find_map(|scope| {
            // Type parameters shadow annotations, but leave runtime imports
            // available to expressions such as new Pool().
            if type_position
                && let Some(types) = scope.child_by_field_name("type_parameters")
                && let Some(binding) = self.scopes.get(&types.id()).and_then(|map| map.get(name))
            {
                return Some((types, binding));
            }
            let binding = self.scopes.get(&scope.id())?.get(name)?;
            Some((scope, binding))
        })
    }

    pub(in crate::performance) fn unbound(&self, at: Node<'_>, _bytes: &[u8], name: &str) -> bool {
        self.complete && !self.modified_globals.contains(name) && self.lookup(at, name).is_none()
    }

    pub(in crate::performance) fn unchanged(&self, at: Node<'_>, name: &str) -> bool {
        self.complete
            && match self.lookup(at, name) {
                Some((_, Binding::Declaration((start, _)))) => !self.modified.contains(start),
                Some((_, Binding::Import { .. })) => true,
                Some((_, Binding::Unknown)) => false,
                None => !self.modified_globals.contains(name),
            }
    }

    pub(in crate::performance) fn import(
        &self,
        at: Node<'_>,
        bytes: &[u8],
        name: &str,
    ) -> Option<(&str, &str)> {
        let (
            scope,
            Binding::Import {
                module,
                exported,
                common_js,
                type_only,
            },
        ) = self.lookup(at, name)?
        else {
            return None;
        };
        if *common_js && !self.unbound(scope, bytes, "require") {
            return None;
        }
        // Type-only imports identify annotated receivers, never factories
        // or callable helpers in the emitted program.
        if *type_only && !Self::type_position(at) {
            return None;
        }
        Some((module, exported))
    }

    pub(in crate::performance) fn declaration<'t>(
        &self,
        at: Node<'t>,
        _bytes: &[u8],
        name: &str,
    ) -> Option<Node<'t>> {
        let (scope, Binding::Declaration((start, end))) = self.lookup(at, name)? else {
            return None;
        };
        let declaration = scope.named_descendant_for_byte_range(*start, *end)?;
        (span(declaration) == (*start, *end)).then_some(declaration)
    }

    pub(in crate::performance) fn resolves_to(
        &self,
        at: Node<'_>,
        bytes: &[u8],
        name: &str,
        function: Node<'_>,
    ) -> bool {
        self.local(at, bytes, name) == Some(function.start_byte() as u32)
    }

    fn local(&self, at: Node<'_>, bytes: &[u8], name: &str) -> Option<u32> {
        match self.target(at, bytes, name, None, 8)? {
            Reference::EcmaLocal(start) => Some(start),
            _ => None,
        }
    }

    pub(super) fn reference(&self, call: &syntax::Call<'_, '_>, bytes: &[u8]) -> Option<Reference> {
        let site = call.function.parent()?;
        if call.args.kind() != "arguments"
            || site
                .children(&mut site.walk())
                .any(|child| matches!(child.kind(), "?." | "optional_chain"))
        {
            return None;
        }
        self.expression(call.function, bytes, None, 8)
    }

    fn expression(
        &self,
        expr: Node<'_>,
        bytes: &[u8],
        member: Option<&str>,
        depth: u8,
    ) -> Option<Reference> {
        let (root, member) = match expr.kind() {
            "identifier" => (expr, member),
            "member_expression"
                if member.is_none() && expr.child_by_field_name("optional_chain").is_none() =>
            {
                (
                    expr.child_by_field_name("object")?,
                    Some(text(expr.child_by_field_name("property")?, bytes)),
                )
            }
            _ => return None,
        };
        if root.kind() != "identifier" {
            return None;
        }
        self.target(root, bytes, text(root, bytes), member, depth)
    }

    fn target(
        &self,
        at: Node<'_>,
        bytes: &[u8],
        name: &str,
        member: Option<&str>,
        depth: u8,
    ) -> Option<Reference> {
        let (scope, binding) = self.lookup(at, name)?;
        if let Binding::Import {
            module,
            exported,
            common_js: false,
            type_only: false,
        } = binding
        {
            if !(module.starts_with("./") || module.starts_with("../")) {
                return None;
            }
            let export = match (exported.as_str(), member) {
                ("*", Some(member)) if member.len() <= 256 => member,
                ("*", _) | (_, Some(_)) => return None,
                (exported, None) => exported,
            };
            return Some(Reference::Ecma {
                module: module.clone(),
                exported: export.into(),
            });
        }
        let Binding::Declaration((start, end)) = binding else {
            return None;
        };
        let mut target = scope.named_descendant_for_byte_range(*start, *end)?;
        if target.kind() == "variable_declarator" {
            target = peel(target.child_by_field_name("value")?);
            if matches!(target.kind(), "identifier" | "member_expression") {
                return self.expression(target, bytes, member, depth.checked_sub(1)?);
            }
        }
        (member.is_none()
            && matches!(
                target.kind(),
                "function_declaration" | "function_expression" | "arrow_function"
            ))
        .then_some(Reference::EcmaLocal(target.start_byte() as u32))
    }
}
