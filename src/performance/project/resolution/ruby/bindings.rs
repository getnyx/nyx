//! Source identity is local to this parse. Only method names and bounded,
//! literal imports survive into the project snapshot.
use super::*;
use std::collections::HashSet;

#[derive(Default)]
pub(in crate::performance) struct RubyBindings {
    complete: bool,
    classes: HashMap<String, Option<usize>>,
    methods: HashMap<usize, HashMap<String, Option<usize>>>,
    models: HashSet<String>,
    bound: HashSet<String>,
    // Both module A::B and module A; module B can shadow a bare B inside A.
    nested: HashSet<String>,
    replaced: HashSet<String>,
    dynamic: HashSet<usize>,
    requires: Vec<(usize, String)>,
}

fn name<'a>(n: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let s = text(n.child_by_field_name("name")?, bytes);
    (!s.is_empty() && s.len() <= 256).then_some(s)
}

pub(super) fn constant<'a>(n: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    if !matches!(n.kind(), "constant" | "scope_resolution") {
        return None;
    }
    let raw = text(n, bytes);
    let path = raw.strip_prefix("::").unwrap_or(raw);
    (path.len() <= 512
        && path.split("::").all(|p| {
            p.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }))
    .then_some(path)
}

fn owner(n: Node<'_>) -> Option<Node<'_>> {
    let body = n.parent()?;
    match body.kind() {
        "program" => Some(body),
        "body_statement" => body
            .parent()
            .filter(|n| matches!(n.kind(), "module" | "class")),
        _ => None,
    }
}

fn import<'a>(call: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    if call.parent()?.kind() != "program"
        || call.child_by_field_name("receiver").is_some()
        || call.child_by_field_name("block").is_some()
    {
        return None;
    }
    let mut args = children(call.child_by_field_name("arguments")?);
    let arg = args.next()?;
    if args.next().is_some() || arg.kind() != "string" {
        return None;
    }
    let literal = text(arg, bytes);
    let quote = literal.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    let path = literal.strip_prefix(quote)?.strip_suffix(quote)?;
    (!path.is_empty()
        && path.len() <= 256
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b)))
    .then_some(path)
}

impl RubyBindings {
    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.ruby_project.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            let mut file = Self::default();
            file.complete = root.kind() == "program"
                && !root.has_error()
                && root.descendant_count() <= 131_072
                && file.visit(root, root, bytes, 96).is_some();
            file
        })
    }

    pub(in crate::performance) fn builtin(&self, name: &str) -> bool {
        self.complete && !self.bound.contains(name) && !self.replaced.contains(name)
    }

    pub(in crate::performance) fn active_record_model(&self, name: &str) -> bool {
        let valid = |model: &str| {
            self.models.contains(model)
                && !self.replaced.contains(model)
                && !self.nested.contains(model)
                && self
                    .classes
                    .get(model)
                    .copied()
                    .flatten()
                    .is_some_and(|id| !self.dynamic.contains(&id))
        };
        self.complete
            && self.builtin("ActiveRecord")
            && valid(name)
            && (self.builtin("ApplicationRecord") || valid("ApplicationRecord"))
    }

    pub(in crate::performance) fn unique(&self, function: Node<'_>, bytes: &[u8]) -> bool {
        if !self.complete || !matches!(function.kind(), "method" | "singleton_method") {
            return false;
        }
        let Some(scope) = owner(function) else {
            return false;
        };
        // Top-level definitions are private instance methods of Object.
        // A reopened Object can install a different implementation.
        (scope.kind() != "program" || self.builtin("Object"))
            && self.scope(scope, bytes).is_some()
            && self
                .methods
                .get(&scope.id())
                .and_then(|methods| methods.get(name(function, bytes)?))
                == Some(&Some(function.id()))
    }

    fn scope(&self, mut scope: Node<'_>, bytes: &[u8]) -> Option<String> {
        let mut parts = Vec::new();
        loop {
            if self.dynamic.contains(&scope.id()) {
                return None;
            }
            if scope.kind() == "program" {
                break;
            }
            let part = name(scope, bytes)?;
            if self.classes.get(part) != Some(&Some(scope.id())) || self.replaced.contains(part) {
                return None;
            }
            parts.push(part);
            scope = owner(scope)?;
        }
        parts.reverse();
        let path = parts.join("::");
        (path.len() <= 512).then_some(path)
    }

    pub(super) fn requires(&self, at: Node<'_>) -> Vec<String> {
        if !self.builtin("require_relative") {
            return Vec::new();
        }
        self.requires
            .iter()
            .take_while(|(end, _)| *end <= at.start_byte())
            .map(|(_, path)| path.clone())
            .collect()
    }

    pub(in crate::performance) fn resolves_to(
        &self,
        call: &syntax::Call<'_, '_>,
        bytes: &[u8],
        target: Node<'_>,
    ) -> bool {
        let Some(Reference::Ruby {
            owner: qualified,
            name: called,
        }) = self.reference(call, bytes)
        else {
            return false;
        };
        direct(target)
            && self.unique(target, bytes)
            && name(target, bytes) == Some(called.as_str())
            && owner(target).and_then(|n| self.scope(n, bytes)).as_deref()
                == Some(qualified.as_deref().unwrap_or(""))
    }

    pub(in crate::performance::project::resolution) fn reference(
        &self,
        call: &syntax::Call<'_, '_>,
        bytes: &[u8],
    ) -> Option<Reference> {
        let site = call.function.parent()?;
        if call.function.kind() != "identifier"
            || call.leaf.is_empty()
            || call.leaf.len() > 256
            || site.child_by_field_name("block").is_some()
            || site
                .child_by_field_name("operator")
                .is_some_and(|op| text(op, bytes) != ".")
        {
            return None;
        }
        crate::performance::ruby::args(call.args)?;
        let caller = std::iter::successors(Some(site), Node::parent)
            .find(|n| matches!(n.kind(), "method" | "singleton_method"))?;
        if !self.unique(caller, bytes) {
            return None;
        }
        let qualified = if let Some(receiver) = call.receiver.filter(|r| r.kind() != "self") {
            let path = constant(receiver, bytes)?;
            // Lexical constants and inherited constants can shadow a
            // global even if the selected method has no other body.
            let first = path.split("::").next()?;
            if path.split("::").any(|p| self.replaced.contains(p))
                || !text(receiver, bytes).starts_with("::")
                    && (owner(caller)?.child_by_field_name("superclass").is_some()
                        || self.nested.contains(first)
                        || self.classes.get(first).is_some_and(|id| id.is_none()))
            {
                return None;
            }
            Some(path.to_owned())
        } else {
            if !direct(caller) {
                return None;
            }
            let path = self.scope(owner(caller)?, bytes)?;
            (!path.is_empty()).then_some(path)
        };
        Some(Reference::Ruby {
            owner: qualified,
            name: call.leaf.into(),
        })
    }

    fn replace(&mut self, node: Node<'_>, scope: Node<'_>, bytes: &[u8]) {
        if let Some(path) = constant(node, bytes) {
            self.replaced.extend(path.split("::").map(str::to_owned));
        } else {
            self.dynamic.insert(scope.id());
        }
    }

    fn visit<'t>(
        &mut self,
        node: Node<'t>,
        mut scope: Node<'t>,
        bytes: &[u8],
        depth: u8,
    ) -> Option<()> {
        let next = depth.checked_sub(1)?;
        match node.kind() {
            "module" | "class" => {
                let path = constant(node.child_by_field_name("name")?, bytes)?;
                self.bound.extend(path.split("::").map(str::to_owned));
                if scope.kind() != "program" || path.contains("::") {
                    self.nested.insert(path.rsplit("::").next()?.into());
                }
                self.classes
                    .entry(path.into())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(node.id()));
                if node.parent()?.kind() == "program"
                    && node.kind() == "class"
                    && node
                        .child_by_field_name("superclass")
                        .and_then(|n| children(n).next())
                        .and_then(|n| constant(n, bytes))
                        .is_some_and(|base| {
                            matches!(base, "ApplicationRecord" | "ActiveRecord::Base")
                        })
                    && node
                        .child_by_field_name("body")
                        .is_none_or(|body| !children(body).any(|n| n.kind() == "singleton_method"))
                {
                    self.models.insert(path.into());
                }
                scope = node;
            }
            "method" | "singleton_method" => {
                let method = name(node, bytes)?;
                self.bound.insert(method.into());
                if let Some(object) = node.child_by_field_name("object")
                    && object.kind() != "self"
                {
                    self.replace(object, scope, bytes);
                }
                self.methods
                    .entry(scope.id())
                    .or_default()
                    .entry(method.into())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(node.id()));
            }
            "assignment" | "operator_assignment" => {
                let mut lhs = vec![node.child_by_field_name("left")?];
                while let Some(n) = lhs.pop() {
                    match n.kind() {
                        "constant" | "scope_resolution" => self.replace(n, scope, bytes),
                        "left_assignment_list"
                        | "destructured_left_assignment"
                        | "rest_assignment" => {
                            lhs.extend(children(n));
                        }
                        _ => {}
                    }
                }
            }
            "singleton_class" => self.replace(node.child_by_field_name("value")?, scope, bytes),
            "alias" | "undef" => {
                self.dynamic.insert(scope.id());
            }
            "call" => match node.child_by_field_name("method").map(|m| text(m, bytes)) {
                Some("require_relative") => {
                    if let Some(path) = import(node, bytes)
                        && self.requires.len() < 16
                    {
                        self.requires.push((node.end_byte(), path.into()));
                    }
                }
                Some(
                    "private_class_method"
                    | "module_function"
                    | "include"
                    | "using"
                    | "memoize"
                    | "autoload",
                ) => {
                    self.replace(
                        node.child_by_field_name("receiver").unwrap_or(scope),
                        scope,
                        bytes,
                    );
                }
                Some(_)
                    if classes::changes_lookup(
                        &bytes[node.child_by_field_name("method")?.start_byte()..node.end_byte()],
                    ) =>
                {
                    self.replace(
                        node.child_by_field_name("receiver").unwrap_or(scope),
                        scope,
                        bytes,
                    );
                }
                _ => {}
            },
            _ => {}
        }
        for child in children(node) {
            self.visit(child, scope, bytes, next)?;
        }
        Some(())
    }
}
