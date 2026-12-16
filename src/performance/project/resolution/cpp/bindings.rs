use super::*;
use std::collections::{HashSet, hash_map::Entry};

struct Declaration {
    visible: usize,
    definition: Option<usize>,
    function: CppFunction,
}

#[derive(Default)]
pub(in crate::performance) struct CppBindings {
    complete: bool,
    headers: HashSet<String>,
    macros: HashSet<String>,
    shadowed: HashSet<String>,
    locals: HashMap<usize, HashSet<String>>,
    definitions: HashMap<usize, String>,
    declarations: HashMap<String, Option<Declaration>>,
}

fn qualify(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.into()
    } else {
        format!("{namespace}::{name}")
    }
}

impl CppBindings {
    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.cpp_project.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            let mut file = Self::default();
            file.complete = root.kind() == "translation_unit"
                && !root.has_error()
                && root.descendant_count() <= 131_072
                && file.visit(root, "", None, bytes, 96).is_some();
            file
        })
    }

    pub(in crate::performance) fn header(&self, path: &str) -> bool {
        self.complete && self.headers.contains(path)
    }

    pub(in crate::performance) fn macro_name(&self, name: &str) -> bool {
        !self.complete || self.macros.contains(name)
    }

    pub(in crate::performance) fn builtin(&self, name: &str) -> bool {
        !self.macro_name(name)
            && !self.shadowed.contains(name)
            && headers::for_builtin(name).is_some_and(|path| self.header(path))
    }

    pub(in crate::performance) fn unique(&self, function: Node<'_>, _bytes: &[u8]) -> bool {
        self.definition(function).is_some()
    }

    fn declaration(&self, name: &str) -> Option<&Declaration> {
        if name.split("::").any(|part| self.macro_name(part)) {
            return None;
        }
        self.declarations.get(name)?.as_ref()
    }

    fn shadowed_in(&self, scope: usize, name: &str) -> bool {
        self.locals
            .get(&scope)
            .is_some_and(|names| names.contains(name))
    }

    pub(super) fn definition(&self, function: Node<'_>) -> Option<CppFunction> {
        let name = self.definitions.get(&function.id())?;
        let decl = self.declaration(name)?;
        (decl.definition == Some(function.id())
            && !self.shadowed_in(function.id(), name.rsplit("::").next()?))
        .then_some(decl.function)
    }

    fn visible(&self, at: Node<'_>, bytes: &[u8]) -> Option<(String, CppFunction)> {
        let caller = std::iter::successors(Some(at), Node::parent)
            .find(|n| matches!(n.kind(), "function_definition" | "lambda_expression"))?;
        self.definition(caller)?;
        let current = self.definitions.get(&caller.id())?;
        let namespace = current.rsplit_once("::").map_or("", |(ns, _)| ns);
        if at.byte_range().len() > 512 {
            return None;
        }
        let raw = declarator::spelling(at, bytes)?;
        if self.shadowed_in(caller.id(), raw.split("::").next()?) {
            return None;
        }
        let name = match at.kind() {
            "identifier" => qualify(namespace, &raw),
            // Do not guess which enclosing namespace contributes a relative
            // qualifier. A leading :: explicitly starts from global scope.
            "qualified_identifier" if namespace.is_empty() || raw.starts_with("::") => {
                raw.strip_prefix("::").unwrap_or(&raw).into()
            }
            _ => return None,
        };
        let decl = self.declaration(&name)?;
        if at.start_byte() < decl.visible {
            return None;
        }
        Some((name, decl.function))
    }

    pub(in crate::performance) fn worker(&self, at: Node<'_>, bytes: &[u8]) -> bool {
        self.visible(at, bytes)
            .is_some_and(|(_, f)| declarator::worker(f))
    }

    pub(in crate::performance::project::resolution) fn reference(
        &self,
        call: &syntax::Call<'_, '_>,
        bytes: &[u8],
    ) -> Option<Reference> {
        if call.receiver.is_some()
            || call.function.kind() == "identifier" && headers::std_overload(call.leaf)
        {
            return None;
        }
        let (name, declaration) = self.visible(call.function, bytes)?;
        Some(Reference::Cpp { name, declaration })
    }

    fn declare(&mut self, name: String, decl: Option<Declaration>) {
        if let Some(id) = decl.as_ref().and_then(|d| d.definition) {
            self.definitions.insert(id, name.clone());
        }
        let entry = match self.declarations.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(decl);
                return;
            }
            Entry::Occupied(slot) => slot.into_mut(),
        };
        // Allow compatible redeclarations and inherited internal linkage.
        // Once invalidated, a name stays invalid for the whole file.
        if let Some(old) = entry
            && let Some(new) = decl
            && old.function.signature == new.function.signature
            && (old.function.internal || !new.function.internal)
            && (old.definition.is_none() || new.definition.is_none())
        {
            old.definition = old.definition.or(new.definition);
            old.function.inline |= new.function.inline;
        } else {
            *entry = None;
        }
    }

    fn visit(
        &mut self,
        node: Node<'_>,
        namespace: &str,
        scope: Option<usize>,
        bytes: &[u8],
        depth: u8,
    ) -> Option<bool> {
        let next = depth.checked_sub(1)?;
        match node.kind() {
            // Free operators, hidden friends and conversions can replace
            // comparisons or concatenation without an explicit call site.
            "operator_name" | "operator_cast" => return None,
            "preproc_include" => {
                let path = node.child_by_field_name("path")?;
                let include = text(path, bytes);
                if node.parent()?.kind() != "translation_unit"
                    || path.kind() != "system_lib_string"
                    || !headers::known(include)
                {
                    return None;
                }
                // A later include cannot prove the library origin of an
                // earlier operation. Only retain headers in the file prelude.
                if self.definitions.is_empty() {
                    self.headers.insert(include.into());
                }
                return Some(true);
            }
            "preproc_def" | "preproc_function_def" | "preproc_call" => {
                let name = if node.kind() == "preproc_call" {
                    let directive = text(node.child_by_field_name("directive")?, bytes);
                    if !directive.ends_with("undef") {
                        return None;
                    }
                    text(node.child_by_field_name("argument")?, bytes)
                        .split_ascii_whitespace()
                        .next()?
                } else {
                    text(node.child_by_field_name("name")?, bytes)
                };
                if name.len() > 256 {
                    return None;
                }
                self.macros.insert(name.into());
                return Some(true);
            }
            "namespace_definition" => {
                let part = node.child_by_field_name("name")?;
                if part.byte_range().len() > 256 {
                    return None;
                }
                let name = declarator::spelling(part, bytes)?;
                if name
                    .split("::")
                    .any(|s| s == "std" || self.macros.contains(s))
                    || node
                        .children(&mut node.walk())
                        .any(|n| n.kind() == "inline")
                    || !direct(node)
                {
                    return None;
                }
                let namespace = qualify(namespace, &name);
                if namespace.len() > 512 {
                    return None;
                }
                return self.visit(
                    node.child_by_field_name("body")?,
                    &namespace,
                    None,
                    bytes,
                    next,
                );
            }
            "using_declaration" | "namespace_alias_definition" => {
                return scope.map(|_| true);
            }
            _ => {}
        }
        let definition = node.kind() == "function_definition";
        let inner = if definition { Some(node.id()) } else { scope };
        let mut changed = node.kind().starts_with("preproc_");
        if node.child_count() == 0 {
            return self.token_changed(node, bytes);
        }
        for child in node.children(&mut node.walk()).filter(|n| !n.is_extra()) {
            if child.is_named() {
                changed |= self.visit(child, namespace, inner, bytes, next)?;
            } else {
                changed |= self.token_changed(child, bytes)?;
            }
        }
        match node.kind() {
            "alias_declaration" | "class_specifier" | "struct_specifier" | "union_specifier"
            | "enum_specifier" | "enumerator" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.hide(text(name, bytes), namespace, scope)?;
                }
            }
            "parameter_declaration" if scope.is_none() => {}
            "declaration"
            | "function_definition"
            | "parameter_declaration"
            | "for_range_loop"
            | "type_definition" => {
                let mut cursor = node.walk();
                let mut parts = node
                    .children_by_field_name("declarator", &mut cursor)
                    .peekable();
                let mut concrete = !changed
                    && direct(node)
                    && matches!(node.kind(), "declaration" | "function_definition");
                while let Some(part) = parts.next() {
                    if part.kind().starts_with("abstract_") {
                        continue;
                    }
                    let Some(name) = declarator::name(part, bytes) else {
                        return scope.map(|_| true);
                    };
                    if concrete
                        && parts.peek().is_none()
                        && let Some(function) = declarator::signature(node, bytes)
                    {
                        self.declare(
                            qualify(namespace, name),
                            Some(Declaration {
                                visible: part.end_byte(),
                                definition: definition.then_some(node.id()),
                                function,
                            }),
                        );
                        if headers::for_builtin(name).is_some() {
                            self.shadowed.insert(name.into());
                        }
                    } else {
                        self.hide(name, namespace, scope)?;
                    }
                    concrete = false;
                }
            }
            _ => {}
        }
        Some(changed || definition && scope.is_some())
    }

    fn token_changed(&self, token: Node<'_>, bytes: &[u8]) -> Option<bool> {
        if self.macros.is_empty() || !self.macros.contains(text(token, bytes)) {
            return Some(false);
        }
        // An expansion in a body invalidates that function. Outside a body it
        // may declare an overload under a completely different identifier.
        std::iter::successors(token.parent(), Node::parent)
            .any(|n| n.kind() == "compound_statement")
            .then_some(true)
    }

    fn hide(&mut self, name: &str, namespace: &str, scope: Option<usize>) -> Option<()> {
        if name == "std" || name.len() > 256 {
            return None;
        }
        if headers::for_builtin(name).is_some() {
            self.shadowed.insert(name.into());
        }
        if let Some(scope) = scope {
            self.locals.entry(scope).or_default().insert(name.into());
        } else {
            self.declare(qualify(namespace, name), None);
        }
        Some(())
    }
}

fn direct(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| {
        p.kind() == "translation_unit"
            || p.kind() == "declaration_list"
                && p.parent()
                    .is_some_and(|n| n.kind() == "namespace_definition")
    })
}
