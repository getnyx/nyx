use super::*;

type Aliases = HashMap<String, Option<(usize, String)>>;

#[derive(Default)]
struct Scope {
    start: usize,
    namespace: String,
    functions: Aliases,
    classes: Aliases,
}

#[derive(Default)]
pub(in crate::performance) struct PhpNames {
    scopes: Vec<Scope>,
    // None means a duplicate. Include conditional and nested declarations
    // as blockers even though only unconditional bodies can be targets.
    functions: HashMap<String, Option<usize>>,
    classes: HashMap<String, Option<usize>>,
    methods: HashMap<(usize, String), Option<usize>>,
}

pub(in crate::performance) fn php_namespace(
    function: Node<'_>,
    bytes: &[u8],
    imports: &Imports<'_>,
) -> Option<String> {
    Some(
        PhpNames::get(imports, function, bytes)
            .scope(function)?
            .namespace
            .clone(),
    )
}

fn path(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let raw = text(node, bytes);
    if raw.is_empty()
        || raw.len() > 512
        || !raw
            .bytes()
            .all(|b| !b.is_ascii() || b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\\'))
    {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

fn top_level(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| {
        p.kind() == "program"
            || p.kind() == "compound_statement"
                && p.parent()
                    .is_some_and(|n| n.kind() == "namespace_definition")
    })
}

impl Scope {
    fn import(&mut self, item: Node<'_>, bytes: &[u8]) -> Option<()> {
        let (prefix, clauses, common) = if let Some(group) = item.child_by_field_name("body") {
            (path(children(item).next()?, bytes)?, group, item)
        } else {
            // In 'use function A\f, B\g' the type lives on the first clause.
            (String::new(), item, children(item).next()?)
        };
        let default_kind = common.child_by_field_name("type");
        for clause in children(clauses) {
            if clause.kind() != "namespace_use_clause" {
                return None;
            }
            let kind = clause.child_by_field_name("type").or(default_kind);
            let table = match kind.map(|n| n.kind()) {
                Some("function") => &mut self.functions,
                Some("const") => continue,
                None => &mut self.classes,
                _ => return None,
            };
            let name = path(children(clause).next()?, bytes)?;
            let target = qualify(&prefix, name.trim_start_matches('\\'))?;
            let alias = if let Some(alias) = clause.child_by_field_name("alias") {
                path(alias, bytes)?
            } else {
                target.rsplit('\\').next()?.to_owned()
            };
            table
                .entry(alias)
                .and_modify(|slot| *slot = None)
                .or_insert(Some((item.end_byte(), target)));
        }
        Some(())
    }
}

impl PhpNames {
    pub(in crate::performance) fn get<'a>(
        imports: &'a Imports<'_>,
        at: Node<'_>,
        bytes: &[u8],
    ) -> &'a Self {
        imports.php.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            Self::collect(root, bytes).unwrap_or_default()
        })
    }

    fn collect(root: Node<'_>, bytes: &[u8]) -> Option<Self> {
        if root.kind() != "program" || root.has_error() || root.descendant_count() > 131_072 {
            return None;
        }
        let mut file = Self::default();
        file.scopes.push(Scope::default());
        // Each namespace declaration, including a repeated namespace,
        // starts a fresh import table. The two PHP syntaxes differ in
        // whether later declarations are children or siblings.
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            match node.kind() {
                "namespace_definition" => {
                    let namespace = match node.child_by_field_name("name") {
                        Some(name) => path(name, bytes)?,
                        None => String::new(),
                    };
                    file.scopes.push(Scope {
                        start: node.start_byte(),
                        namespace,
                        ..Scope::default()
                    });
                }
                "namespace_use_declaration" => file.scopes.last_mut()?.import(node, bytes)?,
                "function_definition"
                | "class_declaration"
                | "interface_declaration"
                | "trait_declaration"
                | "enum_declaration" => {
                    let name = file.declared_name(node, bytes)?;
                    let definitions = if node.kind() == "function_definition" {
                        &mut file.functions
                    } else {
                        &mut file.classes
                    };
                    definitions
                        .entry(name)
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(node.id()));
                }
                "method_declaration" => {
                    let class = node.parent()?.parent()?;
                    let name = path(node.child_by_field_name("name")?, bytes)?;
                    file.methods
                        .entry((class.id(), name))
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(node.id()));
                }
                _ => {}
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Some(file);
                }
            }
        }
    }

    fn scope(&self, at: Node<'_>) -> Option<&Scope> {
        let index = self.scopes.partition_point(|s| s.start <= at.start_byte());
        self.scopes.get(index.checked_sub(1)?)
    }

    pub(in crate::performance) fn declared_name(
        &self,
        node: Node<'_>,
        bytes: &[u8],
    ) -> Option<String> {
        qualify(
            &self.scope(node)?.namespace,
            &path(node.child_by_field_name("name")?, bytes)?,
        )
    }

    pub(in crate::performance) fn unique(&self, function: Node<'_>, bytes: &[u8]) -> bool {
        match function.kind() {
            "function_definition" => {
                top_level(function)
                    && self
                        .declared_name(function, bytes)
                        .is_some_and(|name| self.functions.get(&name) == Some(&Some(function.id())))
            }
            "method_declaration" => {
                let Some(class) = function.parent().and_then(|n| n.parent()) else {
                    return false;
                };
                class.kind() == "class_declaration"
                    && top_level(class)
                    && self
                        .declared_name(class, bytes)
                        .is_some_and(|name| self.classes.get(&name) == Some(&Some(class.id())))
                    && function
                        .child_by_field_name("name")
                        .and_then(|n| path(n, bytes))
                        .is_some_and(|name| {
                            self.methods.get(&(class.id(), name)) == Some(&Some(function.id()))
                        })
            }
            _ => false,
        }
    }

    fn resolve(&self, node: Node<'_>, bytes: &[u8], function: bool) -> Option<String> {
        if !matches!(node.kind(), "name" | "qualified_name" | "relative_name") {
            return None;
        }
        let scope = self.scope(node)?;
        let raw = path(node, bytes)?;
        if let Some(absolute) = raw.strip_prefix('\\') {
            return Some(absolute.into());
        }
        if let Some(relative) = raw.strip_prefix("namespace\\") {
            return qualify(&scope.namespace, relative);
        }
        let (head, tail) = raw.split_once('\\').unwrap_or((&raw, ""));
        // In a qualified function name the first segment denotes a
        // namespace, so 'use function' aliases do not apply to it.
        let (aliases, declarations) = if function && tail.is_empty() {
            (&scope.functions, &self.functions)
        } else {
            (&scope.classes, &self.classes)
        };
        if let Some(alias) = aliases.get(head) {
            let (start, target) = alias.as_ref()?;
            if node.start_byte() < *start
                || declarations.contains_key(&qualify(&scope.namespace, head)?)
            {
                return None;
            }
            return if tail.is_empty() {
                Some(target.clone())
            } else {
                qualify(target, tail)
            };
        }
        qualify(&scope.namespace, &raw)
    }

    pub(in crate::performance) fn function_name(
        &self,
        node: Node<'_>,
        bytes: &[u8],
    ) -> Option<String> {
        if node.parent()?.kind() != "function_call_expression" {
            return None;
        }
        self.resolve(node, bytes, true)
    }

    pub(in crate::performance) fn class_name(
        &self,
        node: Node<'_>,
        bytes: &[u8],
    ) -> Option<String> {
        let node = if node.kind() == "named_type" {
            children(node).next()?
        } else {
            node
        };
        if node.kind() == "relative_scope" {
            if !text(node, bytes).eq_ignore_ascii_case("self") {
                return None;
            }
            let owner = std::iter::successors(node.parent(), Node::parent).find(|n| {
                matches!(
                    n.kind(),
                    "class_declaration"
                        | "anonymous_class"
                        | "trait_declaration"
                        | "enum_declaration"
                        | "function_definition"
                )
            })?;
            if owner.kind() != "class_declaration" {
                return None;
            }
            return self.declared_name(owner, bytes);
        }
        self.resolve(node, bytes, false)
    }

    pub(in crate::performance) fn builtin(&self, node: Node<'_>, bytes: &[u8]) -> Option<String> {
        let name = self.function_name(node, bytes)?;
        (!name.contains('\\') && !self.functions.contains_key(&name)).then_some(name)
    }

    pub(in crate::performance) fn global_class(
        &self,
        node: Node<'_>,
        bytes: &[u8],
    ) -> Option<String> {
        let name = self.class_name(node, bytes)?;
        (!name.contains('\\') && !self.classes.contains_key(&name)).then_some(name)
    }
}
