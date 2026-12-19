//! One lexical index per file. Variables, shadowed type names and imports
//! are resolved at the operation, before aliases are reduced to inputs.
use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(in crate::performance) struct Names {
    scopes: HashMap<usize, HashMap<String, Entry>>,
    imports: HashMap<String, String>,
    packages: HashSet<String>,
    top_types: HashSet<String>,
    static_wildcard: bool,
    ready: bool,
}

struct Entry {
    name: (usize, usize),
    visible: usize,
    writes: u32,
}

impl Names {
    pub(super) fn get<'a>(imports: &'a Imports<'_>, at: Node<'_>, bytes: &[u8]) -> &'a Self {
        imports.java.get_or_init(|| {
            let root = std::iter::successors(Some(at), Node::parent)
                .last()
                .unwrap();
            Self::collect(root, bytes).unwrap_or_default()
        })
    }

    fn collect(root: Node<'_>, bytes: &[u8]) -> Option<Self> {
        if root.has_error() || root.descendant_count() > 131_072 {
            return None;
        }
        let mut names = Self::default();
        let mut writes = Vec::new();
        let mut todo = vec![(root, root, 0)];
        while let Some((n, mut scope, depth)) = todo.pop() {
            if depth >= 100 {
                return None;
            }
            let mut declare = |id: Node<'_>, visible: usize| {
                let name = text(id, bytes);
                if name.is_empty() || name.len() > 256 {
                    return None;
                }
                names
                    .scopes
                    .entry(scope.id())
                    .or_default()
                    .entry(name.into())
                    .and_modify(|e| e.writes = u32::MAX)
                    .or_insert(Entry {
                        name: span(id),
                        visible,
                        writes: 0,
                    });
                Some(())
            };
            match n.kind() {
                "import_declaration" => {
                    let path = text(children(n).next()?, bytes);
                    if path.len() > 512 {
                        return None;
                    }
                    if has(n, "asterisk") {
                        if has(n, "static") {
                            names.static_wildcard = true;
                        } else {
                            names.packages.insert(path.to_owned());
                        }
                    } else {
                        let leaf = path.rsplit('.').next()?;
                        names
                            .imports
                            .entry(leaf.to_owned())
                            .and_modify(|v| {
                                if v != path {
                                    v.clear()
                                }
                            })
                            .or_insert_with(|| path.into());
                    }
                    continue;
                }
                "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration" => {
                    let id = n.child_by_field_name("name")?;
                    if scope == root {
                        names.top_types.insert(text(id, bytes).into());
                    } else {
                        declare(id, 0)?;
                    }
                    scope = n;
                }
                "type_parameter" => declare(children(n).next()?, 0)?,
                "variable_declarator" => {
                    let id = n.child_by_field_name("name")?;
                    let field = matches!(
                        n.parent()?.kind(),
                        "field_declaration" | "constant_declaration"
                    );
                    declare(id, if field { 0 } else { id.end_byte() })?;
                }
                "formal_parameter"
                | "catch_formal_parameter"
                | "resource"
                | "instanceof_expression" => {
                    if let Some(id) = n.child_by_field_name("name") {
                        declare(id, 0)?;
                    }
                }
                "type_pattern" | "record_pattern_component" => {
                    if let Some(id) = children(n).last().filter(|v| v.kind() == "identifier") {
                        declare(id, 0)?;
                    }
                }
                "spread_parameter" => {
                    if let Some(var) = children(n).find(|c| c.kind() == "variable_declarator") {
                        declare(var.child_by_field_name("name")?, 0)?;
                    }
                    continue;
                }
                "assignment_expression" | "update_expression" => {
                    if let Some(id) = n
                        .child_by_field_name("left")
                        .or_else(|| children(n).next())
                        .map(peel)
                        && id.kind() == "identifier"
                    {
                        writes.push(id);
                    }
                }
                "enhanced_for_statement" => {
                    let id = n.child_by_field_name("name")?;
                    names.scopes.entry(n.id()).or_default().insert(
                        text(id, bytes).into(),
                        Entry {
                            name: span(id),
                            visible: n.child_by_field_name("body")?.start_byte(),
                            writes: 0,
                        },
                    );
                    scope = n;
                }
                "method_declaration"
                | "constructor_declaration"
                | "class_body"
                | "interface_body"
                | "block"
                | "switch_block"
                | "enum_body"
                | "try_with_resources_statement"
                | "catch_clause"
                | "for_statement"
                | "lambda_expression" => scope = n,
                _ => {}
            }
            todo.extend(children(n).map(|c| (c, scope, depth + 1)));
        }
        for id in writes {
            let key = text(id, bytes);
            if let Some((scope, _)) = names.lookup(id, key) {
                let entry = names.scopes.get_mut(&scope.id())?.get_mut(key)?;
                entry.writes = entry.writes.saturating_add(1);
            }
        }
        names.ready = true;
        Some(names)
    }

    fn lookup<'t>(&self, n: Node<'t>, key: &str) -> Option<(Node<'t>, &Entry)> {
        std::iter::successors(Some(n), Node::parent).find_map(|scope| {
            let entry = self.scopes.get(&scope.id())?.get(key)?;
            (n.start_byte() >= entry.visible || span(n) == entry.name).then_some((scope, entry))
        })
    }

    pub(super) fn free(&self, n: Node<'_>, bytes: &[u8]) -> bool {
        self.ready && self.lookup(n, text(n, bytes)).is_none()
    }
}

#[derive(Clone, Copy, Default)]
pub(super) enum Shape {
    Array {
        primitive: bool,
        strings: bool,
    },
    List {
        searchable: bool,
        strings: bool,
    },
    Text,
    #[default]
    Other,
}

impl Shape {
    pub(super) fn sequence(self) -> bool {
        matches!(self, Self::Array { .. } | Self::List { .. })
    }
    pub(super) fn strings(self) -> bool {
        matches!(
            self,
            Self::Array { strings: true, .. } | Self::List { strings: true, .. }
        )
    }
}

pub(super) struct Bindings<'a> {
    names: &'a Names,
    bytes: &'a [u8],
    formals: HashMap<usize, u32>,
    types: Vec<Shape>,
    items: HashMap<usize, (u16, bool)>,
}

impl<'a> Bindings<'a> {
    pub(super) fn new(
        function: Node<'_>,
        bytes: &'a [u8],
        imports: &'a Imports<'_>,
        summary: &FuncSummary,
    ) -> Self {
        let mut b = Self {
            names: Names::get(imports, function, bytes),
            bytes,
            formals: HashMap::new(),
            types: Vec::new(),
            items: HashMap::new(),
        };
        for (i, param) in function
            .child_by_field_name("parameters")
            .into_iter()
            .flat_map(children)
            .filter(|p| matches!(p.kind(), "formal_parameter" | "spread_parameter"))
            .enumerate()
        {
            let mut shape = Shape::Other;
            if let (Some(id), Some(ty)) = (
                param.child_by_field_name("name"),
                param.child_by_field_name("type"),
            ) && param.child_by_field_name("dimensions").is_none()
                && summary
                    .param_names
                    .get(i)
                    .is_some_and(|p| p == text(id, bytes))
            {
                b.formals.insert(id.start_byte(), i as u32);
                shape = b.classify(ty);
            }
            b.types.push(shape);
        }
        b
    }

    pub(super) fn declaration<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        let id = peel(node);
        if id.kind() != "identifier" {
            return None;
        }
        let (scope, e) = self.names.lookup(id, text(id, self.bytes))?;
        scope
            .named_descendant_for_byte_range(e.name.0, e.name.1)
            .filter(|n| span(*n) == e.name)
    }

    pub(super) fn unchanged(&self, node: Node<'_>) -> bool {
        self.names
            .lookup(node, text(node, self.bytes))
            .is_some_and(|(_, e)| {
                e.writes == 0
                    || (e.writes == 1
                        && self
                            .items
                            .get(&e.name.0)
                            .is_some_and(|&(_, counted)| counted))
            })
    }

    pub(super) fn initializer<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        if !self.unchanged(node) {
            return None;
        }
        let owner = self.declaration(node)?.parent()?;
        if owner.kind() == "resource"
            || (owner.kind() == "variable_declarator"
                && owner.parent()?.kind() == "local_variable_declaration")
        {
            return owner.child_by_field_name("value");
        }
        None
    }

    pub(super) fn declared_type<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        let mut owner = self.declaration(node)?.parent()?;
        if owner.kind() == "variable_declarator" {
            owner = owner.parent()?;
        }
        owner.child_by_field_name("type")
    }

    pub(super) fn is_type(&self, mut n: Node<'_>, path: &str) -> bool {
        if !self.names.ready {
            return false;
        }
        if n.kind() == "generic_type" {
            let Some(ty) = children(n).next() else {
                return false;
            };
            n = ty;
        }
        if self.names.static_wildcard && n.kind() == "identifier" {
            return false;
        }
        let raw = text(n, self.bytes);
        if raw == path {
            let first = raw.split('.').next().unwrap_or("");
            return self.names.lookup(n, first).is_none() && !self.names.top_types.contains(first);
        }
        let Some((pkg, name)) = path.rsplit_once('.') else {
            return false;
        };
        if raw != name || self.names.top_types.contains(raw) || !self.names.free(n, self.bytes) {
            return false;
        }
        if let Some(import) = self.names.imports.get(name) {
            return import == path;
        }
        pkg == "java.lang" || self.names.packages.contains(pkg)
    }

    fn classify(&self, ty: Node<'_>) -> Shape {
        if ty.kind() == "array_type" {
            let Some(element) = ty.child_by_field_name("element") else {
                return Shape::Other;
            };
            let single = ty
                .child_by_field_name("dimensions")
                .is_some_and(|d| text(d, self.bytes).trim() == "[]");
            return Shape::Array {
                primitive: single && matches!(element.kind(), "integral_type" | "boolean_type"),
                strings: single && self.is_type(element, "java.lang.String"),
            };
        }
        if self.is_type(ty, "java.lang.String") {
            return Shape::Text;
        }
        if [
            "java.util.List",
            "java.util.ArrayList",
            "java.util.LinkedList",
            "java.util.Vector",
            "java.util.concurrent.CopyOnWriteArrayList",
        ]
        .iter()
        .any(|p| self.is_type(ty, p))
        {
            let item = children(ty)
                .find(|n| n.kind() == "type_arguments")
                .and_then(only);
            let strings = item.is_some_and(|v| self.is_type(v, "java.lang.String"));
            let searchable = strings
                || item.is_some_and(|v| {
                    [
                        "java.lang.Integer",
                        "java.lang.Long",
                        "java.lang.Short",
                        "java.lang.Byte",
                        "java.lang.Character",
                        "java.lang.Boolean",
                        "java.lang.Float",
                        "java.lang.Double",
                        "java.util.UUID",
                    ]
                    .iter()
                    .any(|p| self.is_type(v, p))
                });
            return Shape::List {
                searchable,
                strings,
            };
        }
        Shape::Other
    }

    pub(super) fn shape(&self, id: Value) -> Shape {
        if let Value::Param(i) = id {
            self.types.get(i as usize).copied().unwrap_or_default()
        } else {
            Shape::Other
        }
    }

    pub(super) fn bind(&mut self, n: Node<'_>, index: u16) {
        if let Some(id) = self.loop_var(n) {
            self.items
                .insert(id.start_byte(), (index, n.kind() == "for_statement"));
        }
    }

    pub(super) fn loop_var<'t>(&self, n: Node<'t>) -> Option<Node<'t>> {
        if n.kind() == "enhanced_for_statement" {
            return n.child_by_field_name("name");
        }
        n.child_by_field_name("init")?
            .child_by_field_name("declarator")?
            .child_by_field_name("name")
    }

    pub(super) fn writes(&self, n: Node<'_>) -> Option<u32> {
        self.names
            .lookup(n, text(n, self.bytes))
            .map(|(_, e)| e.writes)
    }

    pub(super) fn value(&self, mut node: Node<'_>) -> Value {
        for _ in 0..12 {
            node = peel(node);
            let Some(id) = self.declaration(node) else {
                break;
            };
            if !self.unchanged(node) {
                break;
            }
            let offset = id.start_byte();
            if let Some(&i) = self.formals.get(&offset) {
                return Value::Param(i);
            }
            if let Some(&(i, _)) = self.items.get(&offset) {
                return Value::Item(i);
            }
            let Some(rhs) = self.initializer(node) else {
                return Value::Local(offset as u32);
            };
            if peel(rhs).kind() != "identifier" {
                return Value::Local(offset as u32);
            }
            node = rhs;
        }
        Value::Unknown
    }

    pub(super) fn bound(&self, n: Node<'_>) -> Option<Bound> {
        let n = peel(n);
        if n.kind() == "decimal_integer_literal" {
            return text(n, self.bytes).parse().ok().map(Bound::Fixed);
        }
        let object = n.child_by_field_name("object")?;
        let id = self.value(object);
        match self.shape(id) {
            Shape::Array { .. }
                if n.kind() == "field_access"
                    && text(n.child_by_field_name("field")?, self.bytes) == "length" =>
            {
                Some(Bound::Length(id))
            }
            Shape::List { .. }
                if call(n, self.bytes)
                    .is_some_and(|c| c.leaf == "size" && children(c.args).next().is_none()) =>
            {
                Some(Bound::Length(id))
            }
            _ => None,
        }
    }
}
