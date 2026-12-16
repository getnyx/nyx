//! C declarators bind a name and its pointer depth independently of the
//! base type. Keep source offsets for locals and block-local induction names.
use super::*;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    Size,
    Int,
    Bool,
    Unsigned,
    Long,
    ULong,
    Text,
    Bytes,
    Pointer,
    Other,
}

impl Shape {
    pub(super) fn pointer(self) -> bool {
        matches!(self, Self::Text | Self::Bytes | Self::Pointer)
    }
    pub(super) fn signed(self) -> bool {
        matches!(self, Self::Int | Self::Long)
    }
    pub(super) fn counter(self) -> bool {
        matches!(
            self,
            Self::Size | Self::Int | Self::Unsigned | Self::Long | Self::ULong
        )
    }
}

struct Entry {
    id: Value,
    shape: Shape,
    init: Option<(usize, Span)>,
    writes: u32,
    duplicate: bool,
    address: bool,
    scope: Span,
}

impl Entry {
    fn includes(&self, n: Node<'_>) -> bool {
        let visible = match self.id {
            Value::Local(start) => start,
            _ => self.scope.start,
        };
        visible as usize <= n.start_byte() && n.end_byte() <= self.scope.end as usize
    }
}

pub(super) struct Bindings<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) names: &'a project::CBindings,
    vars: HashMap<&'a str, Entry>,
    shapes: Vec<Shape>,
    items: Vec<(Span, &'a str, u16)>,
    pub(super) complete: bool,
    pub(super) mutated: Vec<Value>,
    pub(super) memory_write: bool,
}

pub(super) fn declarator<'t>(
    decl: Node<'t>,
    mut d: Node<'t>,
    bytes: &[u8],
) -> Option<(Node<'t>, Shape)> {
    if d.kind() == "init_declarator" {
        d = d.child_by_field_name("declarator")?;
    }
    let mut depth = 0;
    while matches!(d.kind(), "pointer_declarator" | "array_declarator") {
        depth += 1;
        if depth > 8 {
            return None;
        }
        d = d.child_by_field_name("declarator")?;
    }
    if d.kind() != "identifier" || d.byte_range().len() > 256 {
        return None;
    }
    let ty = text(decl.child_by_field_name("type")?, bytes);
    let shape = match (depth, ty) {
        (0, "_Bool" | "bool") => Shape::Bool,
        (0, "size_t") => Shape::Size,
        (0, "int" | "signed" | "signed int") => Shape::Int,
        (0, "unsigned" | "unsigned int") => Shape::Unsigned,
        (0, "long" | "long int" | "signed long" | "signed long int") => Shape::Long,
        (0, "unsigned long" | "unsigned long int") => Shape::ULong,
        (0, _) => Shape::Other,
        (1, "char") => Shape::Text,
        (1, "signed char" | "unsigned char") => Shape::Bytes,
        _ => Shape::Pointer,
    };
    Some((d, shape))
}

pub(super) fn writes(n: Node<'_>) -> Option<Node<'_>> {
    match n.kind() {
        "assignment_expression" => n.child_by_field_name("left"),
        "update_expression" => n.child_by_field_name("argument"),
        "pointer_expression" if has(n, "&") => n.child_by_field_name("argument"),
        _ => None,
    }
    .map(peel)
}

impl<'a> Bindings<'a> {
    pub(super) fn new(
        function: Node<'_>,
        bytes: &'a [u8],
        imports: &'a Imports<'_>,
        summary: &FuncSummary,
    ) -> Self {
        let mut b = Self {
            bytes,
            names: project::CBindings::get(imports, function, bytes),
            vars: HashMap::new(),
            shapes: vec![],
            items: vec![],
            complete: false,
            mutated: vec![],
            memory_write: false,
        };
        b.complete = b.collect(function, summary).is_some();
        b
    }

    fn collect(&mut self, function: Node<'_>, summary: &FuncSummary) -> Option<()> {
        let body = function.child_by_field_name("body")?;
        if function.descendant_count() > MAX_NODES || !self.names.unique(function, self.bytes) {
            return None;
        }
        let mut d = function.child_by_field_name("declarator")?;
        while d.kind() == "pointer_declarator" {
            d = d.child_by_field_name("declarator")?;
        }
        let params = d.child_by_field_name("parameters")?;
        for (index, p) in children(params).enumerate() {
            if p.kind() != "parameter_declaration" {
                return None;
            }
            let (name, shape) = declarator(p, p.child_by_field_name("declarator")?, self.bytes)?;
            let name = text(name, self.bytes);
            if name != summary.param_names.get(index)? || self.vars.contains_key(name) {
                return None;
            }
            self.shapes.push(shape);
            self.vars.insert(
                name,
                Entry {
                    id: Value::Param(index as u32),
                    shape,
                    init: None,
                    writes: 0,
                    duplicate: false,
                    address: false,
                    scope: function.into(),
                },
            );
        }
        if self.shapes.len() != summary.param_names.len() {
            return None;
        }
        let mut stack = vec![(function, 0)];
        let mut writes_to = vec![];
        let mut calls = vec![];
        while let Some((n, depth)) = stack.pop() {
            if depth >= MAX_DEPTH {
                return None;
            }
            match n.kind() {
                "goto_statement"
                | "labeled_statement"
                | "gnu_asm_expression"
                | "asm_statement"
                | "statement_expression"
                | "type_definition"
                | "enumerator" => return None,
                "type_qualifier" if matches!(text(n, self.bytes), "volatile" | "_Atomic") => {
                    return None;
                }
                kind if kind.starts_with("preproc_") => return None,
                "declaration" => {
                    if children(n).any(|part| {
                        part.kind() == "storage_class_specifier"
                            && matches!(
                                text(part, self.bytes),
                                "extern" | "static" | "_Thread_local"
                            )
                    }) {
                        return None;
                    }
                    let scope = n.parent()?;
                    for d in n.children_by_field_name("declarator", &mut n.walk()) {
                        let (name, shape) = declarator(n, d, self.bytes)?;
                        let key = text(name, self.bytes);
                        if let Some(entry) = self.vars.get_mut(key) {
                            if matches!(entry.id, Value::Param(_)) {
                                return None;
                            }
                            entry.duplicate = true;
                            continue;
                        }
                        let init = d
                            .child_by_field_name("value")
                            .filter(|_| {
                                n.parent() == Some(body)
                                    || n.parent().is_some_and(|p| p.kind() == "compound_statement")
                            })
                            .map(|v| (n.parent().unwrap().id(), Span::from(v)));
                        self.vars.insert(
                            key,
                            Entry {
                                id: Value::Local(name.start_byte() as u32),
                                shape,
                                init,
                                writes: 0,
                                duplicate: false,
                                address: false,
                                scope: scope.into(),
                            },
                        );
                    }
                }
                "call_expression" => calls.push(n),
                _ => {}
            }
            if let Some(lhs) = writes(n) {
                writes_to.push((n, lhs));
            }
            stack.extend(children(n).map(|child| (child, depth + 1)));
        }
        for (op, lhs) in writes_to {
            if lhs.kind() == "identifier"
                && let Some(entry) = self.vars.get_mut(text(lhs, self.bytes))
                && entry.includes(lhs)
            {
                entry.writes += 1;
                entry.address |= op.kind() == "pointer_expression";
                if matches!(entry.id, Value::Param(_)) {
                    self.mutated.push(entry.id);
                }
                if entry.shape.pointer() && op.kind() == "assignment_expression" {
                    self.memory_write = true;
                }
            } else if op.kind() != "pointer_expression" && !own_counter_update(op, lhs, self.bytes)
            {
                // An indirect store can affect even a const-qualified view.
                self.memory_write = true;
            }
        }
        let mut escaped = Vec::new();
        for site in calls {
            let Some(c) = call(site, self.bytes) else {
                continue;
            };
            if c.function.kind() == "identifier"
                && self.names.builtin(c.leaf)
                && matches!(c.leaf, "strlen" | "strchr" | "strrchr" | "memchr")
            {
                continue;
            }
            if c.args.named_child_count() > MAX_ARGUMENTS {
                return None;
            }
            for arg in children(c.args) {
                let id = self.value(arg);
                if self.shape(id).pointer() {
                    escaped.push(id);
                }
            }
        }
        escaped.sort_unstable();
        for ids in escaped.windows(2) {
            if ids[0] == ids[1] {
                self.mutated.push(ids[0]);
            }
        }
        if self.memory_write {
            for (i, shape) in self.shapes.iter().enumerate() {
                if shape.pointer() {
                    self.mutated.push(Value::Param(i as u32));
                }
            }
        }
        Some(())
    }

    pub(super) fn shape(&self, id: Value) -> Shape {
        match id {
            Value::Param(i) => self.shapes.get(i as usize).copied().unwrap_or(Shape::Other),
            _ => Shape::Other,
        }
    }

    pub(super) fn declared(&self, n: Node<'_>) -> Option<Shape> {
        let e = self.vars.get(text(n, self.bytes))?;
        (!e.duplicate && e.includes(n)).then_some(e.shape)
    }

    pub(super) fn bind(&mut self, n: Node<'_>, index: u16) {
        if let Some(v) = n.child_by_field_name("update").and_then(|u| {
            u.child_by_field_name("argument")
                .or_else(|| u.child_by_field_name("left"))
        }) {
            self.items
                .push((n.into(), text(peel(v), self.bytes), index));
        }
    }
    pub(super) fn initializer<'t>(&self, n: Node<'t>) -> Option<Node<'t>> {
        let n = peel(n);
        if n.kind() != "identifier" {
            return None;
        }
        let e = self.vars.get(text(n, self.bytes))?;
        if e.duplicate || e.writes != 0 {
            return None;
        }
        let (scope, init) = e.init?;
        if init.end as usize > n.start_byte() {
            return None;
        }
        let owner = std::iter::successors(n.parent(), Node::parent).find(|p| p.id() == scope)?;
        exact(owner, init)
    }
    pub(super) fn value(&self, mut n: Node<'_>) -> Value {
        for _ in 0..12 {
            n = peel(n);
            if n.kind() != "identifier" {
                break;
            }
            let name = text(n, self.bytes);
            if let Some((_, _, index)) = self.items.iter().rev().find(|(s, v, _)| {
                *v == name && s.start as usize <= n.start_byte() && n.end_byte() <= s.end as usize
            }) {
                return Value::Item(*index);
            }
            let Some(e) = self.vars.get(name) else { break };
            if !e.includes(n) || e.duplicate || e.writes != 0 {
                break;
            }
            if let Some(rhs) = self.initializer(n).map(peel)
                && rhs.kind() == "identifier"
                && self.declared(rhs) == Some(e.shape)
            {
                n = rhs;
                continue;
            }
            return e.id;
        }
        Value::Unknown
    }
    pub(super) fn local_counter(&self, n: Node<'_>) -> bool {
        self.vars.get(text(n, self.bytes)).is_some_and(|e| {
            matches!(e.id, Value::Local(_)) && !e.address && !e.duplicate && e.includes(n)
        })
    }
}

// Sibling loops can each declare i. An update in the earlier loop
// belongs to that loop's own declaration, even if the simple alias map
// cannot describe both bindings. Never extend this exception to globals.
fn own_counter_update(op: Node<'_>, lhs: Node<'_>, bytes: &[u8]) -> bool {
    let Some(loop_node) = op.parent().filter(|p| p.kind() == "for_statement") else {
        return false;
    };
    let Some(decl) = loop_node.child_by_field_name("initializer") else {
        return false;
    };
    loop_node.child_by_field_name("update") == Some(op)
        && decl.kind() == "declaration"
        && lhs.kind() == "identifier"
        && decl
            .children_by_field_name("declarator", &mut decl.walk())
            .any(|d| {
                declarator(decl, d, bytes).is_some_and(|(name, shape)| {
                    shape.counter() && text(name, bytes) == text(lhs, bytes)
                })
            })
}
