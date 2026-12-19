//! Names in range declarations are scoped to the loop body. A const
//! reference can denote an existing container, while plain auto copies it.
use super::*;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shape {
    Int,
    Bool,
    Size,
    Char,
    Number,
    String,
    VectorInt,
    VectorString,
    VectorChar,
    VectorNumber,
    Threads,
    Stream,
    Database,
    CharPtr,
    Auto,
    Other,
}

impl Shape {
    pub(super) fn item(self) -> Option<Self> {
        Some(match self {
            Self::VectorInt => Self::Int,
            Self::VectorString => Self::String,
            Self::String | Self::VectorChar => Self::Char,
            Self::VectorNumber => Self::Number,
            _ => return None,
        })
    }
    pub(super) fn numeric(self) -> bool {
        matches!(
            self,
            Self::Int | Self::Number | Self::Size | Self::Char | Self::Bool
        )
    }
}

struct Entry {
    id: Value,
    shape: Shape,
    scope: Span,
    init: Option<Span>,
    reference: bool,
    changed: bool,
}

pub(super) struct Bindings<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) names: &'a project::CppBindings,
    vars: HashMap<&'a str, Vec<Entry>>,
    shapes: Vec<Shape>,
    items: Vec<(Span, &'a str, u16, Shape)>,
    pub(super) mutated: Vec<Value>,
    pub(super) opaque: bool,
}

pub(super) fn name(mut d: Node<'_>) -> Option<Node<'_>> {
    if d.kind() == "init_declarator" {
        d = d.child_by_field_name("declarator")?;
    }
    if d.kind() == "reference_declarator" && has(d, "&") {
        d = only(d)?;
    }
    if matches!(d.kind(), "function_declarator" | "pointer_declarator") {
        d = d.child_by_field_name("declarator")?;
    }
    (d.kind() == "identifier" && d.byte_range().len() <= 256).then_some(d)
}

pub(super) fn readonly(n: Node<'_>, bytes: &[u8]) -> bool {
    children(n).any(|p| p.kind() == "type_qualifier" && text(p, bytes) == "const")
}

pub(super) fn write(n: Node<'_>) -> Option<Node<'_>> {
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
    ) -> Option<Self> {
        if function.kind() != "function_definition" || function.descendant_count() > MAX_NODES {
            return None;
        }
        let names = project::CppBindings::get(imports, function, bytes);
        if !names.unique(function, bytes) {
            return None;
        }
        let mut b = Self {
            bytes,
            names,
            vars: HashMap::new(),
            shapes: vec![],
            items: vec![],
            mutated: vec![],
            opaque: false,
        };
        let params = function
            .child_by_field_name("declarator")?
            .child_by_field_name("parameters")?;
        for (i, p) in children(params).enumerate() {
            let d = p.child_by_field_name("declarator")?;
            let key = text(name(d)?, bytes);
            if summary.param_names.get(i)? != key || b.vars.contains_key(key) {
                return None;
            }
            let shape = b.ty(p, d)?;
            if matches!(
                shape,
                Shape::Other | Shape::Auto | Shape::Stream | Shape::Threads
            ) {
                return None;
            }
            b.shapes.push(shape);
            b.vars.insert(
                key,
                vec![Entry {
                    id: Value::Param(i as u32),
                    shape,
                    scope: function.into(),
                    init: None,
                    reference: d.kind() == "reference_declarator",
                    changed: false,
                }],
            );
        }
        if b.shapes.len() != summary.param_names.len() {
            return None;
        }
        let mut stack = vec![(function.child_by_field_name("body")?, 0)];
        let mut writes = vec![];
        while let Some((n, depth)) = stack.pop() {
            if depth >= MAX_DEPTH {
                return None;
            }
            match n.kind() {
                // A C-style cast to T&& can silently move a container.
                "cast_expression"
                | "goto_statement"
                | "labeled_statement"
                | "gnu_asm_expression"
                | "lambda_expression"
                | "function_definition"
                | "alias_declaration"
                | "using_declaration"
                | "type_definition"
                | "enumerator"
                | "class_specifier"
                | "struct_specifier"
                | "co_await_expression"
                | "co_yield_statement"
                | "co_return_statement"
                | "new_expression"
                | "delete_expression"
                | "throw_statement"
                | "try_statement"
                | "asm_statement"
                | "statement_expression"
                | "requires_expression" => return None,
                "type_qualifier" if text(n, bytes) == "volatile" => return None,
                kind if kind.starts_with("preproc_") => return None,
                "declaration" => {
                    if children(n).any(|p| p.kind() == "storage_class_specifier") {
                        return None;
                    }
                    for d in n.children_by_field_name("declarator", &mut n.walk()) {
                        let declarator = if d.kind() == "init_declarator" {
                            d.child_by_field_name("declarator")?
                        } else {
                            d
                        };
                        let ident = name(declarator)?;
                        let key = text(ident, bytes);
                        let shape = b.ty(n, declarator)?;
                        if declarator.kind() == "function_declarator" && shape != Shape::Stream {
                            return None;
                        }
                        let reference = declarator.kind() == "reference_declarator";
                        if reference && !readonly(n, bytes) {
                            b.opaque = true;
                        }
                        if shape == Shape::Other && declarator.kind() != "pointer_declarator" {
                            b.opaque = true;
                        }
                        let scope = Span::from(n.parent()?);
                        let entries = b.vars.entry(key).or_default();
                        if entries.len() >= 64
                            || entries
                                .iter()
                                .any(|e| scope.start < e.scope.end && e.scope.start < scope.end)
                        {
                            return None;
                        }
                        entries.push(Entry {
                            id: Value::Local(ident.start_byte() as u32),
                            shape,
                            scope,
                            reference,
                            changed: false,
                            init: d.child_by_field_name("value").map(Span::from),
                        });
                    }
                }
                _ => {}
            }
            if let Some(lhs) = write(n) {
                writes.push(lhs);
            }
            stack.extend(children(n).map(|p| (p, depth + 1)));
        }
        for lhs in writes {
            if lhs.kind() == "identifier"
                && let Some(entry) = b
                    .vars
                    .get_mut(text(lhs, bytes))
                    .and_then(|v| v.iter_mut().find(|e| e.includes(lhs)))
            {
                entry.changed = true;
                if matches!(entry.id, Value::Param(_)) {
                    b.mutated.push(entry.id);
                }
                if entry.reference
                    || entry.shape.item().is_some() && matches!(entry.id, Value::Param(_))
                {
                    b.opaque = true;
                }
            } else {
                // Unknown aliases and writes through element references can
                // also change a different, const-qualified view of the input.
                b.opaque = true;
            }
        }
        Some(b)
    }

    pub(super) fn ty(&self, decl: Node<'_>, d: Node<'_>) -> Option<Shape> {
        let ty = decl.child_by_field_name("type")?;
        let raw = project::CppBindings::type_name(ty, self.bytes)?;
        if d.kind() == "pointer_declarator" {
            return Some(match raw.as_str() {
                "sqlite3" if self.names.header("<sqlite3.h>") => Shape::Database,
                "char" => Shape::CharPtr,
                _ => Shape::Other,
            });
        }
        let shape = match raw.as_str() {
            "int" | "signed int" | "signed" => Shape::Int,
            "bool" => Shape::Bool,
            "char" => Shape::Char,
            "auto" => Shape::Auto,
            "std::size_t" => Shape::Size,
            "long" | "long int" | "long long" | "long long int" | "unsigned" | "unsigned int"
            | "unsigned long" | "unsigned long long" | "short" | "unsigned short" | "double"
            | "float" | "unsigned char" | "signed char" => Shape::Number,
            "std::string" if self.names.header("<string>") => Shape::String,
            "std::ifstream" if self.names.header("<fstream>") => Shape::Stream,
            _ if self.names.header("<vector>") => match raw.as_str() {
                "std::vector<int>" => Shape::VectorInt,
                "std::vector<char>" => Shape::VectorChar,
                "std::vector<std::string>" if self.names.header("<string>") => Shape::VectorString,
                "std::vector<std::thread>" if self.names.header("<thread>") => Shape::Threads,
                "std::vector<unsigned>"
                | "std::vector<unsigned int>"
                | "std::vector<long>"
                | "std::vector<long long>"
                | "std::vector<float>"
                | "std::vector<double>"
                | "std::vector<std::size_t>" => Shape::VectorNumber,
                _ => Shape::Other,
            },
            _ => Shape::Other,
        };
        Some(shape)
    }

    fn entry(&self, n: Node<'_>) -> Option<&Entry> {
        self.vars
            .get(text(n, self.bytes))?
            .iter()
            .find(|e| e.includes(n))
    }

    pub(super) fn declared(&self, n: Node<'_>) -> Option<Shape> {
        let n = peel(n);
        if let Some((_, _, _, ty)) = self.item(n) {
            return Some(*ty);
        }
        Some(self.entry(n)?.shape)
    }

    pub(super) fn initializer<'t>(&self, n: Node<'t>) -> Option<Node<'t>> {
        let e = self.entry(n)?;
        let span = e.init?;
        if e.changed || span.end as usize > n.start_byte() {
            return None;
        }
        let region =
            std::iter::successors(n.parent(), Node::parent).find(|p| Span::from(*p) == e.scope)?;
        exact(region, span)
    }

    pub(super) fn shape(&self, id: Value) -> Shape {
        match id {
            Value::Param(i) => self.shapes.get(i as usize).copied().unwrap_or(Shape::Other),
            Value::Item(i) => self
                .items
                .iter()
                .find(|v| v.2 == i)
                .map_or(Shape::Other, |v| v.3),
            _ => Shape::Other,
        }
    }

    fn item(&self, n: Node<'_>) -> Option<&(Span, &'a str, u16, Shape)> {
        self.items.iter().rev().find(|(s, key, _, _)| {
            *key == text(n, self.bytes)
                && s.start as usize <= n.start_byte()
                && n.end_byte() <= s.end as usize
        })
    }

    pub(super) fn bind(&mut self, n: Node<'_>, index: u16, input: Value) -> Option<()> {
        let (id, shape) = if n.kind() == "for_range_loop" {
            (
                name(n.child_by_field_name("declarator")?)?,
                self.shape(input).item()?,
            )
        } else {
            let init = n.child_by_field_name("initializer")?;
            (name(init.child_by_field_name("declarator")?)?, Shape::Size)
        };
        let key = text(id, self.bytes);
        let body = Span::from(n.child_by_field_name("body")?);
        if self.vars.get(key).is_some_and(|entries| {
            entries.iter().any(|e| {
                e.scope.start < body.end
                    && body.start < e.scope.end
                    && e.id != Value::Local(id.start_byte() as u32)
            })
        }) || self
            .items
            .iter()
            .any(|(span, v, _, _)| *v == key && span.start < body.end && body.start < span.end)
        {
            return None;
        }
        self.items.push((body, key, index, shape));
        Some(())
    }

    pub(super) fn value(&self, mut n: Node<'_>) -> Value {
        for _ in 0..12 {
            n = peel(n);
            if !matches!(n.kind(), "identifier" | "type_identifier") {
                break;
            }
            if let Some((_, _, i, _)) = self.item(n) {
                return Value::Item(*i);
            }
            let Some(e) = self.entry(n) else {
                break;
            };
            if e.changed {
                break;
            }
            if e.reference
                && let Some(rhs) = self.initializer(n).map(peel)
                && rhs.kind() == "identifier"
                && (e.shape == Shape::Auto || self.declared(rhs) == Some(e.shape))
            {
                n = rhs;
                continue;
            }
            return e.id;
        }
        Value::Unknown
    }
}

impl Entry {
    fn includes(&self, n: Node<'_>) -> bool {
        let start = if let Value::Local(i) = self.id {
            i
        } else {
            self.scope.start
        };
        start as usize <= n.start_byte() && n.end_byte() <= self.scope.end as usize
    }
}
