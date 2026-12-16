//! Position-preserving Go formals, local aliases and range bindings.
use super::*;
use std::collections::HashMap;

#[derive(Clone, Copy, Default)]
pub(super) enum Shape {
    Slice {
        searchable: bool,
        bytes: bool,
        strings: bool,
    },
    Array(u64),
    Text,
    Unsigned,
    #[default]
    Other,
}

// Go treats a leading zero as octal even without an explicit 0o prefix.
// Leave other spellings unknown until we model their radix as well.
fn decimal(raw: &str) -> Option<u64> {
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse().ok()
}

fn shape(ty: Node<'_>, bytes: &[u8], names: &project::GoBindings) -> Shape {
    match ty.kind() {
        "slice_type" => {
            let Some(element) = ty.child_by_field_name("element") else {
                return Shape::Other;
            };
            let name = text(element, bytes);
            let primitive = element.kind() == "type_identifier" && names.unbound(element, name);
            Shape::Slice {
                bytes: primitive && matches!(name, "byte" | "uint8"),
                strings: primitive && name == "string",
                searchable: primitive
                    && matches!(
                        name,
                        "int"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "uint"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "uintptr"
                            | "string"
                            | "rune"
                            | "byte"
                    ),
            }
        }
        "array_type" => ty
            .child_by_field_name("length")
            .and_then(|n| decimal(text(n, bytes)))
            .map(Shape::Array)
            .unwrap_or_default(),
        "type_identifier" if names.unbound(ty, text(ty, bytes)) => match text(ty, bytes) {
            "string" => Shape::Text,
            "uint" | "uint8" | "uint16" | "uint32" | "uint64" => Shape::Unsigned,
            _ => Shape::Other,
        },
        _ => Shape::Other,
    }
}

pub(super) struct Bindings<'a> {
    pub(super) names: &'a project::GoBindings,
    bytes: &'a [u8],
    formals: HashMap<usize, u32>,
    types: Vec<Shape>,
    items: HashMap<usize, u16>,
}

impl<'a> Bindings<'a> {
    pub(super) fn new(
        function: Node<'_>,
        bytes: &'a [u8],
        imports: &'a Imports<'_>,
        summary: &FuncSummary,
    ) -> Self {
        let names = project::GoBindings::get(imports, function, bytes);
        let mut formals = HashMap::new();
        let mut types = Vec::new();
        for param in function
            .child_by_field_name("parameters")
            .into_iter()
            .flat_map(children)
        {
            let Some(ty) = param.child_by_field_name("type") else {
                continue;
            };
            // In the body a variadic parameter has type []T, including
            // when T itself is an array or an unsigned integer.
            let shape = if param.kind() == "variadic_parameter_declaration" {
                Shape::Slice {
                    searchable: false,
                    bytes: false,
                    strings: false,
                }
            } else {
                shape(ty, bytes, names)
            };
            let mut cursor = param.walk();
            for name in param.children_by_field_name("name", &mut cursor) {
                let i = types.len();
                if summary
                    .param_names
                    .get(i)
                    .is_some_and(|s| s == text(name, bytes))
                    && text(name, bytes) != "_"
                {
                    formals.insert(name.start_byte(), i as u32);
                }
                types.push(shape);
            }
        }
        Self {
            names,
            bytes,
            formals,
            types,
            items: HashMap::new(),
        }
    }

    pub(super) fn bind(&mut self, clause: Node<'_>, index: u16) {
        let decl = if clause.kind() == "for_clause" {
            clause.child_by_field_name("initializer").unwrap_or(clause)
        } else {
            clause
        };
        if has(decl, ":=")
            && let Some(list) = decl.child_by_field_name("left")
        {
            for item in
                children(list).filter(|n| n.kind() == "identifier" && text(*n, self.bytes) != "_")
            {
                self.items.insert(item.start_byte(), index);
            }
        }
    }

    pub(super) fn value(&self, mut node: Node<'_>) -> Value {
        for _ in 0..12 {
            node = peel(node);
            if node.kind() != "identifier" {
                break;
            }
            let name = text(node, self.bytes);
            let Some(decl) = self.names.declaration(node, name) else {
                break;
            };
            if let Some(&index) = self.formals.get(&decl.start_byte()) {
                return if self.names.unchanged(node, name) {
                    Value::Param(index)
                } else {
                    Value::Unknown
                };
            }
            if let Some(&index) = self.items.get(&decl.start_byte()) {
                return Value::Item(index);
            }
            let Some(rhs) = self.names.initializer(node, name) else {
                break;
            };
            if peel(rhs).kind() != "identifier" {
                return Value::Local(decl.start_byte() as u32);
            }
            node = rhs;
        }
        Value::Unknown
    }

    pub(super) fn shape(&self, id: Value) -> Shape {
        if let Value::Param(index) = id {
            self.types.get(index as usize).copied().unwrap_or_default()
        } else {
            Shape::Other
        }
    }

    pub(super) fn bound(&self, source: Node<'_>) -> Bound {
        let source = peel(source);
        if source.kind() == "int_literal" {
            return decimal(text(source, self.bytes))
                .map(Bound::Fixed)
                .unwrap_or_default();
        }
        if let Some(c) = call(source, self.bytes)
            && self.builtin(&c, "len")
            && let Some(arg) = only(c.args)
        {
            let id = self.value(arg);
            return match self.shape(id) {
                Shape::Array(n) => Bound::Fixed(n),
                Shape::Slice { .. } | Shape::Text => Bound::Length(id),
                _ => Bound::Unknown,
            };
        }
        let id = self.value(source);
        match self.shape(id) {
            Shape::Array(n) => Bound::Fixed(n),
            Shape::Slice { .. } | Shape::Text => Bound::Length(id),
            Shape::Unsigned => Bound::Scalar(id),
            _ => Bound::Unknown,
        }
    }

    pub(super) fn builtin(&self, c: &Call<'_, '_>, name: &str) -> bool {
        c.function.kind() == "identifier" && c.leaf == name && self.names.unbound(c.function, name)
    }

    pub(super) fn package<'b>(&'b self, c: &Call<'_, '_>) -> Option<&'b str> {
        let receiver = c.receiver.filter(|n| n.kind() == "identifier")?;
        self.names.import(receiver, text(receiver, self.bytes))
    }

    pub(super) fn input(&self, node: Node<'_>) -> io::Input {
        let mut result = io::Input::default();
        let mut stack = vec![node];
        for _ in 0..96 {
            let Some(n) = stack.pop() else { return result };
            let n = peel(n);
            match n.kind() {
                "identifier" => {
                    let name = text(n, self.bytes);
                    // Follow aliases one hop at a time so a reassigned range
                    // variable cannot regain its original item identity.
                    if let Some(rhs) = self.names.initializer(n, name) {
                        stack.push(rhs);
                        continue;
                    }
                    let id = self.value(n);
                    if !self.names.unchanged(n, name)
                        && !self
                            .names
                            .declaration(n, name)
                            .and_then(|d| d.parent()?.parent()?.parent())
                            .is_some_and(|clause| {
                                clause.kind() == "for_clause" && matches!(id, Value::Item(_))
                            })
                    {
                        return Default::default();
                    }
                    match id {
                        Value::Param(i) => result.params |= 1u32.checked_shl(i).unwrap_or(0),
                        Value::Item(i) => result.items |= 1u64 << i,
                        _ => {}
                    }
                }
                "selector_expression" => stack.extend(n.child_by_field_name("operand")),
                "index_expression" => stack.extend(children(n)),
                "binary_expression" if has(n, "+") => stack.extend(children(n)),
                "int_literal"
                | "raw_string_literal"
                | "interpreted_string_literal"
                | "rune_literal"
                | "true"
                | "false"
                | "nil" => {}
                _ => return Default::default(),
            }
        }
        Default::default()
    }
}
