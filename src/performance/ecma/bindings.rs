//! Resolve simple formal parameters and loop bindings by declaration position.
//! A name shared by a callback and its enclosing function is not an alias.
use super::*;
use std::collections::HashMap;

#[derive(Default, Clone, Copy)]
struct Param {
    array: bool,
    numeric: bool,
}

pub(super) struct Bindings<'a> {
    pub(super) names: &'a project::EcmaBindings,
    bytes: &'a [u8],
    params: HashMap<usize, (u32, Param)>,
    items: HashMap<usize, u16>,
    documented_types: HashMap<usize, &'a str>,
    start: usize,
}

pub(super) fn formal(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" => Some(node),
        "required_parameter" | "optional_parameter" => node
            .child_by_field_name("pattern")
            .filter(|n| n.kind() == "identifier"),
        _ => None,
    }
}

fn annotated(param: Node<'_>, bytes: &[u8], names: &project::EcmaBindings) -> Option<Param> {
    let mut ty = children(param.child_by_field_name("type")?).next()?;
    if ty.kind() == "readonly_type" {
        ty = children(ty).next()?;
    }
    let item = match ty.kind() {
        "array_type" => children(ty).next()?,
        "generic_type" => {
            let ident = ty.child_by_field_name("name")?;
            let name = text(ident, bytes);
            if !matches!(name, "Array" | "ReadonlyArray") || !names.unbound(ident, bytes, name) {
                return None;
            }
            children(ty.child_by_field_name("type_arguments")?).next()?
        }
        _ => return None,
    };
    Some(Param {
        array: true,
        numeric: text(item, bytes) == "number",
    })
}

// Only an immediately attached JSDoc block with a named array parameter.
// Ordinary comments and prose mentioning the parameter are not type evidence.
pub(in crate::performance) fn jsdoc<'a>(
    mut function: Node<'_>,
    bytes: &'a [u8],
) -> HashMap<&'a str, &'a str> {
    while let Some(p) = function.parent().filter(|p| {
        matches!(
            p.kind(),
            "variable_declarator" | "lexical_declaration" | "export_statement"
        )
    }) {
        function = p;
    }
    let mut out = HashMap::new();
    if let Some(doc) = function
        .prev_named_sibling()
        .filter(|n| n.kind() == "comment" && n.end_byte() - n.start_byte() <= 8192)
    {
        let Some(body) = text(doc, bytes)
            .strip_prefix("/**")
            .and_then(|s| s.strip_suffix("*/"))
        else {
            return out;
        };
        for line in body.lines() {
            let Some(def) = line
                .trim_start_matches([' ', '*', '\t'])
                .strip_prefix("@param ")
            else {
                continue;
            };
            let Some((ty, rest)) = def
                .trim_start()
                .strip_prefix('{')
                .and_then(|s| s.split_once('}'))
            else {
                continue;
            };
            let Some(name) = rest.split_whitespace().next() else {
                continue;
            };
            out.insert(name, ty);
        }
    }
    out
}

impl<'a> Bindings<'a> {
    pub(super) fn new(
        function: Node<'_>,
        bytes: &'a [u8],
        imports: &'a Imports<'_>,
        summary: &FuncSummary,
    ) -> Self {
        let names = project::EcmaBindings::get(imports, function, bytes);
        let doc = if summary.lang == "javascript" {
            jsdoc(function, bytes)
        } else {
            HashMap::new()
        };
        let mut params = HashMap::new();
        let mut documented_types = HashMap::new();
        let list = function.child_by_field_name("parameters");
        for (i, n) in function
            .child_by_field_name("parameter")
            .into_iter()
            .chain(list.into_iter().flat_map(children))
            .enumerate()
        {
            let Some(ident) = formal(n) else { continue };
            let name = text(ident, bytes);
            if summary.param_names.get(i).is_none_or(|s| s != name) {
                continue;
            }
            if let Some(&ty) = doc.get(name) {
                documented_types.insert(n.start_byte(), ty);
            }
            let info = annotated(n, bytes, names)
                .or_else(|| {
                    doc.get(name).and_then(|ty| {
                        let item = ty
                            .strip_suffix("[]")
                            .or_else(|| ty.strip_prefix("Array<")?.strip_suffix('>'))?;
                        (!item.is_empty() && item.chars().all(|c| c.is_alphanumeric() || c == '_'))
                            .then_some(Param {
                                array: true,
                                numeric: item == "number",
                            })
                    })
                })
                .unwrap_or_default();
            params.insert(n.start_byte(), (i as u32, info));
        }
        Self {
            names,
            bytes,
            params,
            documented_types,
            items: HashMap::new(),
            start: function.start_byte(),
        }
    }

    pub(super) fn declared_type(&self, decl: Node<'_>) -> Option<&str> {
        decl.child_by_field_name("type")
            .map(|ty| text(ty, self.bytes))
            .or_else(|| self.documented_types.get(&decl.start_byte()).copied())
    }

    pub(super) fn bind(&mut self, declaration: Node<'_>, index: u16) {
        self.items.insert(declaration.start_byte(), index);
    }

    pub(super) fn declaration<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        (node.kind() == "identifier").then_some(())?;
        self.names
            .declaration(node, self.bytes, text(node, self.bytes))
    }

    pub(super) fn value(&self, mut n: Node<'_>) -> Value {
        for _ in 0..12 {
            let Some(d) = self.declaration(peel(n)) else {
                break;
            };
            if let Some((i, _)) = self.params.get(&d.start_byte()) {
                return Value::Param(*i);
            }
            if let Some(i) = self.items.get(&d.start_byte()) {
                return Value::Item(*i);
            }
            if d.kind() != "variable_declarator" {
                break;
            }
            let Some(rhs) = d.child_by_field_name("value") else {
                break;
            };
            n = peel(rhs);
            if n.kind() != "identifier" {
                return Value::Local(d.start_byte() as u32);
            }
        }
        Value::Unknown
    }

    fn array_test(&self, n: Node<'_>, id: Value) -> bool {
        let Some(c) = call(peel(n), self.bytes) else {
            return false;
        };
        c.leaf == "isArray"
            && c.receiver.is_some_and(|r| {
                r.kind() == "identifier"
                    && text(r, self.bytes) == "Array"
                    && self.names.unbound(r, self.bytes, "Array")
                    && self.names.unchanged(r, "Array")
            })
            && children(c.args)
                .next()
                .is_some_and(|arg| self.value(arg) == id)
    }

    fn guarded(&self, mut at: Node<'_>, id: Value) -> bool {
        let mut budget = 128;
        while let Some(p) = at.parent().filter(|p| p.start_byte() >= self.start) {
            if p.kind() == "if_statement"
                && p.child_by_field_name("consequence") == Some(at)
                && p.child_by_field_name("condition")
                    .is_some_and(|c| self.array_test(c, id))
            {
                return true;
            }
            if p.kind() == "statement_block" {
                let mut prev = at.prev_named_sibling();
                while let Some(n) = prev {
                    if budget == 0 {
                        return false;
                    }
                    budget -= 1;
                    prev = n.prev_named_sibling();
                    if n.kind() != "if_statement" || n.child_by_field_name("alternative").is_some()
                    {
                        continue;
                    }
                    let Some(test) = n.child_by_field_name("condition").map(peel) else {
                        continue;
                    };
                    if test.kind() != "unary_expression"
                        || !test
                            .child_by_field_name("operator")
                            .is_some_and(|op| op.kind() == "!")
                        || !test
                            .child_by_field_name("argument")
                            .is_some_and(|arg| self.array_test(arg, id))
                    {
                        continue;
                    }
                    if n.child_by_field_name("consequence").is_some_and(exits) {
                        return true;
                    }
                }
            }
            at = p;
        }
        false
    }

    pub(super) fn array(&self, n: Node<'_>, numeric: bool) -> bool {
        let id = self.value(n);
        let Value::Param(index) = id else {
            return false;
        };
        self.params
            .values()
            .any(|(i, p)| *i == index && if numeric { p.numeric } else { p.array })
            || (!numeric && self.guarded(n, id))
    }

    pub(super) fn length(&self, n: Node<'_>) -> Bound {
        let mut source = peel(n);
        if let Some(d) = self
            .declaration(source)
            .filter(|d| d.kind() == "variable_declarator")
            && let Some(rhs) = d.child_by_field_name("value")
        {
            source = peel(rhs);
        }
        if source.kind() == "array" && !children(source).any(|c| c.kind() == "spread_element") {
            // Count delimiters too so sparse arrays cannot be underestimated.
            let slots = source
                .children(&mut source.walk())
                .filter(|c| c.kind() == ",")
                .count();
            let last = source.child(source.child_count().saturating_sub(2) as u32);
            return Bound::Fixed(
                (slots + usize::from(last.is_some_and(|c| c.kind() != "," && c.kind() != "[")))
                    as u64,
            );
        }
        if self.array(n, false) {
            Bound::Length(self.value(n))
        } else {
            Bound::Unknown
        }
    }

    pub(super) fn input(&self, n: Node<'_>) -> io::Input {
        let mut out = io::Input::default();
        let mut stack = vec![n];
        for _ in 0..96 {
            let Some(n) = stack.pop() else { return out };
            let n = peel(n);
            match n.kind() {
                "identifier" => match self.value(n) {
                    Value::Param(i) => out.params |= 1u32.checked_shl(i).unwrap_or_default(),
                    Value::Item(i) => out.items |= 1u64 << i,
                    Value::Local(_)
                        if let Some(rhs) = self
                            .declaration(n)
                            .and_then(|d| d.child_by_field_name("value")) =>
                    {
                        stack.push(rhs)
                    }
                    _ => {}
                },
                "member_expression" => stack.extend(n.child_by_field_name("object")),
                "binary_expression"
                    if !n
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "+") =>
                {
                    return Default::default();
                }
                "binary_expression"
                | "template_string"
                | "template_substitution"
                | "subscript_expression" => {
                    if n.named_child_count() > 64 {
                        return Default::default();
                    }
                    stack.extend(children(n));
                }
                "number" | "string" | "true" | "false" | "null" | "string_fragment"
                | "escape_sequence" => {}
                _ => return Default::default(),
            }
        }
        Default::default()
    }
}
