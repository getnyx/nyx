//! Raw lengths and pointer offsets taken from integers parsed out of text.
//! The value must reach the access with no other use that could bound it.
use super::super::{
    CrateScope, StandardPath, name_field, resolves_to_std_path, vector_init::standard_methods,
};
use super::{ParsedAddresses, consumed, named, unwrap};
use crate::cfg::rust_format_dirs::StringAccessor;
use crate::patterns::Severity;
use std::collections::BTreeSet;
use tree_sitter::Node;

const MAX_HOPS: usize = 16;

/// Standard formatting and logging macros read their arguments.
const FORMAT_MACROS: &[&str] = &[
    "format",
    "format_args",
    "print",
    "println",
    "eprint",
    "eprintln",
    "write",
    "writeln",
    "trace",
    "debug",
    "info",
    "warn",
    "error",
];

struct Access<'t> {
    extent: Node<'t>,
    pointers: Vec<Node<'t>>,
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .map(|args| named(args).collect())
        .unwrap_or_default()
}

fn pointer_accessor<'s>(call: Node<'_>, bytes: &'s [u8]) -> Option<&'s str> {
    let function = call.child_by_field_name("function")?;
    if call
        .child_by_field_name("arguments")
        .is_none_or(|args| named(args).next().is_some())
    {
        return None;
    }
    name_field(function, "field", bytes).filter(|m| matches!(*m, "as_ptr" | "as_mut_ptr"))
}

fn is_within(n: Node<'_>, outer: Node<'_>) -> bool {
    outer.start_byte() <= n.start_byte() && n.end_byte() <= outer.end_byte()
}

impl ParsedAddresses {
    /// The length, count or offset operand of a raw memory access, and the
    /// pointers it measures.
    fn access<'t>(&self, call: Node<'t>, bytes: &[u8], scope: CrateScope) -> Option<Access<'t>> {
        let function = call.child_by_field_name("function")?;
        let args = arguments(call);
        if function.kind() == "field_expression" {
            let [offset] = args[..] else {
                return None;
            };
            let pointer = function.child_by_field_name("value")?;
            let (origin, _) = self.storage(pointer, bytes)?;
            let mutable = pointer_accessor(origin, bytes)? == "as_mut_ptr";
            // Raw pointer methods are inherent and take the receiver by value,
            // so no trait method can precede them.
            return consumed(call, mutable, bytes, scope).then_some(Access {
                extent: offset,
                pointers: vec![pointer],
            });
        }
        let function = function.child_by_field_name("function").unwrap_or(function);
        let owner = function.child_by_field_name("path")?;
        let path = crate::rust_resolve::lexical_module_path(owner, bytes)?;
        let (target, extent, pointers) = match (name_field(function, "name", bytes)?, &args[..]) {
            ("from_raw_parts" | "from_raw_parts_mut", [pointer, len]) => {
                (StandardPath::Slice, *len, vec![*pointer])
            }
            ("copy", [from, to, count]) => (StandardPath::Pointer, *count, vec![*from, *to]),
            ("write_bytes", [to, _, count]) => (StandardPath::Pointer, *count, vec![*to]),
            _ => return None,
        };
        resolves_to_std_path(owner, bytes, path, target, scope)
            .then_some(Access { extent, pointers })
    }

    /// The storage behind a pointer taken with `as_ptr` or `as_mut_ptr`, at
    /// the access or in an immutable local.
    fn storage<'t>(&self, pointer: Node<'t>, bytes: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
        let mut pointer = unwrap(pointer);
        if pointer.kind() == "identifier" {
            let decl = self.binding(pointer, bytes)?;
            if decl.kind() != "let_declaration" {
                return None;
            }
            pointer = unwrap(decl.child_by_field_name("value")?);
        }
        pointer_accessor(pointer, bytes)?;
        let storage = pointer
            .child_by_field_name("function")?
            .child_by_field_name("value")?;
        Some((pointer, unwrap(storage)))
    }

    /// Storage declared here with a literal element count. An array keeps its
    /// length when the local is mutable; a vector does not.
    fn literal_extent(&self, storage: Node<'_>, bytes: &[u8]) -> bool {
        let mut value = storage;
        if value.kind() == "identifier" {
            let Some(decl) = self
                .declaration(value, bytes)
                .filter(|decl| decl.kind() == "let_declaration")
            else {
                return false;
            };
            let Some(init) = decl.child_by_field_name("value") else {
                return false;
            };
            value = unwrap(init);
            if value.kind() != "array_expression" && self.binding(storage, bytes) != Some(decl) {
                return false;
            }
        }
        let literal = |n: Node<'_>| {
            matches!(
                n.kind(),
                "integer_literal" | "float_literal" | "boolean_literal" | "char_literal"
            )
        };
        match value.kind() {
            "array_expression" => match value.child_by_field_name("length") {
                Some(len) => unwrap(len).kind() == "integer_literal",
                None => named(value).next().is_some() && named(value).all(literal),
            },
            "macro_invocation" => {
                name_field(value, "macro", bytes) == Some("vec")
                    && named(value)
                        .find(|n| n.kind() == "token_tree")
                        .is_some_and(|tokens| {
                            named(tokens).next().is_some() && named(tokens).all(literal)
                        })
            }
            _ => false,
        }
    }

    /// Follow an integer through immutable locals, `+`, `*` and `-` and the
    /// fields of a struct literal to text parsed in this function. Records each
    /// local it passes through.
    fn parsed_operand<'t>(
        &self,
        expr: Node<'t>,
        family: &mut Vec<Node<'t>>,
        depth: usize,
        bytes: &[u8],
        scope: CrateScope,
        getter: &impl Fn(&StringAccessor) -> bool,
    ) -> bool {
        if depth > MAX_HOPS {
            return false;
        }
        let expr = unwrap(expr);
        let follow = |decl: Node<'t>, value: Option<Node<'t>>, family: &mut Vec<Node<'t>>| {
            if decl.kind() != "let_declaration" || family.contains(&decl) {
                return false;
            }
            family.push(decl);
            value.is_some_and(|v| self.parsed_operand(v, family, depth + 1, bytes, scope, getter))
        };
        match expr.kind() {
            "identifier" => match self.binding(expr, bytes) {
                Some(decl) => follow(decl, decl.child_by_field_name("value"), family),
                None => false,
            },
            "field_expression" => {
                let (Some(record), Some(field)) = (
                    expr.child_by_field_name("value").map(unwrap),
                    name_field(expr, "field", bytes),
                ) else {
                    return false;
                };
                let Some(decl) = (record.kind() == "identifier")
                    .then(|| self.binding(record, bytes))
                    .flatten()
                else {
                    return false;
                };
                let value = decl
                    .child_by_field_name("value")
                    .map(unwrap)
                    .filter(|v| v.kind() == "struct_expression")
                    .and_then(|v| v.child_by_field_name("body"))
                    .and_then(|body| {
                        named(body).find_map(|init| match init.kind() {
                            "field_initializer"
                                if name_field(init, "field", bytes) == Some(field) =>
                            {
                                init.child_by_field_name("value")
                            }
                            "shorthand_field_initializer"
                                if named(init).next().is_some_and(|n| {
                                    n.utf8_text(bytes).is_ok_and(|t| t == field)
                                }) =>
                            {
                                named(init).next()
                            }
                            _ => None,
                        })
                    });
                follow(decl, value, family)
            }
            "binary_expression" => {
                let (Some(left), Some(right), Some(op)) = (
                    expr.child_by_field_name("left"),
                    expr.child_by_field_name("right"),
                    expr.child_by_field_name("operator"),
                ) else {
                    return false;
                };
                let op = op.kind();
                if !matches!(op, "+" | "*" | "-") {
                    return false;
                }
                // Visit both operands so a bound on either one is seen.
                let left = self.parsed_operand(left, family, depth + 1, bytes, scope, getter);
                let right = self.parsed_operand(right, family, depth + 1, bytes, scope, getter);
                left || (op != "-" && right)
            }
            "match_expression" => {
                parsed_match(expr, bytes)
                    && expr
                        .child_by_field_name("value")
                        .is_some_and(|v| self.parsed(v, true, bytes, scope, getter))
            }
            // The access fixes the operand's type to usize or isize.
            _ => self.parsed(expr, true, bytes, scope, getter),
        }
    }

    /// Report a raw access whose extent derives from parsed text and has no
    /// other use in the function, so no comparison, `min`, `clamp`, checked
    /// operation, assertion, helper call or allocation of the same size can
    /// bound it. Storage with a literal element count is reported at High,
    /// other storage at Medium.
    pub(crate) fn unbounded_extent(
        &self,
        call: Node<'_>,
        bytes: &[u8],
        scope: CrateScope,
        getter: &impl Fn(&StringAccessor) -> bool,
    ) -> Option<Severity> {
        let access = self.access(call, bytes, scope)?;
        let mut family = Vec::new();
        if !self.parsed_operand(access.extent, &mut family, 0, bytes, scope, getter) {
            return None;
        }
        let mut literal = false;
        let mut storage_known = false;
        for pointer in &access.pointers {
            let Some((origin, storage)) = self.storage(*pointer, bytes) else {
                continue;
            };
            if !standard_methods(origin, &["as_ptr", "as_mut_ptr"], bytes, scope) {
                return None;
            }
            storage_known = true;
            literal |= self.literal_extent(storage, bytes);
        }
        if !storage_known {
            return None;
        }
        let body = std::iter::successors(Some(call), |n| n.parent())
            .find(|n| n.kind() == "function_item")?
            .child_by_field_name("body")?;
        if constant_branch(call, body, bytes) || !self.sole_uses(&family, body, bytes, scope) {
            return None;
        }
        Some(if literal {
            Severity::High
        } else {
            Severity::Medium
        })
    }

    /// Every other read of the operand's locals feeds the chain itself, a
    /// format string, or the extent of another raw access.
    fn sole_uses(
        &self,
        family: &[Node<'_>],
        body: Node<'_>,
        bytes: &[u8],
        scope: CrateScope,
    ) -> bool {
        let names: BTreeSet<&str> = family
            .iter()
            .filter_map(|decl| name_field(*decl, "pattern", bytes))
            .collect();
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            pending.extend(named(node));
            if node.kind() != "identifier"
                || !node
                    .utf8_text(bytes)
                    .is_ok_and(|t| names.contains(t.trim_start_matches("r#")))
            {
                continue;
            }
            let owner = self.binding(node, bytes);
            if owner.is_some_and(|decl| !family.contains(&decl)) {
                continue;
            }
            let chain = family.iter().any(|decl| {
                decl.child_by_field_name("pattern") == Some(node)
                    || decl
                        .child_by_field_name("value")
                        .is_some_and(|value| is_within(node, value))
            });
            if owner.is_none() && !chain {
                return false;
            }
            if chain || formatted(node, bytes) || self.extent_of_access(node, bytes, scope) {
                continue;
            }
            return false;
        }
        true
    }

    /// The identifier is read by the extent operand of a raw access, this one
    /// or another, through the same steps the provenance follows.
    fn extent_of_access(&self, node: Node<'_>, bytes: &[u8], scope: CrateScope) -> bool {
        let mut operand = node;
        while let Some(parent) = operand.parent().filter(|n| match n.kind() {
            "parenthesized_expression" => true,
            "field_expression" => n.child_by_field_name("value") == Some(operand),
            "binary_expression" => n
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.kind(), "+" | "-" | "*")),
            _ => false,
        }) {
            operand = parent;
        }
        operand
            .parent()
            .filter(|args| args.kind() == "arguments")
            .and_then(|args| args.parent())
            .and_then(|call| self.access(call, bytes, scope))
            .is_some_and(|access| access.extent == operand)
    }
}

fn formatted(node: Node<'_>, bytes: &[u8]) -> bool {
    std::iter::successors(node.parent(), |n| n.parent())
        .take_while(|n| n.kind() == "token_tree" || n.kind() == "macro_invocation")
        .find(|n| n.kind() == "macro_invocation")
        .and_then(|m| m.child_by_field_name("macro"))
        .and_then(|m| {
            let leaf = m.child_by_field_name("name").unwrap_or(m);
            leaf.utf8_text(bytes).ok()
        })
        .is_some_and(|name| FORMAT_MACROS.contains(&name.trim_start_matches("r#")))
}

/// `match text.parse() { Ok(v) => v, _ => <diverge or default> }` with no guard
/// on the arm that yields the parsed value.
fn parsed_match(expr: Node<'_>, bytes: &[u8]) -> bool {
    let Some(body) = expr.child_by_field_name("body") else {
        return false;
    };
    let mut yielded = 0;
    for arm in named(body) {
        let Some(pattern) = arm.child_by_field_name("pattern") else {
            return false;
        };
        let Some(inner) = named(pattern).next() else {
            return false;
        };
        let ok = inner.kind() == "tuple_struct_pattern"
            && inner
                .child_by_field_name("type")
                .and_then(|t| t.utf8_text(bytes).ok())
                == Some("Ok");
        if !ok {
            if pattern.utf8_text(bytes).is_ok_and(|t| t.contains("Ok")) {
                return false;
            }
            continue;
        }
        let mut fields = named(inner).filter(|n| Some(*n) != inner.child_by_field_name("type"));
        let (Some(binding), None) = (fields.next(), fields.next()) else {
            return false;
        };
        if binding.kind() != "identifier"
            || pattern.child_by_field_name("condition").is_some()
            || arm
                .child_by_field_name("value")
                .map(unwrap)
                .is_none_or(|v| {
                    v.kind() != "identifier" || v.utf8_text(bytes) != binding.utf8_text(bytes)
                })
        {
            return false;
        }
        yielded += 1;
    }
    yielded == 1
}

/// The access sits in an arm of an `if` that a constant condition never takes,
/// or under a condition made only of literals that does not fold.
fn constant_branch(call: Node<'_>, body: Node<'_>, bytes: &[u8]) -> bool {
    let mut n = call;
    while let Some(parent) = n.parent() {
        if parent == body {
            break;
        }
        if parent.kind() == "if_expression"
            && let Some(condition) = parent.child_by_field_name("condition")
            && !is_within(call, condition)
        {
            let taken = !parent
                .child_by_field_name("alternative")
                .is_some_and(|alt| is_within(call, alt));
            match constant_bool(condition, bytes, 0) {
                Some(value) if value == taken => {}
                Some(_) => return true,
                None if has_no_names(condition) => return true,
                None => {}
            }
        }
        n = parent;
    }
    false
}

fn has_no_names(n: Node<'_>) -> bool {
    let mut pending = vec![n];
    while let Some(node) = pending.pop() {
        if matches!(
            node.kind(),
            "identifier"
                | "macro_invocation"
                | "call_expression"
                | "field_expression"
                | "scoped_identifier"
                | "self"
        ) {
            return false;
        }
        pending.extend(named(node));
    }
    true
}

fn constant_int(n: Node<'_>, bytes: &[u8], depth: usize) -> Option<i128> {
    if depth > MAX_HOPS {
        return None;
    }
    let n = unwrap(n);
    match n.kind() {
        "integer_literal" => {
            let value = crate::patterns::rust_cast::parse_int_literal(n.utf8_text(bytes).ok()?)?;
            i128::try_from(value)
                .ok()
                .filter(|v| *v <= i128::from(u16::MAX))
        }
        "binary_expression" => {
            let left = constant_int(n.child_by_field_name("left")?, bytes, depth + 1)?;
            let right = constant_int(n.child_by_field_name("right")?, bytes, depth + 1)?;
            let value = match n.child_by_field_name("operator")?.kind() {
                "+" => left.checked_add(right),
                "-" => left.checked_sub(right),
                "*" => left.checked_mul(right),
                "/" => left.checked_div(right),
                "%" => left.checked_rem(right),
                _ => None,
            }?;
            (0..=i128::from(u16::MAX)).contains(&value).then_some(value)
        }
        _ => None,
    }
}

fn constant_bool(n: Node<'_>, bytes: &[u8], depth: usize) -> Option<bool> {
    if depth > MAX_HOPS {
        return None;
    }
    let n = unwrap(n);
    match n.kind() {
        "boolean_literal" => Some(n.utf8_text(bytes).ok()? == "true"),
        "unary_expression" if n.child(0).is_some_and(|op| op.kind() == "!") => {
            Some(!constant_bool(named(n).next()?, bytes, depth + 1)?)
        }
        "binary_expression" => {
            let left = n.child_by_field_name("left")?;
            let right = n.child_by_field_name("right")?;
            let op = n.child_by_field_name("operator")?.kind();
            if matches!(op, "&&" | "||") {
                let (l, r) = (
                    constant_bool(left, bytes, depth + 1)?,
                    constant_bool(right, bytes, depth + 1)?,
                );
                return Some(if op == "&&" { l && r } else { l || r });
            }
            let (l, r) = (
                constant_int(left, bytes, depth + 1)?,
                constant_int(right, bytes, depth + 1)?,
            );
            match op {
                "==" => Some(l == r),
                "!=" => Some(l != r),
                "<" => Some(l < r),
                "<=" => Some(l <= r),
                ">" => Some(l > r),
                ">=" => Some(l >= r),
                _ => None,
            }
        }
        _ => None,
    }
}
