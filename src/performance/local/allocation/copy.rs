//! Require a full copy of a stable standard sequence and a closed set of
//! consumers. A subscript can be a store and an iterator can escape, so
//! recognizing the first operation on the copy is not enough.
use super::*;

pub(super) fn classify<'a>(c: &Candidate<'a, '_>) -> Option<Proven<'a>> {
    let id = c.op.subject;
    if c.op.units != Bound::Length(id) {
        return None;
    }
    let ty = c.param_type(id)?;
    let (source, method) = if c.python && c.node.kind() == "subscript" {
        // Extraction only records a copy for a full slice.
        (c.node.child_by_field_name("value")?, "slice")
    } else {
        let f = call(c.node, c.bytes)?;
        let source = match (c.python, f.leaf, f.receiver) {
            (true, "list", None) if c.builtin("list") => only_argument(f.args)?,
            (true, "copy", Some(receiver))
            | (false, "clone" | "to_vec" | "to_owned", Some(receiver))
                if children(f.args).next().is_none() =>
            {
                receiver
            }
            _ => return None,
        };
        (source, f.leaf)
    };
    let name = c.text(source);
    // Reading the length of an immutable tuple at this exact site needs
    // no cached value and cannot observe a change to one of its elements.
    // Keep the rebinding checks even when another call occurs in the loop.
    let tuple_length = c.python
        && method == "list"
        && ty.split('[').next().is_some_and(|t| t.trim() == "tuple")
        && size_read(c, c.node);
    if source.kind() != "identifier"
        || !(if tuple_length {
            c.stable_argument(id, name)
        } else {
            c.stable(id, name)
        })
    {
        return None;
    }
    if c.python {
        let kind = ty.split('[').next()?.trim();
        if !((kind == "list" || kind == "tuple" && method == "list") && c.builtin(kind)) {
            return None;
        }
    } else {
        // Extra indirection can select a reference clone instead of a copy.
        if (matches!(method, "clone" | "to_owned") && !c.direct_parameter(id, name))
            || !c.rust_std(method)
        {
            return None;
        }
        let ty = ty.strip_prefix('&').unwrap_or(ty).trim_start();
        let safe = if let Some(element) = ty.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            method != "clone" && primitive(c, element.trim())
        } else if matches!(ty, "str" | "String") {
            (ty == "String" || method == "to_owned") && method != "to_vec" && c.rust_std(ty)
        } else {
            plain_vector(c, ty)
        };
        if !safe {
            return None;
        }
    }
    let kind = if size_read(c, c.node) {
        // The existing Rust clone rule owns direct size checks locally.
        if !c.helper() && method == "clone" {
            return None;
        }
        ExportKind::Copy
    } else if read(c, c.node) {
        ExportKind::ReadCopy
    } else {
        local_uses(c, Temporary::Copy)?
    };
    Some(Proven::new(kind, name))
}

pub(super) fn read(c: &Candidate<'_, '_>, value: Node<'_>) -> bool {
    let (Some(element), Some(parent)) = (element_type(c, c.op.subject), value.parent()) else {
        return false;
    };
    if c.python
        && !element.is_empty()
        && !(matches!(element, "int" | "float" | "bool" | "str" | "bytes") && c.builtin(element))
    {
        return false;
    }
    if matches!(parent.kind(), "subscript" | "index_expression") {
        let mut parts = children(parent);
        let Some(index) = parts.nth(1) else {
            return false;
        };
        return parent.named_child(0) == Some(value)
            && parts.next().is_none()
            && index.next_sibling().is_some_and(|n| n.kind() == "]")
            && integer_index(c, index)
            && element_read(c, parent);
    }

    if c.python {
        if parent.kind() == "not_operator" || parent.child_by_field_name("condition") == Some(value)
        {
            return true;
        }
        // Comparisons and reductions can dispatch to user code. Require
        // declared primitive elements, including on the other side of 'in'.
        if element.is_empty() {
            return false;
        }
        if parent.kind() == "comparison_operator"
            && parent.named_child_count() == 2
            && parent.named_child(1) == Some(value)
            && let Some(key) = parent.named_child(0)
        {
            return matches!(
                c.bytes[key.end_byte()..value.start_byte()].trim_ascii(),
                b"in" | b"not in"
            ) && scalar(c, key, element);
        }
    }
    let Some(f) = parent.parent().and_then(|n| call(n, c.bytes)) else {
        return false;
    };
    match (c.python, f.leaf, f.receiver) {
        (true, "sum" | "min" | "max" | "any" | "all", None) => {
            c.builtin(f.leaf)
                && only_argument(f.args) == Some(value)
                && (f.leaf != "sum" || matches!(element, "int" | "float" | "bool"))
        }
        (true, "index" | "count", Some(receiver)) | (false, "contains", Some(receiver)) => {
            receiver == value
                && (c.python || c.rust_std("contains"))
                && only_argument(f.args).is_some_and(|key| scalar(c, peel(key), element))
        }
        _ => false,
    }
}

// Accept value reads. In particular, don't turn a store, a borrow of an
// element, a range view or a pattern binding by reference into a read.
fn element_read(c: &Candidate<'_, '_>, index: Node<'_>) -> bool {
    let Some(parent) = index.parent() else {
        return false;
    };
    match parent.kind() {
        "assignment"
        | "augmented_assignment"
        | "assignment_expression"
        | "compound_assignment_expr" => parent.child_by_field_name("right") == Some(index),
        "let_declaration" => parent
            .child_by_field_name("pattern")
            .is_some_and(|p| matches!(p.kind(), "identifier" | "_")),
        "return_statement"
        | "return_expression"
        | "binary_operator"
        | "binary_expression"
        | "comparison_operator"
        | "not_operator"
        | "type_cast_expression" => true,
        "block" => !c.python && c.function.child_by_field_name("body") == Some(parent),
        "list_comprehension" | "set_comprehension" => {
            parent.child_by_field_name("body") == Some(index)
        }
        _ => parent.child_by_field_name("condition") == Some(index),
    }
}

// Unknown Python index objects can invoke __index__ after the copy but
// before the lookup. Rust's dereference may also call user code. Require
// the identifier being dereferenced to come from a known primitive input.
pub(super) fn integer_index(c: &Candidate<'_, '_>, index: Node<'_>) -> bool {
    match (c.python, index.kind()) {
        (true, "integer" | "identifier" | "unary_operator") => scalar(c, index, "int"),
        (false, "integer_literal" | "identifier") => scalar(c, index, "usize"),
        (false, "unary_expression") if index.child(0).is_some_and(|n| n.kind() == "*") => {
            only_argument(index)
                .is_some_and(|key| key.kind() == "identifier" && scalar(c, key, "usize"))
        }
        _ => false,
    }
}

fn scalar(c: &Candidate<'_, '_>, node: Node<'_>, ty: &str) -> bool {
    match node.kind() {
        "integer" | "integer_literal" | "float" | "float_literal" | "true" | "false"
        | "boolean_literal" | "char_literal" => return true,
        "string" => return !children(node).any(|n| n.kind() == "interpolation"),
        "unary_operator" => {
            return node.child(0).is_some_and(|n| n.kind() == "-")
                && only_argument(node).is_some_and(|n| n.kind() == "integer");
        }
        "identifier" => {}
        _ => return false,
    }
    let name = c.text(node);
    if c.bindings.written(name) || !(c.builtin(ty) || c.rust_std(ty)) {
        return false;
    }
    let target = c
        .enclosing
        .child_by_field_name(if c.python { "left" } else { "pattern" });
    if target.is_some_and(|n| c.text(peel(n)) == name)
        && let Some(region) = c.op.repeated_by.and_then(|i| c.facts.loops.get(i as usize))
    {
        if element_type(c, region.input) == Some(ty) {
            return true;
        }
        return c
            .enclosing
            .child_by_field_name(if c.python { "right" } else { "value" })
            .is_some_and(|iter| {
                if c.python {
                    ty == "int"
                        && c.builtin("range")
                        && call(iter, c.bytes)
                            .is_some_and(|f| f.receiver.is_none() && f.leaf == "range")
                } else {
                    iter.kind() == "range_expression"
                }
            });
    }
    c.summary
        .param_names
        .iter()
        .position(|p| p == name)
        .and_then(|i| c.param_type(Value::Param(i as u32)))
        .is_some_and(|param| {
            if c.python {
                param == ty
            } else {
                param.strip_prefix('&').unwrap_or(param) == ty
            }
        })
}
