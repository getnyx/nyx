//! Short-lived scratch storage and read-only copies.
mod copy;
mod filled;

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Temporary {
    Copy,
    Bytes,
    Vector,
    InferredVector,
    String,
    Filled,
}

pub(super) fn classify<'a>(c: &Candidate<'a, '_>) -> Option<Proven<'a>> {
    if c.op.kind == OperationKind::Copy {
        return copy::classify(c);
    }

    if c.op.kind != OperationKind::Allocate {
        return None;
    }
    if let Some(size) = filled_size(c.node, c.bytes) {
        return filled::classify(c, size);
    }
    let invocation = call(c.node, c.bytes)?;
    let size = only_argument(invocation.args)?;
    let buffer = match (c.python, invocation.leaf) {
        (true, "bytearray") if invocation.receiver.is_none() && c.builtin("bytearray") => {
            Temporary::Bytes
        }
        (false, "with_capacity") => rust_scratch(c, c.text(invocation.function))?,
        _ => return None,
    };
    if !invariant_size(c, size)
        || !(buffer == Temporary::Bytes && c.helper() && size_read(c, c.node)
            || local_uses(c, buffer).is_some())
    {
        return None;
    }
    Some(Proven::new(ExportKind::Buffer, c.text(invocation.function)))
}

pub(super) fn advice(proven: Proven<'_>, python: bool) -> Advice {
    if proven.kind == ExportKind::Copy {
        let name = proven.name;
        Advice {
            operation: format!("copies `{name}` just to check its size"),
            suggestion: if python {
                format!("Use `len({name})` directly at the same point in the loop.")
            } else {
                format!("Call `len()` or `is_empty()` directly on `{name}`.")
            },
        }
    } else if proven.kind == ExportKind::ReadCopy {
        Advice {
            operation: format!("copies `{}` for read-only access", proven.name),
            suggestion: if python {
                "Read directly from the original sequence where the copy is used.".into()
            } else {
                "Borrow the original slice for these reads.".into()
            },
        }
    } else if proven.kind == ExportKind::Filled {
        Advice {
            operation: if python {
                "rebuilds a filled scratch list".into()
            } else {
                "rebuilds a filled scratch vector".into()
            },
            suggestion: "Allocate on first use and reuse the storage. Reset any elements that are read before they are overwritten.".into(),
        }
    } else if python {
        Advice {
            operation: "allocates a fresh zeroed `bytearray`".into(),
            suggestion: "Allocate on first use and reuse the buffer. Restore any bytes that must start at zero.".into(),
        }
    } else {
        Advice {
            operation: "reserves fresh scratch storage with `with_capacity`".into(),
            suggestion: "Reserve capacity on first use and call `clear()` between iterations to retain the allocation.".into(),
        }
    }
}

fn only_argument(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(node);
    let arg = args.next()?;
    args.next().is_none().then_some(arg)
}

fn invariant_size(c: &Candidate<'_, '_>, size: Node<'_>) -> bool {
    match c.op.units {
        // rust_memory already checks positive literal capacities.
        Bound::Fixed(n) => {
            n > 0
                && ((c.python && size.kind() == "integer")
                    || (!c.python
                        && (c.helper() || c.node.kind() == "macro_invocation")
                        && size.kind() == "integer_literal"))
        }
        Bound::Scalar(id) => {
            let ty = if c.python { "int" } else { "usize" };
            size.kind() == "identifier"
                && c.param_type(id) == Some(ty)
                && (if c.python {
                    c.builtin(ty)
                } else {
                    c.rust_std(ty)
                })
                && c.stable(id, c.text(size))
        }
        Bound::Length(id) => {
            let (Some(f), Some(ty)) = (call(size, c.bytes), c.param_type(id)) else {
                return false;
            };
            let builtin_length = if c.python {
                let name = ty.split('[').next().unwrap_or_default();
                matches!(name, "list" | "tuple" | "str" | "bytes" | "bytearray")
                    && c.builtin(name)
                    && f.receiver.is_none()
                    && c.builtin("len")
                    && only_argument(f.args).is_some_and(|n| n.kind() == "identifier")
            } else {
                let ty = ty.strip_prefix('&').unwrap_or(ty);
                (ty.starts_with('[')
                    || plain_vector(c, ty)
                    || matches!(ty, "str" | "String") && c.rust_std(ty))
                    && f.receiver.is_some_and(|n| n.kind() == "identifier")
                    && children(f.args).next().is_none()
            };
            f.leaf == "len"
                && builtin_length
                && f.receiver
                    .or_else(|| only_argument(f.args))
                    .is_some_and(|receiver| c.stable(id, c.text(receiver)))
        }
        Bound::Unknown => false,
    }
}

fn plain_vector(c: &Candidate<'_, '_>, ty: &str) -> bool {
    let Some((path, arg)) = ty.strip_suffix('>').and_then(|s| s.split_once('<')) else {
        return false;
    };
    let path = path.trim_end_matches("::").trim();
    matches!(path, "Vec" | "std::vec::Vec" | "alloc::vec::Vec")
        && c.rust_std(path.split("::").next().unwrap_or_default())
        && primitive(c, arg.trim())
}

fn rust_scratch(c: &Candidate<'_, '_>, function: &str) -> Option<Temporary> {
    let ty = function.strip_suffix("::with_capacity")?;
    if matches!(
        ty,
        "String" | "std::string::String" | "alloc::string::String"
    ) && c.rust_std(ty.split("::").next()?)
    {
        return Some(Temporary::String);
    }
    let ty = if ty == "Vec" && c.rust_std(ty) {
        let Some(annotation) = c.node.parent()?.child_by_field_name("type") else {
            return Some(Temporary::InferredVector);
        };
        c.text(annotation)
    } else {
        ty
    };
    plain_vector(c, ty).then_some(Temporary::Vector)
}

fn size_read(c: &Candidate<'_, '_>, value: Node<'_>) -> bool {
    let Some(f) = value
        .parent()
        .and_then(|n| n.parent())
        .and_then(|n| call(n, c.bytes))
    else {
        return false;
    };
    if c.python {
        f.leaf == "len"
            && f.receiver.is_none()
            && only_argument(f.args) == Some(value)
            && c.builtin("len")
    } else {
        f.receiver == Some(value)
            && children(f.args).next().is_none()
            && matches!(f.leaf, "len" | "is_empty")
    }
}

fn scratch_access(c: &Candidate<'_, '_>, buffer: Temporary, value: Node<'_>) -> bool {
    if buffer == Temporary::Filled {
        return filled::access(c, value);
    }
    let Some(parent) = value.parent() else {
        return false;
    };
    if buffer == Temporary::Bytes {
        return parent.kind() == "subscript"
            && parent.child_by_field_name("value") == Some(value)
            && parent
                .child_by_field_name("subscript")
                .is_some_and(|index| index.kind() == "integer");
    }
    let Some(f) = parent.parent().and_then(|n| call(n, c.bytes)) else {
        return false;
    };
    if f.receiver != Some(value) {
        return false;
    }
    match (buffer, f.leaf) {
        (Temporary::Vector, "push" | "resize") | (Temporary::String, "push" | "push_str") => true,
        // An untyped Vec might contain zero-sized values. A scalar literal
        // proves that a push needs real storage without inferring its type.
        (Temporary::InferredVector, "push") => only_argument(f.args).is_some_and(|arg| {
            matches!(
                arg.kind(),
                "integer_literal" | "float_literal" | "char_literal" | "boolean_literal"
            )
        }),
        _ => false,
    }
}

/// Accept only a direct binding in the enclosing body. Inspect every use, including
/// after the loop (Python locals survive it) and captures in deferred code.
fn local_uses(c: &Candidate<'_, '_>, buffer: Temporary) -> Option<ExportKind> {
    let decl = c.node.parent()?;
    let body = c.enclosing.child_by_field_name("body")?;
    let binding = match decl.kind() {
        "assignment" if decl.parent().and_then(|n| n.parent()) == Some(body) => {
            decl.child_by_field_name("left")
        }
        "let_declaration" if decl.parent() == Some(body) => decl.child_by_field_name("pattern"),
        _ => return None,
    }
    .filter(|n| n.kind() == "identifier")?;
    let name = c.text(binding).trim_start_matches("r#");
    let mut observed = None;
    let mut pending = vec![c.function];
    // Fact extraction skips deferred bodies. Looking for captured uses still
    // needs to visit them, so limit this walk independently.
    let mut remaining = 16_384;
    while let Some(node) = pending.pop() {
        remaining -= 1;
        if buffer == Temporary::Filled && node == c.node {
            continue;
        }
        if node.kind() == "macro_invocation" && body.byte_range().contains(&node.start_byte()) {
            // Format strings may capture locals without an identifier node.
            return None;
        }
        if !matches!(node.kind(), "identifier" | "shorthand_field_identifier") {
            if node.named_child_count() > remaining - pending.len() {
                return None;
            }
            pending.extend(children(node));
            continue;
        }
        let ident = c.text(node).trim_start_matches("r#");
        // In `copy = data.copy()` the attribute does not read the local.
        if node
            .parent()
            .is_some_and(|p| p.child_by_field_name("attribute") == Some(node))
        {
            continue;
        }
        if c.python && matches!(ident, "locals" | "vars" | "eval" | "exec") {
            return None;
        }
        if node == binding || name != ident {
            continue;
        }
        if node.start_byte() < decl.end_byte()
            || !body.byte_range().contains(&node.start_byte())
            || std::iter::successors(node.parent(), Node::parent)
                .take_while(|n| *n != body)
                .any(|n| {
                    matches!(
                        n.kind(),
                        "function_definition"
                            | "function_item"
                            | "lambda"
                            | "closure_expression"
                            | "async_block"
                            | "generator_expression"
                            | "delete_statement"
                            | "class_definition"
                    )
                })
        {
            return None;
        }
        if size_read(c, node) {
            match buffer {
                Temporary::Copy => {
                    observed.get_or_insert(ExportKind::Copy);
                }
                Temporary::Bytes => observed = Some(ExportKind::Buffer),
                Temporary::Filled => observed = Some(ExportKind::Filled),
                _ => {}
            }
        } else if buffer == Temporary::Copy && copy::read(c, node) {
            observed = Some(ExportKind::ReadCopy);
        } else if scratch_access(c, buffer, node) {
            observed = Some(ExportKind::Buffer);
        } else {
            return None;
        }
    }
    observed
}
