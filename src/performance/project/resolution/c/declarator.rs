//! Compare fixed C prototypes structurally. Parameter names, whitespace,
//! and the spelling of an array parameter as a pointer are immaterial.
use super::*;

pub(super) fn name<'a>(mut node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    for _ in 0..16 {
        match node.kind() {
            "identifier" | "type_identifier" => {
                let name = text(node, bytes);
                return (!name.is_empty() && name.len() <= 256).then_some(name);
            }
            "attributed_declarator" | "parenthesized_declarator" => node = children(node).next()?,
            _ => node = node.child_by_field_name("declarator")?,
        }
    }
    None
}

fn qualifiers(node: Node<'_>, bytes: &[u8], shape: &mut String) -> Option<()> {
    for qualifier in children(node).filter(|n| n.kind() == "type_qualifier") {
        let raw = text(qualifier, bytes);
        if raw.len() > 32 {
            return None;
        }
        shape.push_str(raw);
        shape.push(' ');
    }
    Some(())
}

fn append_type(node: Node<'_>, bytes: &[u8], shape: &mut String) -> Option<()> {
    let ty = node.child_by_field_name("type")?;
    if !matches!(
        ty.kind(),
        "primitive_type" | "type_identifier" | "sized_type_specifier"
    ) {
        return None;
    }
    qualifiers(node, bytes, shape)?;
    let raw = text(ty, bytes);
    if raw.is_empty() || raw.len() > 256 {
        return None;
    }
    shape.push_str(raw);
    Some(())
}

fn pointers<'t>(mut declarator: Node<'t>, bytes: &[u8], shape: &mut String) -> Option<Node<'t>> {
    for _ in 0..16 {
        if !matches!(
            declarator.kind(),
            "pointer_declarator" | "abstract_pointer_declarator"
        ) {
            return Some(declarator);
        }
        shape.push('*');
        qualifiers(declarator, bytes, shape)?;
        let Some(next) = declarator.child_by_field_name("declarator") else {
            return Some(declarator);
        };
        declarator = next;
    }
    None
}

pub(super) fn signature(node: Node<'_>, bytes: &[u8]) -> Option<CFunction> {
    let mut internal = false;
    let mut inline = false;
    let mut shape = String::new();
    for part in children(node) {
        match part.kind() {
            "storage_class_specifier" => match text(part, bytes) {
                "static" => internal = true,
                "extern" => {}
                "inline" | "__inline" | "__inline__" => inline = true,
                _ => return None,
            },
            "attribute_specifier" | "attribute_declaration" | "gnu_asm_expression" => return None,
            _ => {}
        }
    }
    // External inline definitions can coexist with another body.
    if inline && !internal {
        return None;
    }
    append_type(node, bytes, &mut shape)?;
    let function = pointers(node.child_by_field_name("declarator")?, bytes, &mut shape)?;
    if function.kind() != "function_declarator"
        || function.child_by_field_name("declarator")?.kind() != "identifier"
        || children(function).count() != 2
    {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    if node.kind() == "declaration" && children(params).next().is_none() {
        return None;
    }
    for param in children(params) {
        if param.kind() != "parameter_declaration" {
            return None;
        }
        shape.push(',');
        append_type(param, bytes, &mut shape)?;
        if let Some(decl) = param.child_by_field_name("declarator") {
            let inner = pointers(decl, bytes, &mut shape)?;
            match inner.kind() {
                "identifier" | "abstract_pointer_declarator" => {}
                "array_declarator" | "abstract_array_declarator"
                    if inner
                        .child_by_field_name("declarator")
                        .is_none_or(|n| n.kind() == "identifier") =>
                {
                    shape.push('*');
                }
                _ => return None,
            }
        }
        if shape.len() > 4096 {
            return None;
        }
    }
    Some(CFunction {
        signature: short_hash(blake3::hash(shape.as_bytes())),
        internal,
    })
}

// The canonical shape of the POSIX start routine, void *worker(void *).
pub(super) fn thread_entry(signature: u64) -> bool {
    signature == short_hash(blake3::hash(b"void*,void*"))
}
