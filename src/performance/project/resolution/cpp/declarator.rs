//! Match a bounded, fixed prototype including cv qualifiers, references,
//! pointer levels and standard type arguments. Ignore parameter names.
use super::*;

impl CppBindings {
    pub(in crate::performance) fn type_name(ty: Node<'_>, bytes: &[u8]) -> Option<String> {
        if ty.byte_range().len() > 256 {
            return None;
        }
        spelling(ty, bytes)
    }
}

// Read the parser's tokens, so comments and spacing around :: and <...>
// don't affect lookup. Adjacent words must remain distinct (unsigned int
// and the user-defined unsignedint can name different types).
pub(super) fn spelling(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut result = String::new();
    let mut word = false;
    let mut cursor = node.walk();
    loop {
        let part = cursor.node();
        if !part.is_extra() {
            if cursor.goto_first_child() {
                continue;
            }
            let token = text(part, bytes);
            let next_word = match token {
                "::" | "<" | ">" | "," => false,
                "" | "inline" => return None,
                _ if token.chars().all(|c| c.is_alphanumeric() || c == '_') => true,
                _ => return None,
            };
            if word && next_word {
                result.push(' ');
            }
            result.push_str(token);
            word = next_word;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return (!result.is_empty()).then_some(result);
            }
        }
    }
}

pub(super) fn name<'a>(mut part: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    for _ in 0..16 {
        part = match part.kind() {
            "identifier" | "type_identifier" | "field_identifier" | "qualified_identifier" => {
                let name = text(part, bytes);
                return (!name.is_empty() && name.len() <= 256).then_some(name);
            }
            "attributed_declarator" | "parenthesized_declarator" | "reference_declarator" => {
                children(part).next()?
            }
            "template_function" => part.child_by_field_name("name")?,
            _ => part.child_by_field_name("declarator")?,
        };
    }
    None
}

fn qualifiers(node: Node<'_>, bytes: &[u8], shape: &mut String) -> Option<()> {
    for part in children(node).filter(|n| n.kind() == "type_qualifier") {
        if text(part, bytes) != "const" {
            return None;
        }
        shape.push_str("const ");
    }
    Some(())
}

fn append_type<'t>(node: Node<'t>, bytes: &[u8], shape: &mut String) -> Option<Option<Node<'t>>> {
    let ty = node.child_by_field_name("type")?;
    let name = CppBindings::type_name(ty, bytes)?;
    match ty.kind() {
        "primitive_type" | "sized_type_specifier" => {}
        "type_identifier" if matches!(name.as_str(), "size_t" | "FILE" | "sqlite3" | "CURL") => {}
        "qualified_identifier" if name.starts_with("std::") => {}
        _ => return None,
    }
    qualifiers(node, bytes, shape)?;
    shape.push_str(&name);
    let mut part = node.child_by_field_name("declarator");
    for _ in 0..16 {
        let Some(d) = part else { return Some(None) };
        part = match d.kind() {
            "pointer_declarator" | "abstract_pointer_declarator" => {
                shape.push('*');
                qualifiers(d, bytes, shape)?;
                d.child_by_field_name("declarator")
            }
            "reference_declarator" | "abstract_reference_declarator" => {
                shape.push_str(match d.child(0)?.kind() {
                    "&" => "&",
                    "&&" => "&&",
                    _ => return None,
                });
                children(d).next()
            }
            _ => return Some(Some(d)),
        };
    }
    None
}

pub(super) fn signature(node: Node<'_>, bytes: &[u8]) -> Option<CppFunction> {
    let mut internal = false;
    let mut inline = false;
    for part in children(node) {
        match part.kind() {
            "storage_class_specifier" => match text(part, bytes) {
                "static" => internal = true,
                "inline" => inline = true,
                "extern" => {}
                _ => return None,
            },
            "attribute_declaration" | "attribute_specifier" | "gnu_asm_expression" => return None,
            _ => {}
        }
    }
    let mut shape = String::new();
    let function = append_type(node, bytes, &mut shape)??;
    if function.kind() != "function_declarator"
        || function.child_by_field_name("declarator")?.kind() != "identifier"
        || children(function).count() != 2
    {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    // In this grammar the ellipsis of a C-style variadic is anonymous.
    if params
        .children(&mut params.walk())
        .any(|n| n.kind() == "...")
    {
        return None;
    }
    for param in children(params) {
        shape.push(',');
        if param.kind() != "parameter_declaration"
            || append_type(param, bytes, &mut shape)?.is_some_and(|id| id.kind() != "identifier")
            || shape.len() > 4096
        {
            return None;
        }
    }
    Some(CppFunction {
        signature: short_hash(blake3::hash(shape.as_bytes())),
        internal,
        inline,
    })
}

pub(super) fn worker(function: CppFunction) -> bool {
    function.signature == short_hash(blake3::hash(b"void,int"))
}
