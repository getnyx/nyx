//! Legacy RustCrypto primitive constructors and explicit ECB mode.
use super::{
    callee, canonical_path, children, local_initializer, may_write, name_field, pattern_binds,
    peel, spelling,
};
use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

pub(crate) const WEAK_CIPHER: Pattern = Pattern {
    id: "rs.crypto.weak_cipher",
    description: "A legacy block or stream cipher, or ECB mode, is selected for encryption",
    query: r#"(call_expression
                 function: [(scoped_identifier name: (identifier) @operation)
                            (generic_function function:
                               (scoped_identifier name: (identifier) @operation))]
                 (#match? @operation "^(r#)?(new|new_from_slice|new_from_slices)$")) @vuln
               (call_expression
                 function: (field_expression field: (field_identifier) @operation)
                 (#match? @operation "^(r#)?encrypt_block$")) @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

pub(crate) fn uses_weak_cipher(call: Node<'_>, code: &[u8]) -> bool {
    let Some(function) = callee(call) else {
        return false;
    };
    if function.kind() == "field_expression" {
        return independent_aes_blocks(call, function, code).is_some();
    }
    let Some(owner) = function.child_by_field_name("path") else {
        return false;
    };
    let ty = owner.child_by_field_name("type").unwrap_or(owner);
    let Some(path) = canonical_path(ty, code) else {
        return false;
    };
    if legacy_cipher(&path) || matches!(path.as_str(), "ecb::Encryptor" | "ecb::Decryptor") {
        return true;
    }
    // These types initialize a block cipher through their first type parameter.
    // Match the concrete argument, never the generic mode, which can also wrap AES.
    matches!(
        path.as_str(),
        "cbc::Encryptor"
            | "cbc::Decryptor"
            | "cfb_mode::Encryptor"
            | "cfb_mode::Decryptor"
            | "ofb::Ofb"
    ) && owner
        .child_by_field_name("type_arguments")
        .and_then(|args| children(args).next())
        .and_then(|primitive| canonical_path(primitive, code))
        .is_some_and(|p| legacy_cipher(&p))
}

fn legacy_cipher(path: &str) -> bool {
    matches!(
        path,
        "des::Des"
            | "des::TdesEde2"
            | "des::TdesEde3"
            | "des::TdesEee2"
            | "des::TdesEee3"
            | "blowfish::Blowfish"
            | "rc4::Rc4"
            | "cast5::Cast5"
            | "idea::Idea"
    )
}

/// Applying bare AES to independent blocks of padded text implements ECB.
/// Independent encryption of other block streams can generate a keystream.
fn independent_aes_blocks(call: Node<'_>, function: Node<'_>, code: &[u8]) -> Option<()> {
    let receiver = function.child_by_field_name("value")?;
    let name = spelling(receiver, code)?;
    if receiver.kind() != "identifier"
        || name_field(function, "field", code) != Some("encrypt_block")
    {
        return None;
    }
    let statement = call.parent()?;
    let statement = if statement.kind() == "expression_statement" {
        statement
    } else {
        call
    };
    let body = statement.parent()?;
    let loop_node = body.parent()?;
    if loop_node.kind() != "for_expression"
        || children(body).next() != Some(statement)
        || children(body).nth(1).is_some()
    {
        return None;
    }
    let chunks = loop_node.child_by_field_name("value")?;
    let chunk_method = callee(chunks)?;
    if !matches!(
        name_field(chunk_method, "field", code),
        Some("chunks_exact_mut" | "chunks_mut")
    ) || !is_aes_block_size(one_argument(chunks)?, code)
    {
        return None;
    }
    let buffer = chunk_method.child_by_field_name("value")?;
    padded_text(loop_node, buffer, code)?;
    let chunk = loop_node.child_by_field_name("pattern")?;
    let block_arg = block_argument(one_argument(call)?, code, 0)?;
    if chunk.kind() != "identifier" || spelling(chunk, code)? != spelling(block_arg, code)? {
        return None;
    }
    let initializer = local_initializer(receiver, code)
        .or_else(|| condition_initializer(loop_node, name, code))?;
    let constructor = unwrap_constructor(initializer, code)?;
    let owner = constructor.child_by_field_name("path")?;
    if !matches!(
        name_field(constructor, "name", code),
        Some("new" | "new_from_slice")
    ) {
        return None;
    }
    matches!(
        canonical_path(owner, code)?.as_str(),
        "aes::Aes128" | "aes::Aes192" | "aes::Aes256"
    )
    .then_some(())
}

/// Establish that the buffer comes from copying text and applying PKCS#7
/// padding. Consecutive statements rule out a buffer update between that
/// copy, padding calculation, resize, and encryption loop.
fn padded_text(loop_node: Node<'_>, buffer: Node<'_>, code: &[u8]) -> Option<()> {
    let buffer_name = identifier(buffer, code)?;
    let resize = prior_statement(containing_statement(loop_node)?)?;
    let padding = prior_statement(resize)?;
    let origin = prior_statement(padding)?;
    if origin.kind() != "let_declaration"
        || padding.kind() != "let_declaration"
        || identifier(origin.child_by_field_name("pattern")?, code)? != buffer_name
    {
        return None;
    }
    let padding_name = identifier(padding.child_by_field_name("pattern")?, code)?;
    let (text_bytes, to_vec_args) =
        method_named(origin.child_by_field_name("value")?, "to_vec", code)?;
    let (_, as_bytes_args) = method_named(text_bytes, "as_bytes", code)?;
    if children(to_vec_args).next().is_some() || children(as_bytes_args).next().is_some() {
        return None;
    }

    let (block, remainder) = binary(padding.child_by_field_name("value")?, "-")?;
    let (length, modulus) = binary(remainder, "%")?;
    if !is_aes_block_size(block, code)
        || !is_aes_block_size(modulus, code)
        || !buffer_length(length, buffer_name, code)
    {
        return None;
    }

    let (resized_buffer, args) = method_named(resize.named_child(0)?, "resize", code)?;
    let mut args = children(args);
    let (length, appended) = binary(args.next()?, "+")?;
    let byte = peel(args.next()?)?;
    (identifier(resized_buffer, code)? == buffer_name
        && args.next().is_none()
        && buffer_length(length, buffer_name, code)
        && identifier(appended, code)? == padding_name
        && byte.kind() == "type_cast_expression"
        && spelling(byte.child_by_field_name("type")?, code)? == "u8"
        && identifier(byte.child_by_field_name("value")?, code)? == padding_name)
        .then_some(())
}

fn containing_statement(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    Some(if parent.kind() == "expression_statement" {
        parent
    } else {
        node
    })
}

fn prior_statement(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), |n| n.prev_named_sibling())
        .find(|n| !n.is_extra())
}

fn identifier<'c>(node: Node<'_>, code: &'c [u8]) -> Option<&'c str> {
    let node = peel(node)?;
    (node.kind() == "identifier").then(|| spelling(node, code))?
}

fn is_aes_block_size(node: Node<'_>, code: &[u8]) -> bool {
    peel(node)
        .is_some_and(|node| node.kind() == "integer_literal" && spelling(node, code) == Some("16"))
}

fn binary<'t>(node: Node<'t>, operator: &str) -> Option<(Node<'t>, Node<'t>)> {
    let node = peel(node)?;
    if node.kind() != "binary_expression"
        || node.child_by_field_name("operator")?.kind() != operator
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn method_named<'t>(call: Node<'t>, name: &str, code: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
    let call = peel(call)?;
    let function = callee(call)?;
    if function.kind() != "field_expression" || name_field(function, "field", code)? != name {
        return None;
    }
    Some((
        function.child_by_field_name("value")?,
        call.child_by_field_name("arguments")?,
    ))
}

fn buffer_length(call: Node<'_>, buffer: &str, code: &[u8]) -> bool {
    method_named(call, "len", code).is_some_and(|(receiver, args)| {
        identifier(receiver, code) == Some(buffer) && children(args).next().is_none()
    })
}

fn one_argument(call: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(call.child_by_field_name("arguments")?);
    let first = args.next()?;
    args.next().is_none().then_some(first)
}

fn block_argument<'t>(argument: Node<'t>, code: &[u8], depth: usize) -> Option<Node<'t>> {
    if depth == 4 {
        return None;
    }
    let value = peel(argument)?;
    if value.kind() == "identifier" {
        return Some(value);
    }
    let function = callee(value)?;
    if matches!(
        name_field(function, "field", code),
        Some("try_into" | "unwrap" | "expect")
    ) {
        return block_argument(function.child_by_field_name("value")?, code, depth + 1);
    }
    if matches!(
        canonical_path(function, code)?.as_str(),
        "aes::cipher::generic_array::GenericArray::from_mut_slice"
            | "cipher::generic_array::GenericArray::from_mut_slice"
            | "generic_array::GenericArray::from_mut_slice"
    ) {
        return block_argument(one_argument(value)?, code, depth + 1);
    }
    None
}

fn unwrap_constructor<'t>(initializer: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let function = callee(peel(initializer)?)?;
    if matches!(
        name_field(function, "field", code),
        Some("unwrap" | "expect")
    ) {
        callee(peel(function.child_by_field_name("value")?)?)
    } else {
        Some(function)
    }
}

/// Only the then branch of a direct `if let Ok(..)` binds this cipher.
fn condition_initializer<'t>(loop_node: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let statement = containing_statement(loop_node)?;
    let block = statement.parent()?;
    let guard = block.parent()?;
    if guard.kind() != "if_expression" || guard.child_by_field_name("consequence") != Some(block) {
        return None;
    }
    let condition = guard.child_by_field_name("condition")?;
    if condition.kind() != "let_condition" {
        return None;
    }
    let pattern = condition.child_by_field_name("pattern")?;
    let ty = pattern.child_by_field_name("type")?;
    if pattern.kind() != "tuple_struct_pattern" || spelling(ty, code) != Some("Ok") {
        return None;
    }
    let mut parts = children(pattern).filter(|n| *n != ty);
    let binding = parts.next()?;
    if parts.next().is_some()
        || binding.kind() != "identifier"
        || spelling(binding, code) != Some(name)
    {
        return None;
    }
    if children(block)
        .take_while(|stmt| *stmt != statement)
        .any(|stmt| {
            stmt.child_by_field_name("pattern")
                .is_some_and(|p| pattern_binds(p, name, code))
                || may_write(stmt, name, code)
        })
    {
        return None;
    }
    condition.child_by_field_name("value")
}
