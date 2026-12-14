//! Legacy RustCrypto primitive constructors and explicit ECB mode.
use super::{callee, canonical_path, children};
use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

pub(crate) const WEAK_CIPHER: Pattern = Pattern {
    id: "rs.crypto.weak_cipher",
    description: "A legacy block or stream cipher, or ECB mode, is selected for encryption",
    query: r#"(call_expression
                 function: [(scoped_identifier name: (identifier) @constructor)
                            (generic_function function:
                               (scoped_identifier name: (identifier) @constructor))]
                 (#match? @constructor "^(r#)?(new|new_from_slice|new_from_slices)$")) @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

pub(crate) fn uses_weak_cipher(call: Node<'_>, code: &[u8]) -> bool {
    let Some(owner) = callee(call).and_then(|f| f.child_by_field_name("path")) else {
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
