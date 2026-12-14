//! Rust crypto patterns confirm the crate and how the value is used.
use super::name_field;
use crate::evidence::Confidence;
use crate::patterns::go_rand::names_secret;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use crate::rust_resolve::{lexical_module_path, lexical_scope_uses};
use std::collections::BTreeSet;
use tree_sitter::Node;

#[path = "rust_weak_cipher.rs"]
mod weak_cipher;
pub(crate) use weak_cipher::{WEAK_CIPHER, uses_weak_cipher};

pub(crate) const WEAK_RANDOM: Pattern = Pattern {
    id: "rs.crypto.insecure_random",
    description: "A non-cryptographic or weakly seeded RNG supplies security-sensitive material",
    query: r#"(call_expression
                 function: [(identifier) @method
                            (scoped_identifier name: (identifier) @method)
                            (field_expression field: (field_identifier) @method)
                            (generic_function function:
                              [(identifier) @method
                               (scoped_identifier name: (identifier) @method)
                               (field_expression field: (field_identifier) @method)])]
                 (#match? @method "^(r#)?(gen|gen_range|gen_bool|random|random_range|random_bool|next_u32|next_u64|try_next_u32|try_next_u64|fill|fill_bytes|try_fill_bytes|bool|char|digit|alphabetic|alphanumeric|lowercase|uppercase|f32|f64|[iu](8|16|32|64|128|size))$")) @vuln"#,
    severity: Severity::Low,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::Medium,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Generator {
    Fastrand,
    Rand,
}

pub(crate) fn uses_weak_random(call: Node<'_>, code: &[u8]) -> bool {
    match weak_random_output(call, code) {
        Some("fill" | "fill_bytes" | "try_fill_bytes") => call
            .child_by_field_name("arguments")
            .and_then(|args| children(args).next())
            .and_then(peel)
            .and_then(|arg| target_name(arg, code))
            .is_some_and(names_secret),
        Some(_) => reaches_security_use(call, code, &mut 128),
        None => false,
    }
}

fn weak_random_output<'a>(call: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let function = callee(call)?;
    if function.kind() != "field_expression" {
        let method = name_field(function, "name", code).or_else(|| spelling(function, code))?;
        let path = canonical_path(function, code)?;
        return (fastrand_output(method) && path.strip_prefix("fastrand::") == Some(method))
            .then_some(method);
    }
    let method = name_field(function, "field", code)?;
    let receiver = function.child_by_field_name("value")?;
    let weak = match generator(receiver, code, 0)? {
        Generator::Fastrand => fastrand_output(method),
        Generator::Rand => rand_output(method),
    };
    weak.then_some(method)
}

fn fastrand_output(method: &str) -> bool {
    matches!(
        method,
        "bool"
            | "char"
            | "digit"
            | "alphabetic"
            | "alphanumeric"
            | "lowercase"
            | "uppercase"
            | "f32"
            | "f64"
            | "fill"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
    )
}

fn rand_output(method: &str) -> bool {
    matches!(
        method,
        "gen"
            | "gen_range"
            | "gen_bool"
            | "random"
            | "random_range"
            | "random_bool"
            | "next_u32"
            | "next_u64"
            | "try_next_u32"
            | "try_next_u64"
            | "fill"
            | "fill_bytes"
            | "try_fill_bytes"
    )
}

fn generator(mut value: Node<'_>, code: &[u8], depth: usize) -> Option<Generator> {
    if depth == 8 {
        return None;
    }
    value = peel(value)?;
    if value.kind() == "identifier" {
        return generator(local_initializer(value, code)?, code, depth + 1);
    }
    let p = canonical_path(callee(value)?, code)?;
    let (owner, ctor) = p.rsplit_once("::")?;
    match (owner, ctor) {
        ("fastrand::Rng", "new" | "with_seed" | "default") => Some(Generator::Fastrand),
        // StdRng is cryptographically secure when seeded with adequate
        // entropy. Its documentation excludes seed_from_u64 for that use.
        ("rand::rngs::StdRng", "seed_from_u64") => Some(Generator::Rand),
        (
            "rand::rngs::SmallRng",
            "seed_from_u64" | "from_seed" | "from_rng" | "try_from_rng" | "from_entropy"
            | "from_os_rng" | "try_from_os_rng",
        ) => Some(Generator::Rand),
        _ => None,
    }
}

fn reaches_security_use(mut value: Node<'_>, code: &[u8], budget: &mut usize) -> bool {
    while let Some(parent) = value.parent() {
        let Some(remaining) = budget.checked_sub(1) else {
            return false;
        };
        *budget = remaining;
        match parent.kind() {
            "let_declaration" if parent.child_by_field_name("value") == Some(value) => {
                let Some(pattern) = parent.child_by_field_name("pattern") else {
                    return false;
                };
                return pattern.kind() == "identifier"
                    && target_name(pattern, code).is_some_and(|name| {
                        names_secret(name) || local_uses(parent, name, code, budget)
                    });
            }
            "assignment_expression" if parent.child_by_field_name("right") == Some(value) => {
                return parent
                    .child_by_field_name("left")
                    .and_then(|n| target_name(n, code))
                    .is_some_and(names_secret);
            }
            "const_item" | "static_item" if parent.child_by_field_name("value") == Some(value) => {
                return name_field(parent, "name", code).is_some_and(names_secret);
            }
            "field_initializer" if parent.child_by_field_name("value") == Some(value) => {
                return name_field(parent, "field", code).is_some_and(names_secret);
            }
            "return_expression" => {
                return std::iter::successors(parent.parent(), |n| n.parent())
                    .find(|n| matches!(n.kind(), "function_item" | "closure_expression"))
                    .and_then(|n| name_field(n, "name", code))
                    .is_some_and(names_secret);
            }
            "function_item" if parent.child_by_field_name("body") == Some(value) => {
                return name_field(parent, "name", code).is_some_and(names_secret);
            }
            "block" if children(parent).last() == Some(value) => {}
            "parenthesized_expression"
            | "reference_expression"
            | "try_expression"
            | "tuple_expression"
            | "array_expression" => {}
            "type_cast_expression" if parent.child_by_field_name("value") == Some(value) => {}
            "binary_expression"
                if parent.child_by_field_name("operator").is_some_and(|op| {
                    matches!(
                        op.kind(),
                        "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>"
                    )
                }) => {}
            "field_expression" if parent.child_by_field_name("value") == Some(value) => {
                let Some(call) = parent
                    .parent()
                    .filter(|n| callee(*n) == Some(parent))
                    .or_else(|| {
                        parent
                            .parent()?
                            .parent()
                            .filter(|n| callee(*n) == Some(parent))
                    })
                else {
                    return false;
                };
                if !matches!(
                    name_field(parent, "field", code),
                    Some(
                        "to_string"
                            | "as_ref"
                            | "as_bytes"
                            | "to_vec"
                            | "to_le_bytes"
                            | "to_be_bytes"
                            | "clone"
                            | "unwrap"
                            | "expect"
                            | "ok"
                            | "finalize"
                            | "chain_update"
                    )
                ) {
                    return false;
                }
                value = call;
                continue;
            }
            "arguments" if children(parent).next() == Some(value) => {
                let Some(call) = parent.parent().filter(|n| n.kind() == "call_expression") else {
                    return false;
                };
                let Some(function) = callee(call) else {
                    return false;
                };
                if name_field(function, "field", code)
                    .or_else(|| target_name(function, code))
                    .and_then(|name| name.strip_prefix("set_"))
                    .is_some_and(names_secret)
                {
                    return true;
                }
                if !matches!(
                    canonical_path(function, code).as_deref(),
                    Some("hex::encode" | "hex::encode_upper" | "base64::encode")
                ) {
                    return false;
                }
                value = call;
                continue;
            }
            _ => return false,
        }
        value = parent;
    }
    false
}

fn local_uses(declaration: Node<'_>, name: &str, code: &[u8], budget: &mut usize) -> bool {
    let mut pending: Vec<_> =
        std::iter::successors(declaration.next_named_sibling(), |n| n.next_named_sibling())
            .take(*budget)
            .collect();
    pending.reverse();
    while let Some(node) = pending.pop() {
        let Some(remaining) = budget.checked_sub(1) else {
            break;
        };
        *budget = remaining;
        if matches!(
            node.kind(),
            "function_item" | "closure_expression" | "mod_item"
        ) {
            continue;
        }
        if node.kind() == "identifier"
            && spelling(node, code) == Some(name)
            && local_declaration(node, name, code) == Some(declaration)
            && reaches_security_use(node, code, budget)
        {
            return true;
        }
        pending.extend(children(node).rev());
    }
    false
}

fn local_initializer<'tree>(site: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    let declaration = local_declaration(site, spelling(site, code)?, code)?;
    declaration.child_by_field_name("value")
}

/// Find the preceding binding. A possible write or mutable borrow between a
/// use and its initializer ends the proof. A same name in an inner block
/// cannot refer to an initializer from the enclosing block.
fn local_declaration<'tree>(site: Node<'tree>, name: &str, code: &[u8]) -> Option<Node<'tree>> {
    let mut here = site;
    let mut remaining = 128;
    while let Some(scope) = here.parent() {
        if scope.kind() == "block" {
            for stmt in std::iter::successors(here.prev_named_sibling(), |n| n.prev_named_sibling())
            {
                remaining -= 1;
                if remaining == 0 {
                    return None;
                }
                if stmt.kind() == "let_declaration"
                    && let Some(pattern) = stmt
                        .child_by_field_name("pattern")
                        .filter(|n| pattern_binds(*n, name, code))
                {
                    return (pattern.kind() == "identifier"
                        && !super::conditional_item(stmt, code))
                    .then_some(stmt);
                }
                if may_write(stmt, name, code) {
                    return None;
                }
            }
        }
        if matches!(
            scope.kind(),
            "function_item" | "closure_expression" | "match_arm"
        ) || (scope.kind() == "for_expression"
            && scope
                .child_by_field_name("pattern")
                .is_some_and(|p| pattern_binds(p, name, code)))
            || (matches!(scope.kind(), "if_expression" | "while_expression")
                && scope
                    .child_by_field_name("condition")
                    .is_some_and(|n| condition_binds(n, name, code)))
        {
            return None;
        }
        here = scope;
    }
    None
}

fn condition_binds(condition: Node<'_>, name: &str, code: &[u8]) -> bool {
    match condition.kind() {
        "let_condition" => condition
            .child_by_field_name("pattern")
            .is_some_and(|p| pattern_binds(p, name, code)),
        "let_chain" => children(condition).any(|p| condition_binds(p, name, code)),
        _ => false,
    }
}

fn may_write(stmt: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut pending = vec![stmt];
    let mut remaining = 256;
    while let Some(node) = pending.pop() {
        remaining -= 1;
        if remaining == 0 {
            return true;
        }
        if matches!(node.kind(), "function_item" | "mod_item") {
            continue;
        }
        let target = match node.kind() {
            "assignment_expression" | "compound_assignment_expr" => {
                node.child_by_field_name("left")
            }
            "reference_expression" if children(node).any(|c| c.kind() == "mutable_specifier") => {
                node.child_by_field_name("value")
            }
            // Clone::clone_from can replace the receiver without an explicit
            // mutable borrow. A shared borrow of the source does not replace it.
            "call_expression" => callee(node)
                .filter(|f| f.kind() == "field_expression")
                .filter(|f| name_field(*f, "field", code) == Some("clone_from"))
                .and_then(|f| f.child_by_field_name("value")),
            _ => None,
        };
        if target.is_some_and(|target| pattern_binds(target, name, code)) {
            return true;
        }
        pending.extend(children(node));
    }
    false
}

fn canonical_path(node: Node<'_>, code: &[u8]) -> Option<String> {
    let path = match node.kind() {
        "type_identifier" => spelling(node, code)?.to_owned(),
        "scoped_type_identifier" => {
            let name = name_field(node, "name", code)?;
            match node.child_by_field_name("path") {
                Some(parent) => format!("{}::{name}", lexical_module_path(parent, code)?),
                None => format!("::{name}"),
            }
        }
        _ => lexical_module_path(node, code)?,
    };
    resolve_path(node, path, code)
}

fn resolve_path(node: Node<'_>, mut path: String, code: &[u8]) -> Option<String> {
    let mut scope = node;
    path = path.replace("r#", "");
    let mut seen = BTreeSet::new();
    let mut expansions = 0;
    loop {
        if let Some(absolute) = path.strip_prefix("::") {
            return Some(absolute.to_owned());
        }
        let (head, tail) = path.split_once("::").unwrap_or((&path, ""));
        if matches!(head, "self" | "super" | "crate") {
            return None;
        }
        if scope
            .child_by_field_name("type_parameters")
            .is_some_and(|p| children(p).any(|param| name_field(param, "name", code) == Some(head)))
        {
            return None;
        }
        if matches!(scope.kind(), "source_file" | "declaration_list" | "block") {
            if tail.is_empty()
                && node.kind() == "identifier"
                && local_value_shadows(node, head, code)
            {
                return None;
            }
            if children(scope).any(|item| {
                matches!(
                    item.kind(),
                    "mod_item"
                        | "type_item"
                        | "struct_item"
                        | "enum_item"
                        | "union_item"
                        | "trait_item"
                        | "function_item"
                        | "const_item"
                        | "static_item"
                        | "extern_crate_declaration"
                ) && name_field(item, "alias", code).or_else(|| name_field(item, "name", code))
                    == Some(head)
            }) {
                return None;
            }
            let mut conditional = BTreeSet::new();
            let imports = lexical_scope_uses(code, scope, &mut conditional);
            if conditional
                .iter()
                .any(|name| name.trim_start_matches("r#") == head)
            {
                return None;
            }
            if let Some((_, import)) = imports
                .aliases
                .iter()
                .find(|(k, _)| k.trim_start_matches("r#") == head)
            {
                let import = import.replace("r#", "");
                if import != head {
                    expansions += 1;
                    if expansions == 8 || !seen.insert((scope.id(), head.to_owned())) {
                        return None;
                    }
                    path = if tail.is_empty() {
                        import
                    } else {
                        format!("{import}::{tail}")
                    };
                    continue;
                }
            }
            if !imports.wildcards.is_empty() {
                return None;
            }
            // An inline module has its own item and import namespace.
            if scope.kind() == "source_file"
                || (scope.kind() == "declaration_list"
                    && scope.parent().is_some_and(|n| n.kind() == "mod_item"))
            {
                return Some(path);
            }
        }
        scope = scope.parent()?;
    }
}

/// A value can shadow a function import even when the value's definition
/// cannot be determined, such as after assignment or destructuring.
fn local_value_shadows(mut here: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut remaining = 128;
    while let Some(scope) = here.parent() {
        match scope.kind() {
            "block" => {
                for preceding in
                    std::iter::successors(here.prev_named_sibling(), |n| n.prev_named_sibling())
                {
                    remaining -= 1;
                    if remaining == 0
                        || (preceding.kind() == "let_declaration"
                            && preceding
                                .child_by_field_name("pattern")
                                .is_some_and(|pattern| pattern_binds(pattern, name, code)))
                    {
                        return true;
                    }
                }
            }
            "function_item" | "closure_expression" => {
                let parameter = scope
                    .child_by_field_name("parameters")
                    .is_some_and(|params| pattern_binds(params, name, code));
                if parameter || scope.kind() == "function_item" {
                    return parameter;
                }
            }
            "for_expression" | "match_arm" => {
                if scope
                    .child_by_field_name("pattern")
                    .is_some_and(|pattern| pattern_binds(pattern, name, code))
                {
                    return true;
                }
            }
            "if_expression" | "while_expression"
                if scope
                    .child_by_field_name("consequence")
                    .or_else(|| scope.child_by_field_name("body"))
                    == Some(here) =>
            {
                if scope
                    .child_by_field_name("condition")
                    .is_some_and(|condition| condition_binds(condition, name, code))
                {
                    return true;
                }
            }
            "let_chain"
                if children(scope)
                    .take_while(|part| *part != here)
                    .any(|condition| condition_binds(condition, name, code)) =>
            {
                return true;
            }
            _ => {}
        }
        here = scope;
    }
    false
}

fn callee(call: Node<'_>) -> Option<Node<'_>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() == "generic_function" {
        function.child_by_field_name("function")
    } else {
        Some(function)
    }
}

fn peel(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        node = match node.kind() {
            "parenthesized_expression" | "try_expression" => children(node).next()?,
            "reference_expression" => node.child_by_field_name("value")?,
            _ => return Some(node),
        };
    }
}

fn children(node: Node<'_>) -> impl DoubleEndedIterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |n| node.named_child(n as u32))
        .filter(|n| !n.is_extra())
}

fn spelling<'a>(node: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    Some(node.utf8_text(code).ok()?.trim_start_matches("r#"))
}

fn target_name<'a>(node: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    match node.kind() {
        "identifier" => spelling(node, code),
        "field_expression" => name_field(node, "field", code),
        _ => None,
    }
}

fn pattern_binds(node: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut pending = vec![node];
    while let Some(n) = pending.pop() {
        if matches!(n.kind(), "identifier" | "shorthand_field_identifier")
            && spelling(n, code) == Some(name)
        {
            return true;
        }
        pending.extend(children(n));
    }
    false
}

#[cfg(test)]
#[path = "rust_crypto_tests.rs"]
mod tests;
