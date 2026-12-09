use super::{
    CrateScope, StandardPath, name_field, requires_initialized_bytes, resolves_to_std_path,
    type_path, usize_literal,
};
use crate::patterns::Severity;
use tree_sitter::Node;

/// A fresh vector has no initialized elements. Recognize a nonzero length
/// before any expression has had the opportunity to write to its allocation.
/// A fill through the vector's pointer right after the growth still leaves the
/// elements uninitialized in between, and is reported at Medium.
pub(super) fn exposes_fresh_storage(
    call: Node,
    bytes: &[u8],
    scope: CrateScope,
) -> Option<Severity> {
    let receiver = call
        .child_by_field_name("function")?
        .child_by_field_name("value")?;
    let name = receiver.utf8_text(bytes).ok()?.trim_start_matches("r#");
    let length = only_child(call.child_by_field_name("arguments")?)?;
    let binding = previous_binding(call, name, bytes)?;
    if binding.kind() != "let_declaration"
        || super::conditional_item(binding, bytes)
        || name_field(binding, "pattern", bytes)? != name
    {
        return None;
    }
    let value = binding.child_by_field_name("value")?;
    let constructor = value.child_by_field_name("function")?;
    if name_field(constructor, "name", bytes)? != "with_capacity" {
        return None;
    }
    let capacity = only_child(value.child_by_field_name("arguments")?)?;
    let path = constructor.child_by_field_name("path")?;
    let generic = path.child_by_field_name("type_arguments").is_some();
    let vector = if generic {
        path.child_by_field_name("type")?
    } else {
        path
    };
    if !resolves_to_std_path(
        vector,
        bytes,
        type_path(vector, bytes)?,
        StandardPath::Vector,
        scope,
    ) {
        return None;
    }
    let declared = if generic {
        path
    } else {
        binding.child_by_field_name("type")?
    };
    if !resolves_to_std_path(
        declared,
        bytes,
        type_path(declared.child_by_field_name("type")?, bytes)?,
        StandardPath::Vector,
        scope,
    ) || !requires_initialized_bytes(
        only_child(declared.child_by_field_name("type_arguments")?)?,
        bytes,
        scope,
    ) || !standard_methods(call, &["set_len", "capacity"], bytes, scope)
    {
        return None;
    }
    let severity = if filled_next(call, name, bytes) {
        Severity::Medium
    } else {
        Severity::High
    };
    grown_length(call, name, length, capacity, bytes).map(|()| severity)
}

fn grown_length(call: Node, name: &str, length: Node, capacity: Node, bytes: &[u8]) -> Option<()> {
    let length = peel_parentheses(length)?;
    if positive_integer(length, bytes) {
        return Some(());
    }
    let capacity_call = |n: Node| -> Option<()> {
        let n = peel_parentheses(n)?;
        let field = n.child_by_field_name("function")?;
        (name_field(field, "field", bytes)? == "capacity"
            && name_field(field, "value", bytes)? == name
            && n.child_by_field_name("arguments")?
                .named_children(&mut n.walk())
                .all(|c| c.is_extra()))
        .then_some(())
    };
    if capacity_call(length).is_some() && positive_integer(capacity, bytes) {
        return Some(());
    }
    // For a nonzero-size element the allocation cannot exceed isize::MAX
    // bytes. A small positive increment is therefore representable in usize.
    if length.kind() == "binary_expression"
        && length.child_by_field_name("operator")?.kind() == "+"
        && capacity_call(length.child_by_field_name("left")?).is_some()
        && fixed_integer(length.child_by_field_name("right")?, bytes, 0)
            .is_some_and(|n| (1..=32767).contains(&n))
    {
        return Some(());
    }
    // Any other length that is not a constant is taken to be nonzero, except a
    // local bound to a constant zero. Evaluating it cannot write the fresh
    // storage unless it names the vector, as `v.len()` or a fill through
    // `v.as_mut_ptr()` does.
    if usize_literal(length, bytes).is_some()
        || fixed_integer(length, bytes, 0).is_some()
        || mentions(length, name, bytes)
        || length.kind() == "scoped_identifier"
    {
        return None;
    }
    if length.kind() == "identifier" {
        let local = length.utf8_text(bytes).ok()?.trim_start_matches("r#");
        match local_value(call, local, bytes)? {
            Some(value) => {
                if usize_literal(value, bytes).is_some_and(|n| n as u16 == 0)
                    || fixed_integer(value, bytes, 0) == Some(0)
                {
                    return None;
                }
            }
            // Any other name is a parameter, or a constant whose value is
            // known only when its item is in view and folds.
            None => match item_value(call, local, bytes) {
                Some(value) => {
                    if !value.is_some_and(|v| positive_integer(v, bytes)) {
                        return None;
                    }
                }
                None if !parameter(call, local, bytes) => return None,
                None => {}
            },
        }
    }
    Some(())
}

/// The value of a `const` or `static` item named `name` in a scope enclosing
/// the call. `Some(None)` when such an item exists but its value is unknown.
fn item_value<'tree>(call: Node<'tree>, name: &str, bytes: &[u8]) -> Option<Option<Node<'tree>>> {
    for scope in std::iter::successors(call.parent(), |n| n.parent())
        .filter(|n| matches!(n.kind(), "block" | "declaration_list" | "source_file"))
    {
        let mut items = scope
            .named_children(&mut scope.walk())
            .filter(|item| matches!(item.kind(), "const_item" | "static_item"))
            .filter(|item| {
                name_field(*item, "name", bytes).is_some_and(|n| n.trim_start_matches("r#") == name)
            })
            .collect::<Vec<_>>();
        match items.pop() {
            Some(item) if items.is_empty() && !super::conditional_item(item, bytes) => {
                return Some(item.child_by_field_name("value"));
            }
            Some(_) => return Some(None),
            None => {}
        }
    }
    None
}

/// `name` is a parameter of the function or closure that contains the call.
fn parameter(call: Node, name: &str, bytes: &[u8]) -> bool {
    let Some(owner) = std::iter::successors(call.parent(), |n| n.parent())
        .find(|n| matches!(n.kind(), "function_item" | "closure_expression"))
    else {
        return false;
    };
    let Some(parameters) = owner.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = parameters.walk();
    parameters.named_children(&mut cursor).any(|p| {
        let pattern = if p.kind() == "parameter" {
            p.child_by_field_name("pattern")
        } else {
            Some(p)
        };
        pattern.is_some_and(|p| {
            p.kind() == "identifier"
                && p.utf8_text(bytes)
                    .is_ok_and(|t| t.trim_start_matches("r#") == name)
        })
    })
}

fn mentions(n: Node, name: &str, bytes: &[u8]) -> bool {
    let mut cursor = n.walk();
    let mut pending = vec![n];
    while let Some(node) = pending.pop() {
        if node.kind() == "identifier"
            && node
                .utf8_text(bytes)
                .is_ok_and(|text| text.trim_start_matches("r#") == name)
        {
            return true;
        }
        pending.extend(node.named_children(&mut cursor));
    }
    false
}

/// The initializer of the nearest preceding local named `name`. `Some(None)`
/// when no local of that name precedes the call; `None` when a destructuring
/// pattern binds it.
fn local_value<'tree>(call: Node<'tree>, name: &str, bytes: &[u8]) -> Option<Option<Node<'tree>>> {
    let mut n = call;
    while let Some(parent) = n.parent() {
        if parent.kind() == "block" {
            for stmt in std::iter::successors(n.prev_named_sibling(), |s| s.prev_named_sibling())
                .filter(|s| s.kind() == "let_declaration")
            {
                let pattern = stmt.child_by_field_name("pattern")?;
                if pattern.kind() == "identifier" {
                    if pattern.utf8_text(bytes).ok()?.trim_start_matches("r#") == name {
                        return Some(Some(stmt.child_by_field_name("value")?));
                    }
                } else if mentions(pattern, name, bytes) {
                    return None;
                }
            }
        }
        if matches!(parent.kind(), "function_item" | "closure_expression") {
            break;
        }
        n = parent;
    }
    Some(None)
}

/// The statement after the growth takes the vector's mutable pointer, the
/// usual shape of a fill by FFI or pointer writes.
fn filled_next(call: Node, name: &str, bytes: &[u8]) -> bool {
    let mut n = call;
    let next = loop {
        let Some(parent) = n.parent() else {
            return false;
        };
        match parent.kind() {
            "block" => {
                if let Some(next) =
                    std::iter::successors(n.next_named_sibling(), |s| s.next_named_sibling())
                        .find(|s| !s.is_extra())
                {
                    break next;
                }
                if parent.parent().is_none_or(|p| p.kind() != "unsafe_block") {
                    return false;
                }
            }
            "unsafe_block" | "expression_statement" => (),
            _ => return false,
        }
        n = parent;
    };
    let mut cursor = next.walk();
    let mut pending = vec![next];
    while let Some(node) = pending.pop() {
        if node.kind() == "call_expression"
            && let Some(function) = node.child_by_field_name("function")
            && name_field(function, "field", bytes) == Some("as_mut_ptr")
            && name_field(function, "value", bytes) == Some(name)
        {
            return true;
        }
        pending.extend(node.named_children(&mut cursor));
    }
    false
}

fn peel_parentheses(mut n: Node) -> Option<Node> {
    while n.kind() == "parenthesized_expression" {
        n = only_child(n)?;
    }
    Some(n)
}

fn only_child(n: Node) -> Option<Node> {
    let mut cursor = n.walk();
    let mut nodes = n.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = nodes.next()?;
    nodes.next().is_none().then_some(first)
}

fn positive_integer(n: Node, bytes: &[u8]) -> bool {
    let Some(n) = peel_parentheses(n) else {
        return false;
    };
    if let Some(value) = usize_literal(n, bytes) {
        // A literal may truncate when the crate permits overflowing literals.
        return value as u16 != 0;
    }
    fixed_integer(n, bytes, 0).is_some_and(|v| v > 0)
}

// Only fold operations that fit on every supported pointer width.
fn fixed_integer(n: Node, bytes: &[u8], depth: usize) -> Option<u16> {
    if depth >= 32 {
        return None;
    }
    let n = peel_parentheses(n)?;
    if n.kind() == "integer_literal" {
        return u16::try_from(usize_literal(n, bytes)?).ok();
    }
    if n.kind() != "binary_expression" {
        return None;
    }
    let left = fixed_integer(n.child_by_field_name("left")?, bytes, depth + 1)?;
    let right = fixed_integer(n.child_by_field_name("right")?, bytes, depth + 1)?;
    match n.child_by_field_name("operator")?.kind() {
        "+" => left.checked_add(right),
        "-" => left.checked_sub(right),
        "*" => left.checked_mul(right),
        "/" => left.checked_div(right),
        "%" => left.checked_rem(right),
        _ => None,
    }
}

/// Walk out of the first statement of a plain or unsafe block. An earlier sibling,
/// a conditional arm or any wrapper with other effects breaks adjacency.
fn previous_binding<'tree>(mut n: Node<'tree>, name: &str, bytes: &[u8]) -> Option<Node<'tree>> {
    loop {
        let parent = n.parent()?;
        match parent.kind() {
            "block" => {
                if let Some(previous) =
                    std::iter::successors(n.prev_named_sibling(), |n| n.prev_named_sibling())
                        .find(|s| !s.is_extra() && !unrelated_literal_binding(*s, name, bytes))
                {
                    return Some(previous);
                }
            }
            "unsafe_block" | "expression_statement" => (),
            _ => return None,
        }
        n = parent;
    }
}

// Binding an unrelated literal cannot access the vector or run user code.
fn unrelated_literal_binding(n: Node, receiver: &str, bytes: &[u8]) -> bool {
    n.kind() == "let_declaration"
        && n.child_by_field_name("pattern")
            .is_some_and(|p| p.kind() == "identifier")
        && name_field(n, "pattern", bytes).is_some_and(|name| name != receiver)
        && n.child_by_field_name("value").is_some_and(|v| {
            matches!(
                v.kind(),
                "integer_literal" | "boolean_literal" | "char_literal" | "string_literal"
            )
        })
}

/// An extension trait with a by-value receiver can precede the inherent
/// borrowed method in method lookup. Keep unresolved imports conservative.
pub(super) fn standard_methods(
    call: Node,
    methods: &[&str],
    bytes: &[u8],
    scope: CrateScope,
) -> bool {
    for enclosing in std::iter::successors(Some(call), |n| n.parent())
        .filter(|n| matches!(n.kind(), "source_file" | "block" | "declaration_list"))
    {
        if super::has_item_macro(enclosing)
            || enclosing
                .named_children(&mut enclosing.walk())
                .filter(|n| n.kind() == "trait_item")
                .any(|item| {
                    item.child_by_field_name("body").is_none_or(|body| {
                        super::has_item_macro(body)
                            || body.named_children(&mut body.walk()).any(|member| {
                                name_field(member, "name", bytes)
                                    .is_some_and(|name| methods.contains(&name))
                            })
                    })
                })
        {
            return false;
        }
        let mut conditional = std::collections::BTreeSet::new();
        let (imports, anonymous) =
            crate::rust_resolve::lexical_method_imports(bytes, enclosing, &mut conditional);
        if !conditional.is_empty()
            || !imports.wildcards.is_empty()
            || !imports.aliases.values().chain(&anonymous).all(|path| {
                resolves_to_std_path(enclosing, bytes, path.clone(), StandardPath::Library, scope)
            })
        {
            return false;
        }
        if super::module_scope(enclosing) {
            break;
        }
    }
    true
}
