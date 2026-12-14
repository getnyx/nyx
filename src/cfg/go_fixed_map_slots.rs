//! Values a Go statement reads from a fresh local map in the statement list
//! that creates it.
//!
//! `m := make(map[K]V)` or `m := map[K]V{...}` followed by plain stores
//! `m[k] = v` and a read `x := m[k]` lets the read be replayed from the
//! syntax alone: every statement between the declaration and the read either
//! does not name `m` or is such a store. A literal key reads the last store
//! under that key, stores under unknown keys after it, or the zero value. Any
//! other key reads one of the stored values or the zero value. Every other
//! mention of the map (an alias, a call argument, a closure, `&m`, a range
//! loop, a store in a branch or loop) or a label that a `goto` could jump
//! back to stops the proof, and the read keeps its ordinary data flow.

use super::{fast_kind::FastKind, helpers::node_str};
use tree_sitter::Node;

/// What a proven read can return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MapRead {
    /// A literal key: the value does not depend on any input.
    Slot,
    /// Another key: the key picks one of the stored literals.
    Choice,
}

/// Values a read may return: literal value nodes, whether the zero value is
/// possible, the map's value type and the kind of read.
struct Reads<'t> {
    read: MapRead,
    values: Vec<Node<'t>>,
    zero: bool,
    value_type: Node<'t>,
}

const MAX_STATEMENTS: usize = 64;
const MAX_WINDOW: usize = 16 * 1024;

/// The named children of `node`, comments excluded.  A cursor walks them:
/// `next_named_sibling` finds each sibling again from the parent, which is
/// quadratic over a long statement list.
pub(super) fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .collect();
    children.into_iter()
}

pub(super) fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    while node.fkind() == "parenthesized_expression" {
        match named(node).next() {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

/// The only expression of an expression list, or the node itself.
fn single(node: Node<'_>) -> Option<Node<'_>> {
    if node.fkind() != "expression_list" {
        return Some(node);
    }
    let mut items = named(node);
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

/// The value of a string literal whose text is its value, or `None` for
/// any other key, which may then equal every key.
pub(super) fn key_text<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let node = unwrap_parens(node);
    let text = node_str(node, code)?;
    match node.fkind() {
        "interpreted_string_literal" => text
            .strip_prefix('"')?
            .strip_suffix('"')
            .filter(|t| !t.contains('\\')),
        // Carriage returns are dropped from a raw string's value.
        "raw_string_literal" => text
            .strip_prefix('`')?
            .strip_suffix('`')
            .filter(|t| !t.contains('\r')),
        _ => None,
    }
}

fn is_literal(node: Node) -> bool {
    matches!(
        unwrap_parens(node).fkind(),
        "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            | "imaginary_literal"
            | "rune_literal"
    )
}

fn is_string_literal(node: Node) -> bool {
    matches!(
        unwrap_parens(node).fkind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

/// Whether `node` names `name` anywhere, function literals included. `None`
/// when the walk exceeds its budget.
fn mentions(node: Node, name: &str, code: &[u8], budget: &mut usize) -> Option<bool> {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        *budget = budget.checked_sub(1)?;
        if n.fkind() == "identifier" && node_str(n, code) == Some(name) {
            return Some(true);
        }
        stack.extend(named(n));
    }
    Some(false)
}

/// `m := make(map[K]V)`, `m := map[K]V{...}` or the `var` form with one
/// name: the map's value type and the literal's entries, if any.
fn fresh_map<'t>(stmt: Node<'t>, name: &str, code: &[u8]) -> Option<(Node<'t>, Option<Node<'t>>)> {
    let (target, value) = match stmt.fkind() {
        "short_var_declaration" => (
            single(stmt.child_by_field_name("left")?)?,
            single(stmt.child_by_field_name("right")?)?,
        ),
        "var_declaration" => {
            let mut specs = named(stmt);
            let spec = specs.next()?;
            let mut cursor = spec.walk();
            let mut names = spec.children_by_field_name("name", &mut cursor);
            let target = names.next()?;
            if spec.fkind() != "var_spec" || specs.next().is_some() || names.next().is_some() {
                return None;
            }
            (target, single(spec.child_by_field_name("value")?)?)
        }
        _ => return None,
    };
    if target.fkind() != "identifier" || node_str(target, code)? != name {
        return None;
    }
    let value = unwrap_parens(value);
    match value.fkind() {
        // A map type is not a value, so only the builtin `make` accepts one.
        "call_expression" => {
            let callee = value.child_by_field_name("function")?;
            let ty = named(value.child_by_field_name("arguments")?).next()?;
            (callee.fkind() == "identifier"
                && node_str(callee, code)? == "make"
                && ty.fkind() == "map_type")
                .then_some((ty.child_by_field_name("value")?, None))
        }
        "composite_literal" => {
            let ty = value.child_by_field_name("type")?;
            (ty.fkind() == "map_type").then_some((
                ty.child_by_field_name("value")?,
                Some(value.child_by_field_name("body")?),
            ))
        }
        _ => None,
    }
}

/// `m[k] = v` with one target and one value: the key and the value.
fn store<'t>(stmt: Node<'t>, name: &str, code: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
    if stmt.fkind() != "assignment_statement"
        || stmt.child_by_field_name("operator")?.fkind() != "="
    {
        return None;
    }
    let target = single(stmt.child_by_field_name("left")?)?;
    let operand = target.child_by_field_name("operand")?;
    if target.fkind() != "index_expression"
        || operand.fkind() != "identifier"
        || node_str(operand, code)? != name
    {
        return None;
    }
    Some((
        target.child_by_field_name("index")?,
        single(stmt.child_by_field_name("right")?)?,
    ))
}

fn element_value(n: Node<'_>) -> Option<Node<'_>> {
    if n.fkind() == "literal_element" {
        named(n).next()
    } else {
        Some(n)
    }
}

/// The entries of a map literal body as (key, value) pairs.
pub(super) fn entries(body: Node<'_>) -> Option<Vec<(Node<'_>, Node<'_>)>> {
    let mut out = Vec::new();
    for element in named(body) {
        if element.fkind() != "keyed_element" {
            return None;
        }
        let mut parts = named(element);
        let (key, value) = (parts.next()?, parts.next()?);
        out.push((element_value(key)?, element_value(value)?));
    }
    Some(out)
}

/// The statement in a statement list whose whole right-hand side is `read`,
/// with the name it binds.
fn binding_statement<'t>(read: Node<'t>) -> Option<Node<'t>> {
    let mut node = read;
    for _ in 0..6 {
        let parent = node.parent()?;
        match parent.fkind() {
            "parenthesized_expression" | "expression_list" | "var_spec" => node = parent,
            "short_var_declaration" | "assignment_statement" | "var_declaration" => {
                return (parent.parent()?.fkind() == "statement_list").then_some(parent);
            }
            _ => return None,
        }
    }
    None
}

/// Replay the stores a read `m[k]` in `stmt` observes.
fn reads<'t>(read: Node<'t>, stmt: Node<'t>, code: &[u8]) -> Option<Reads<'t>> {
    let read = unwrap_parens(read);
    let base = read.child_by_field_name("operand")?;
    let key = read.child_by_field_name("index")?;
    if read.fkind() != "index_expression" || base.fkind() != "identifier" {
        return None;
    }
    let name = node_str(base, code)?;
    let mut budget = 4096;
    if mentions(key, name, code, &mut budget)? {
        return None;
    }
    // Stores from the nearest to the farthest, then the literal's entries.
    let mut stores: Vec<(Node<'t>, Node<'t>)> = Vec::new();
    let mut previous = stmt.prev_named_sibling();
    let mut value_type = None;
    for _ in 0..MAX_STATEMENTS {
        let prior = previous?;
        previous = prior.prev_named_sibling();
        if stmt.end_byte() - prior.start_byte() > MAX_WINDOW {
            return None;
        }
        if prior.is_extra() {
            continue;
        }
        // A `goto` after the read could jump back here and replay a later store.
        if prior.fkind() == "labeled_statement" {
            return None;
        }
        if let Some((ty, body)) = fresh_map(prior, name, code) {
            if let Some(body) = body {
                let mut initial = entries(body)?;
                initial.reverse();
                stores.extend(initial);
            }
            value_type = Some(ty);
            break;
        }
        if !mentions(prior, name, code, &mut budget)? {
            continue;
        }
        let (key, value) = store(prior, name, code)?;
        if mentions(key, name, code, &mut budget)? || mentions(value, name, code, &mut budget)? {
            return None;
        }
        stores.push((key, value));
    }
    let value_type = value_type?;
    let Some(wanted) = key_text(key, code) else {
        let values = stores.into_iter().map(|(_, v)| v).collect();
        return Some(Reads {
            read: MapRead::Choice,
            values,
            zero: true,
            value_type,
        });
    };
    let mut values = Vec::new();
    let mut zero = true;
    for (k, v) in stores {
        match key_text(k, code) {
            Some(other) if other != wanted => {}
            known => {
                values.push(v);
                if known.is_some() {
                    zero = false;
                    break;
                }
            }
        }
    }
    Some(Reads {
        read: MapRead::Slot,
        values,
        zero,
        value_type,
    })
}

/// The read of a fresh local map that `ast` binds `defines` to, when every
/// value it can return is a literal or the zero value.
pub(super) fn binding_read(ast: Node, defines: &str, code: &[u8]) -> Option<MapRead> {
    let read = match ast.fkind() {
        "short_var_declaration" => {
            let target = single(ast.child_by_field_name("left")?)?;
            (target.fkind() == "identifier" && node_str(target, code)? == defines)
                .then(|| single(ast.child_by_field_name("right")?))??
        }
        "assignment_statement" => {
            let target = single(ast.child_by_field_name("left")?)?;
            (ast.child_by_field_name("operator")?.fkind() == "="
                && target.fkind() == "identifier"
                && node_str(target, code)? == defines)
                .then(|| single(ast.child_by_field_name("right")?))??
        }
        "var_declaration" | "var_spec" => {
            let spec = if ast.fkind() == "var_spec" {
                ast
            } else {
                named(ast).next()?
            };
            let mut cursor = spec.walk();
            let mut names = spec.children_by_field_name("name", &mut cursor);
            let target = names.next()?;
            (spec.fkind() == "var_spec"
                && names.next().is_none()
                && node_str(target, code)? == defines)
                .then(|| single(spec.child_by_field_name("value")?))??
        }
        _ => return None,
    };
    let stmt = binding_statement(read)?;
    if unwrap_parens(read).fkind() != "index_expression"
        || (stmt != ast && ast.parent() != Some(stmt))
    {
        return None;
    }
    let r = reads(read, stmt, code)?;
    r.values.iter().all(|v| is_literal(*v)).then_some(r.read)
}

/// Whether the index expression `read`, the whole value of a binding
/// statement, can only be a string spelled by literals in the code: each
/// stored value it can return is a string literal, and the zero value, when
/// possible, is the empty string of a `string` map.
pub(crate) fn read_is_literal_string(read: Node, code: &[u8]) -> bool {
    let Some(stmt) = binding_statement(read) else {
        return false;
    };
    let Some(r) = reads(read, stmt, code) else {
        return false;
    };
    r.values.iter().all(|v| is_string_literal(*v))
        && (!r.zero
            || r.value_type.fkind() == "type_identifier"
                && node_str(r.value_type, code) == Some("string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The proof for the last `picked := ...` statement of `body`.
    fn check(body: &str) -> (Option<MapRead>, bool) {
        let src = format!("package p\n\nfunc f(name string) {{\n{body}}}\n");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(&src, None).unwrap();
        let code = src.as_bytes();
        let mut stack = vec![tree.root_node()];
        let mut found = None;
        while let Some(n) = stack.pop() {
            if n.kind() == "short_var_declaration"
                && node_str(n, code).is_some_and(|t| t.starts_with("picked"))
            {
                found = Some(n);
            }
            stack.extend(named(n));
        }
        let stmt = found.unwrap();
        let read = single(stmt.child_by_field_name("right").unwrap()).unwrap();
        (
            binding_read(stmt, "picked", code),
            read_is_literal_string(read, code),
        )
    }

    #[test]
    fn literal_keys_read_their_slot_or_the_zero_value() {
        let fill = "\tm := make(map[string]string)\n\tm[\"a\"] = name\n\tm[\"b\"] = \"x\"\n";
        for read in ["m[\"b\"]", "m[\"c\"]", "m[`b`]", "(m[\"b\"])"] {
            assert_eq!(
                check(&format!("{fill}\tpicked := {read}\n")),
                (Some(MapRead::Slot), true),
                "{read}"
            );
        }
        assert_eq!(
            check(&format!("{fill}\tpicked := m[\"a\"]\n")),
            (None, false)
        );
        // An escape sequence may spell any key.
        assert_eq!(
            check(&format!("{fill}\tpicked := m[\"\\x61\"]\n")),
            (None, false)
        );
    }

    #[test]
    fn other_keys_choose_among_literal_values() {
        let fill = "\tm := map[string]string{\"a\": \"x\"}\n\tm[\"b\"] = \"y\"\n";
        assert_eq!(
            check(&format!("{fill}\tpicked := m[name]\n")),
            (Some(MapRead::Choice), true)
        );
        let ints = "\tm := map[string]int{\"a\": 1}\n\tpicked := m[name]\n";
        assert_eq!(check(ints), (Some(MapRead::Choice), false));
        let typed = "\tm := map[string]label{\"a\": \"x\"}\n\tpicked := m[name]\n";
        assert_eq!(check(typed), (Some(MapRead::Choice), false));
        let stored =
            "\tm := map[string]string{\"a\": \"x\"}\n\tm[\"b\"] = name\n\tpicked := m[name]\n";
        assert_eq!(check(stored), (None, false));
    }

    #[test]
    fn unreplayed_writes_stop_the_proof() {
        let fill = "\tm := make(map[string]string)\n\tm[\"b\"] = \"x\"\n";
        for between in [
            "again:\n\tname = \"\"\n",
            "\tdelete(m, \"b\")\n",
            "\tm[\"b\"] += name\n",
            "\tm[\"b\"], m[\"c\"] = name, name\n",
            "\tm[\"c\"] = m[\"b\"]\n",
            "\tgo func() { m[\"b\"] = name }()\n",
            "\tfor range 2 {\n\t\tm[\"b\"] = \"y\"\n\t}\n",
        ] {
            assert_eq!(
                check(&format!("{fill}{between}\tpicked := m[\"b\"]\n")),
                (None, false),
                "{between}"
            );
        }
        // A map that is not freshly made here, or one named only by a wrapper.
        for start in [
            "\tvar m map[string]string\n",
            "\tm := table()\n",
            "\tm := make(table)\n",
        ] {
            assert_eq!(
                check(&format!("{start}\tpicked := m[\"b\"]\n")),
                (None, false),
                "{start}"
            );
        }
    }
}
