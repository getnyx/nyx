//! Standard library containers behind C++ method calls.
//!
//! Which argument a container write stores depends on the overload, not only
//! on the method name: `v.insert(pos, value)` and `v.insert(pos, count,
//! value)` store their last argument, `v.emplace(pos, args..)` builds the
//! element from the arguments after the position, and `s.insert(value)`
//! stores its only argument.  The name-only model in `ssa::pointsto` reads
//! argument 0 for all of them.  Only the declaration of the receiver says
//! that it is a standard container, so a project class with an `insert`
//! method keeps the name-only model.
//!
//! This pass resolves the plain identifier receiver of each such call to its
//! nearest declaration (a local, a parameter of the enclosing function or
//! lambda, a member of the enclosing class body, or a namespace or file scope
//! variable) in one walk of the file, and records the family of a declared
//! `std::` container on [`super::CallMeta::cpp_container`].  An unqualified
//! template name (`vector<char *>`) counts only under `using namespace std;`
//! or `using std::vector;` and only when the file declares no type of that
//! name.  A typedef or alias of the file that names a standard container
//! counts as that container.  `auto`, a type from a header, an outer name
//! seen from a class body or an out-of-line method (a member of a class the
//! file does not show may hide it), and receivers reached through a member, a
//! subscript or a pointer keep the name-only model.

use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::{BodyCfg, CppContainer};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

/// Family of a standard container template, by its unqualified name.
fn family_of(template: &str) -> Option<CppContainer> {
    Some(match template {
        "vector" | "deque" | "list" | "forward_list" | "inplace_vector" => CppContainer::Sequence,
        "set" | "multiset" | "map" | "multimap" | "unordered_set" | "unordered_multiset"
        | "unordered_map" | "unordered_multimap" | "flat_set" | "flat_multiset" | "flat_map"
        | "flat_multimap" => CppContainer::Associative,
        "stack" | "queue" | "priority_queue" => CppContainer::Adaptor,
        _ => return None,
    })
}

/// What the file says about names that can denote a standard container.
#[derive(Default)]
struct FileTypes<'t> {
    /// `using namespace std;` appears in the file.
    using_std: bool,
    /// Names brought in by `using std::<name>;`.
    using_names: BTreeSet<&'t str>,
    /// Names of classes, structs, unions and enums the file declares.  Such a
    /// name never denotes a standard container unqualified.
    own_types: BTreeSet<&'t str>,
    /// `typedef T name;` and `using name = T;` of the file, to their type.
    /// `None` when the file defines the name more than once differently.
    aliases: BTreeMap<&'t str, Option<Node<'t>>>,
}

impl<'t> FileTypes<'t> {
    fn collect(root: Node<'t>, code: &'t [u8]) -> Self {
        let mut types = FileTypes::default();
        let mut cursor = root.walk();
        'walk: loop {
            types.note(cursor.node(), code);
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    break 'walk;
                }
            }
        }
        types
    }

    fn alias(&mut self, name: &'t str, ty: Node<'t>, code: &[u8]) {
        let entry = self.aliases.entry(name).or_insert(Some(ty));
        if entry.is_some_and(|seen| node_str(seen, code) != node_str(ty, code)) {
            *entry = None;
        }
    }

    fn note(&mut self, n: Node<'t>, code: &'t [u8]) {
        match n.fkind() {
            "using_declaration" => {
                let Some(target) = n.named_child(0) else {
                    return;
                };
                let namespace = n.children(&mut n.walk()).any(|c| c.kind() == "namespace");
                if namespace {
                    if node_str(target, code).is_some_and(|t| t.trim_start_matches("::") == "std") {
                        self.using_std = true;
                    }
                } else if target.fkind() == "qualified_identifier"
                    && target
                        .child_by_field_name("scope")
                        .and_then(|s| node_str(s, code))
                        == Some("std")
                    && let Some(name) = target
                        .child_by_field_name("name")
                        .and_then(|s| node_str(s, code))
                {
                    self.using_names.insert(name);
                }
            }
            "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier" => {
                if let Some(name) = n
                    .child_by_field_name("name")
                    .and_then(|s| node_str(s, code))
                {
                    self.own_types.insert(name);
                }
            }
            "type_definition" => {
                let Some(ty) = n.child_by_field_name("type") else {
                    return;
                };
                for d in n.children_by_field_name("declarator", &mut n.walk()) {
                    if d.fkind() == "type_identifier"
                        && let Some(name) = node_str(d, code)
                    {
                        self.alias(name, ty, code);
                    }
                }
            }
            "alias_declaration" => {
                if let (Some(name), Some(ty)) = (
                    n.child_by_field_name("name")
                        .and_then(|s| node_str(s, code)),
                    n.child_by_field_name("type")
                        .and_then(|t| t.child_by_field_name("type")),
                ) {
                    self.alias(name, ty, code);
                }
            }
            _ => {}
        }
    }

    /// Family of the standard container a type node names.
    fn family(&self, ty: Node<'t>, code: &[u8], depth: u8) -> Option<CppContainer> {
        match ty.fkind() {
            "qualified_identifier" => {
                let mut name = ty;
                let mut scopes = 0;
                // `std::vector<T>`, `::std::vector<T>` and `std::pmr::vector<T>`.
                while name.fkind() == "qualified_identifier" {
                    let scope = name
                        .child_by_field_name("scope")
                        .and_then(|s| node_str(s, code));
                    match (scopes, scope) {
                        (0, None) => {}
                        (0, Some("std")) | (1, Some("pmr")) => scopes += 1,
                        _ => return None,
                    }
                    name = name.child_by_field_name("name")?;
                }
                if scopes == 0 || name.fkind() != "template_type" {
                    return None;
                }
                family_of(node_str(name.child_by_field_name("name")?, code)?)
            }
            "template_type" => {
                let name = node_str(ty.child_by_field_name("name")?, code)?;
                if self.own_types.contains(name) || self.aliases.contains_key(name) {
                    return None;
                }
                if !(self.using_std || self.using_names.contains(name)) {
                    return None;
                }
                family_of(name)
            }
            "type_identifier" if depth > 0 => {
                let target = (*self.aliases.get(node_str(ty, code)?)?)?;
                self.family(target, code, depth - 1)
            }
            _ => None,
        }
    }
}

/// The identifier a declarator declares (a variable, parameter or member).
fn declared_name(mut d: Node) -> Option<Node> {
    for _ in 0..16 {
        match d.fkind() {
            "identifier" | "field_identifier" => return Some(d),
            "init_declarator"
            | "pointer_declarator"
            | "reference_declarator"
            | "array_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator" => {
                d = d
                    .child_by_field_name("declarator")
                    .or_else(|| d.named_child(0))?;
            }
            _ => return None,
        }
    }
    None
}

/// Parameter list of a function definition or lambda.
fn parameters(function: Node) -> Option<Node> {
    let mut d = function.child_by_field_name("declarator")?;
    for _ in 0..16 {
        match d.fkind() {
            "function_declarator" | "abstract_function_declarator" => {
                return d.child_by_field_name("parameters");
            }
            _ => {
                d = d
                    .child_by_field_name("declarator")
                    .or_else(|| d.named_child(0))?
            }
        }
    }
    None
}

/// Writes whose effect depends on the receiver being a standard container:
/// the overloaded writes, whose stored argument depends on the overload, and
/// `clear`, which empties the container.  `push_back`, `push` and the reads
/// mean the same on every receiver and keep the name-only model.
fn is_typed_write(method: &str) -> bool {
    matches!(
        method,
        "clear"
            | "insert"
            | "insert_after"
            | "insert_range"
            | "insert_or_assign"
            | "emplace"
            | "emplace_after"
            | "emplace_back"
            | "emplace_front"
            | "emplace_hint"
            | "try_emplace"
            | "push_front"
            | "push_range"
            | "append_range"
            | "prepend_range"
            | "assign"
            | "assign_range"
            | "resize"
    )
}

/// A call `recv.method(..)` in the file and what its receiver is declared as.
struct Site<'t> {
    callee: &'t str,
    family: Option<CppContainer>,
    arity: usize,
    /// The call is the whole expression statement (`v.clear();`).
    statement: bool,
}

/// Names in scope while the file is walked, innermost last.  Only the
/// receiver names of candidate calls are bound.
struct Scopes<'t> {
    names: &'t BTreeSet<String>,
    bound: Vec<(&'t str, Option<Node<'t>>)>,
    /// Scope nodes entered, with the bindings length on entry.
    open: Vec<(usize, usize)>,
}

/// Bound in place of a name: everything outer is hidden by members the file
/// does not show (a base class, the class of an out-of-line method).
const BARRIER: &str = "";

impl<'t> Scopes<'t> {
    fn bind(&mut self, decl: Node<'t>, ty: Option<Node<'t>>, code: &'t [u8]) {
        for d in decl.children_by_field_name("declarator", &mut decl.walk()) {
            if d.fkind() == "structured_binding_declarator" {
                // `auto [a, b] = ..` declares names of no readable type.
                for id in d.named_children(&mut d.walk()) {
                    if let Some(name) = node_str(id, code)
                        && self.names.contains(name)
                    {
                        self.bound.push((name, None));
                    }
                }
            } else if let Some(name) = declared_name(d).and_then(|id| node_str(id, code))
                && self.names.contains(name)
            {
                self.bound.push((name, ty));
            }
        }
    }

    fn bind_params(&mut self, params: Node<'t>, code: &'t [u8]) {
        for p in params.named_children(&mut params.walk()) {
            self.bind(p, p.child_by_field_name("type"), code);
        }
    }

    /// The type of the nearest declaration of `name`; `Some(None)` when it
    /// has none the pass can read or a barrier hides what is outside.
    fn lookup(&self, name: &str) -> Option<Option<Node<'t>>> {
        self.bound
            .iter()
            .rev()
            .find(|(n, _)| *n == name || *n == BARRIER)
            .map(|&(n, ty)| ty.filter(|_| n == name))
    }
}

/// Whether a function definition is an out-of-line member or a qualified
/// definition (`void Jobs::run() {..}`), whose body sees members the file
/// may not declare.
fn is_qualified_definition(function: Node) -> bool {
    let mut d = function.child_by_field_name("declarator");
    for _ in 0..16 {
        match d {
            Some(n) if n.fkind() == "function_declarator" => {
                return n
                    .child_by_field_name("declarator")
                    .is_some_and(|name| name.fkind() == "qualified_identifier");
            }
            Some(n) => {
                d = n
                    .child_by_field_name("declarator")
                    .or_else(|| n.named_child(0))
            }
            None => return false,
        }
    }
    false
}

/// Nodes whose declarations are visible only inside them.
fn is_scope(kind: &str) -> bool {
    matches!(
        kind,
        "compound_statement"
            | "function_definition"
            | "lambda_expression"
            | "for_statement"
            | "for_range_loop"
            | "if_statement"
            | "while_statement"
            | "switch_statement"
            | "catch_clause"
            | "field_declaration_list"
            | "declaration_list"
    )
}

fn positional_args(call: Node) -> Option<usize> {
    let args = call.child_by_field_name("arguments")?;
    Some(
        args.named_children(&mut args.walk())
            .filter(|a| !a.is_extra())
            .count(),
    )
}

/// Every candidate call of the file by start byte, with the declared family
/// of its receiver.
fn sites<'t>(
    root: Node<'t>,
    code: &'t [u8],
    names: &'t BTreeSet<String>,
) -> BTreeMap<usize, Site<'t>> {
    let types = FileTypes::collect(root, code);
    let mut scopes = Scopes {
        names,
        bound: Vec::new(),
        open: Vec::new(),
    };
    let mut out = BTreeMap::new();
    let mut cursor = root.walk();
    'walk: loop {
        let n = cursor.node();
        let kind = n.fkind();
        if is_scope(kind) {
            scopes.open.push((n.id(), scopes.bound.len()));
        }
        match kind {
            "function_definition" | "lambda_expression" => {
                if kind == "function_definition" && is_qualified_definition(n) {
                    scopes.bound.push((BARRIER, None));
                }
                if let Some(params) = parameters(n) {
                    scopes.bind_params(params, code);
                }
            }
            "catch_clause" => {
                if let Some(params) = n.child_by_field_name("parameters") {
                    scopes.bind_params(params, code);
                }
            }
            // Every member is visible in the whole class body, and members
            // of a base class the file may not show hide outer names.
            "field_declaration_list" => {
                scopes.bound.push((BARRIER, None));
                for member in n.named_children(&mut n.walk()) {
                    if member.fkind() == "field_declaration" {
                        scopes.bind(member, member.child_by_field_name("type"), code);
                    }
                }
            }
            "declaration" | "for_range_loop" => {
                scopes.bind(n, n.child_by_field_name("type"), code);
            }
            "call_expression" => {
                if let Some(function) = n.child_by_field_name("function")
                    && function.fkind() == "field_expression"
                    && function
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == ".")
                    && let Some(recv) = function
                        .child_by_field_name("argument")
                        .filter(|r| r.fkind() == "identifier")
                        .and_then(|r| node_str(r, code))
                    && let Some(method) = function
                        .child_by_field_name("field")
                        .filter(|f| f.fkind() == "field_identifier")
                        .and_then(|f| node_str(f, code))
                    && is_typed_write(method)
                    && names.contains(recv)
                    && let Some(callee) = node_str(function, code)
                    && let Some(arity) = positional_args(n)
                {
                    let family = scopes
                        .lookup(recv)
                        .flatten()
                        .and_then(|ty| types.family(ty, code, 4));
                    let statement = n
                        .parent()
                        .is_some_and(|p| p.fkind() == "expression_statement");
                    out.insert(
                        n.start_byte(),
                        Site {
                            callee,
                            family,
                            arity,
                            statement,
                        },
                    );
                }
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            let done = cursor.node();
            if scopes.open.last().is_some_and(|&(id, _)| id == done.id()) {
                let (_, len) = scopes.open.pop().unwrap_or_default();
                scopes.bound.truncate(len);
            }
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    out
}

/// Record the container family of every typed write whose receiver is
/// declared as a standard container.
pub(super) fn mark(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let mut names = BTreeSet::new();
    for body in bodies.iter() {
        for info in body.graph.node_weights() {
            if let Some(recv) = candidate_receiver(info) {
                names.insert(recv.to_string());
            }
        }
    }
    if names.is_empty() {
        return;
    }
    let sites = sites(root, code, &names);
    for body in bodies.iter_mut() {
        for info in body.graph.node_weights_mut() {
            if candidate_receiver(info).is_none() {
                continue;
            }
            let Some(callee) = info.call.callee.as_deref() else {
                continue;
            };
            // The call's own span when lowering recorded it, else the
            // statement's.
            let (start, end) = info.call.callee_span.unwrap_or(info.ast.span);
            let mut found = None;
            let mut ambiguous = false;
            for site in sites.range(start..end).map(|(_, s)| s) {
                if site.callee != callee {
                    continue;
                }
                let key = (site.family, site.arity, site.statement);
                match found {
                    None => found = Some(key),
                    Some(seen) if seen != key => ambiguous = true,
                    Some(_) => {}
                }
            }
            if let Some((Some(family), arity, statement)) = found
                && !ambiguous
                && arity == info.call.arg_uses.len()
            {
                // `v.clear();` leaves `v` a new, empty container: the node
                // defines `v` again, so later reads of `v` see the empty
                // value while a copy or an element read before the call
                // keeps what it held.  A clear inside a larger expression
                // may not run, so it keeps the plain call model.
                if let Some((recv, "clear")) = callee.split_once('.') {
                    if !statement || info.taint.defines.is_some() {
                        continue;
                    }
                    info.taint.defines = Some(recv.to_string());
                }
                info.call.cpp_container = Some(family);
            }
        }
    }
}

/// The receiver of a node that is itself a typed write
/// `recv.method(..)` on a plain identifier.  C++ calls carry no structured
/// receiver, so it is read from the callee.
fn candidate_receiver(info: &super::NodeInfo) -> Option<&str> {
    if info.call.outer_callee.is_some() {
        return None;
    }
    let (recv, method) = info.call.callee.as_deref()?.split_once('.')?;
    let identifier = recv
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && recv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    (identifier && is_typed_write(method)).then_some(recv)
}
