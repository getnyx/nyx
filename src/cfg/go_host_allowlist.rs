//! Go branch conditions that pin the host of a parsed URL to program literals.
//!
//! `u, err := url.Parse(raw)` followed by a test of `u.Hostname()` or `u.Host`
//! against fixed literals leaves only those hosts on the edge where the test
//! held:
//!
//! * membership in a map literal, `allowed[u.Hostname()]` (or its negation);
//! * membership in a slice literal, `slices.Contains(hosts, u.Hostname())`;
//! * equality with a string literal, `u.Host == "api.example.com"` or
//!   `strings.EqualFold(u.Hostname(), "api.example.com")`.
//!
//! Every literal must be a plain host name (letters, digits, `.` and `-`,
//! with an optional `:port`), so an empty host (a relative reference that a
//! browser resolves against the current page) or an IPv6 zone never matches.
//! A suffix, prefix or substring test proves nothing: `u.Hostname()` of
//! `http://[::1%25.example.com]/` ends in `.example.com`.
//!
//! The set must be provably fixed: a map or slice composite literal of such
//! literals, declared either as a statement of the checking function's own
//! block before the check, or as an unexported package-level `var` of this
//! file.  Every other mention of its name (in the function, or in the whole
//! file for a package-level set) must only read it: an index read, the
//! first argument of `slices.Contains` or a `range` operand.  A package-level
//! set must also go unmentioned in every other non-test Go file of its
//! directory, and every Go file there must be part of the scan (see
//! [`super::MongoPackages`]).
//!
//! The parsed URL must stay as parsed: every assignment to its variable in
//! the enclosing function is a `url.Parse` / `url.ParseRequestURI` call, and
//! no field of it is assigned, incremented or has its address taken.  The
//! taint engine then binds the variable to that call by SSA and decides which
//! values the narrowing may clear.

use super::fast_kind::FastKind;
use super::go_fixed_map_slots::{entries, key_text, named, unwrap_parens};
use super::helpers::node_str;
use super::{BodyCfg, GoHostAllowlist, MongoPackages, StmtKind, go_import_at};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tree_sitter::Node;

/// A recognised host test.
struct Check<'t> {
    /// The test expression itself (index, comparison or call).
    expr: Node<'t>,
    /// The identifier holding the parsed URL.
    subject: Node<'t>,
    /// The collection identifier, for a membership test.
    set: Option<Node<'t>>,
    /// Whether the host is listed when `expr` is true.
    holds: bool,
}

/// Cheap byte-level gate: a file that never names `net/url` or a host
/// accessor cannot hold a check.
fn may_hold_checks(code: &[u8]) -> bool {
    let has = |needle: &[u8]| code.windows(needle.len()).any(|w| w == needle);
    has(b"\"net/url\"") && (has(b".Hostname()") || has(b".Host"))
}

pub(super) fn field<'a>(selector: Node, code: &'a [u8]) -> Option<&'a str> {
    node_str(selector.child_by_field_name("field")?, code)
}

/// `u.Hostname()` or `u.Host` with `u` a bare identifier: the identifier.
fn host_key<'t>(n: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let n = unwrap_parens(n);
    let selector = match n.fkind() {
        "call_expression" => {
            if named(n.child_by_field_name("arguments")?).next().is_some() {
                return None;
            }
            let f = n.child_by_field_name("function")?;
            (f.fkind() == "selector_expression" && field(f, code)? == "Hostname").then_some(f)?
        }
        "selector_expression" => (field(n, code)? == "Host").then_some(n)?,
        _ => return None,
    };
    let operand = selector.child_by_field_name("operand")?;
    (operand.fkind() == "identifier").then_some(operand)
}

/// A non-empty host name of letters, digits, `.` and `-`, with an optional
/// decimal port.
fn plain_host(text: &str) -> bool {
    let (name, port) = match text.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (text, None),
    };
    name.bytes().any(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn host_literal(n: Node, code: &[u8]) -> bool {
    key_text(n, code).is_some_and(plain_host)
}

/// The call's function as `(package identifier, selected name)` when it is a
/// selector on a bare identifier.
pub(super) fn selector_call<'t, 'c>(call: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str)> {
    let f = call.child_by_field_name("function")?;
    if f.fkind() != "selector_expression" {
        return None;
    }
    let operand = f.child_by_field_name("operand")?;
    if operand.fkind() != "identifier" {
        return None;
    }
    Some((operand, field(f, code)?))
}

/// Whether `ident` names the standard package `path` where it appears.
pub(super) fn is_package(ident: Node, path: &str, code: &[u8]) -> bool {
    go_import_at(ident, code).is_some_and(|i| i.path == path)
}

fn is_slices_package(ident: Node, code: &[u8]) -> bool {
    go_import_at(ident, code)
        .is_some_and(|i| i.path == "slices" || i.path == "golang.org/x/exp/slices")
}

/// The host test `e` performs, if any.
fn check_at<'t>(e: Node<'t>, code: &[u8]) -> Option<Check<'t>> {
    match e.fkind() {
        "index_expression" => {
            let set = e.child_by_field_name("operand")?;
            if set.fkind() != "identifier" {
                return None;
            }
            let subject = host_key(e.child_by_field_name("index")?, code)?;
            Some(Check {
                expr: e,
                subject,
                set: Some(set),
                holds: true,
            })
        }
        "binary_expression" => {
            let holds = match e.child_by_field_name("operator")?.fkind() {
                "==" => true,
                "!=" => false,
                _ => return None,
            };
            let (l, r) = (
                e.child_by_field_name("left")?,
                e.child_by_field_name("right")?,
            );
            let subject = match (host_key(l, code), host_key(r, code)) {
                (Some(s), None) if host_literal(r, code) => s,
                (None, Some(s)) if host_literal(l, code) => s,
                _ => return None,
            };
            Some(Check {
                expr: e,
                subject,
                set: None,
                holds,
            })
        }
        "call_expression" => {
            let (package, name) = selector_call(e, code)?;
            let args: Vec<Node> = named(e.child_by_field_name("arguments")?).collect();
            let [a, b] = args.as_slice() else {
                return None;
            };
            match name {
                "EqualFold" if is_package(package, "strings", code) => {
                    let subject = match (host_key(*a, code), host_key(*b, code)) {
                        (Some(s), None) if host_literal(*b, code) => s,
                        (None, Some(s)) if host_literal(*a, code) => s,
                        _ => return None,
                    };
                    Some(Check {
                        expr: e,
                        subject,
                        set: None,
                        holds: true,
                    })
                }
                "Contains" if a.fkind() == "identifier" && is_slices_package(package, code) => {
                    Some(Check {
                        expr: e,
                        subject: host_key(*b, code)?,
                        set: Some(*a),
                        holds: true,
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Every host test in the file.
fn checks<'t>(root: Node<'t>, code: &[u8]) -> Vec<Check<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if matches!(
            n.fkind(),
            "index_expression" | "binary_expression" | "call_expression"
        ) && let Some(check) = check_at(n, code)
        {
            out.push(check);
        }
        stack.extend(named(n));
    }
    out
}

/// The outermost function declaration around `n`; closures sit inside it.
pub(super) fn outer_function(n: Node<'_>) -> Option<Node<'_>> {
    let mut out = None;
    let mut cur = Some(n);
    while let Some(c) = cur {
        if matches!(c.fkind(), "function_declaration" | "method_declaration") {
            out = Some(c);
        }
        cur = c.parent();
    }
    out
}

fn is_left(owner: Node, child: Node) -> bool {
    owner.child_by_field_name("left") == Some(child)
}

/// Whether the place `n` (an identifier or a selector or index chain on it)
/// is written: assigned, incremented or has its address taken.
pub(super) fn written_place(mut n: Node<'_>) -> bool {
    loop {
        let Some(p) = n.parent() else {
            return false;
        };
        match p.fkind() {
            "parenthesized_expression" => n = p,
            "selector_expression" | "index_expression" | "slice_expression"
                if p.child_by_field_name("operand") == Some(n) =>
            {
                n = p
            }
            "expression_list" => {
                return p.parent().is_some_and(|g| {
                    matches!(
                        g.fkind(),
                        "assignment_statement" | "short_var_declaration" | "range_clause"
                    ) && is_left(g, p)
                });
            }
            "assignment_statement" | "short_var_declaration" => return is_left(p, n),
            "inc_dec_statement" => return true,
            "unary_expression" => {
                return p
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.fkind() == "&");
            }
            _ => return false,
        }
    }
}

/// `url.Parse(x)` or `url.ParseRequestURI(x)` with `url` the standard
/// `net/url` package where the call appears.
fn is_parse_call(n: Node, code: &[u8]) -> bool {
    let n = unwrap_parens(n);
    n.fkind() == "call_expression"
        && selector_call(n, code).is_some_and(|(package, name)| {
            matches!(name, "Parse" | "ParseRequestURI") && is_package(package, "net/url", code)
        })
}

/// The only expression of an expression list, or the node itself.
fn only(n: Node<'_>) -> Option<Node<'_>> {
    if n.fkind() != "expression_list" {
        return Some(n);
    }
    let mut items = named(n);
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

/// A mention of the parsed-URL variable that keeps the parsed value as it
/// is: a read of a field, a method call other than `UnmarshalBinary`, a call
/// argument (the taint engine checks which call), or the first target of an
/// assignment whose value is a parse call.
fn subject_use_keeps_value(id: Node, code: &[u8]) -> bool {
    let Some(p) = id.parent() else {
        return false;
    };
    match p.fkind() {
        "selector_expression" if p.child_by_field_name("operand") == Some(id) => {
            let called = p
                .parent()
                .filter(|c| c.fkind() == "call_expression")
                .is_some_and(|c| c.child_by_field_name("function") == Some(p));
            if called {
                field(p, code).is_some_and(|f| f != "UnmarshalBinary")
            } else {
                !written_place(p)
            }
        }
        "argument_list" => true,
        "expression_list" => {
            let Some(stmt) = p.parent() else {
                return false;
            };
            matches!(
                stmt.fkind(),
                "short_var_declaration" | "assignment_statement"
            ) && is_left(stmt, p)
                && named(p).next() == Some(id)
                && stmt
                    .child_by_field_name("operator")
                    .is_none_or(|o| matches!(o.fkind(), "=" | ":="))
                && stmt
                    .child_by_field_name("right")
                    .and_then(only)
                    .is_some_and(|r| is_parse_call(r, code))
        }
        "var_spec" => {
            let mut cursor = p.walk();
            let first = p.children_by_field_name("name", &mut cursor).next();
            first == Some(id)
                && p.child_by_field_name("value")
                    .is_none_or(|v| only(v).is_some_and(|r| is_parse_call(r, code)))
        }
        _ => false,
    }
}

/// The `:=` or `var` statement in which `id` is one of the declared names.
fn declaring_statement(id: Node<'_>) -> Option<Node<'_>> {
    let p = id.parent()?;
    match p.fkind() {
        "expression_list" => p
            .parent()
            .filter(|s| s.fkind() == "short_var_declaration" && is_left(*s, p)),
        "var_spec" => p
            .children_by_field_name("name", &mut p.walk())
            .any(|n| n == id)
            .then_some(p),
        _ => None,
    }
}

/// Whether the mention `id` names the variable declared at `decl`.  The
/// taint engine keys variables by name, so a `u` declared again in an inner
/// block (`{ u, _ := url.Parse(raw) }`, an `if u, err := ...` header) would
/// otherwise stand in for the checked one.  A `:=` in the same statement
/// list as `decl` only assigns it again.
pub(super) fn same_variable(id: Node, decl: Node, name: &str, code: &[u8]) -> bool {
    if id == decl {
        return true;
    }
    if crate::labels::go_local_binding(id, name, code) != Some(decl) {
        return false;
    }
    match declaring_statement(id) {
        None => true,
        Some(stmt) => {
            stmt.fkind() == "short_var_declaration"
                && declaring_statement(decl)
                    .is_some_and(|d| d.parent().is_some() && d.parent() == stmt.parent())
        }
    }
}

/// A mention of a set that only reads it.
fn set_use_reads(id: Node, code: &[u8]) -> bool {
    let Some(p) = id.parent() else {
        return false;
    };
    match p.fkind() {
        "index_expression" => p.child_by_field_name("operand") == Some(id) && !written_place(p),
        "argument_list" => p
            .parent()
            .filter(|c| c.fkind() == "call_expression")
            .and_then(|c| selector_call(c, code))
            .is_some_and(|(package, name)| {
                name == "Contains"
                    && named(p).next() == Some(id)
                    && is_slices_package(package, code)
            }),
        "range_clause" => p.child_by_field_name("right") == Some(id),
        _ => false,
    }
}

/// Whether every identifier spelled `name` under `scope`, other than
/// `except`, satisfies `ok`.
pub(super) fn mentions_all(
    scope: Node,
    name: &str,
    except: Option<Node>,
    code: &[u8],
    ok: impl Fn(Node) -> bool,
) -> bool {
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        if n.fkind() == "identifier" {
            if Some(n) != except && node_str(n, code) == Some(name) && !ok(n) {
                return false;
            }
            continue;
        }
        stack.extend(named(n));
    }
    true
}

/// A map or slice composite literal whose every key or element is a plain
/// host literal, as the collection kind the test needs.
fn literal_hosts(value: Node, map: bool, code: &[u8]) -> bool {
    let value = unwrap_parens(value);
    if value.fkind() != "composite_literal" {
        return false;
    }
    let (Some(ty), Some(body)) = (
        value.child_by_field_name("type"),
        value.child_by_field_name("body"),
    ) else {
        return false;
    };
    match ty.fkind() {
        "map_type" if map => entries(body)
            .is_some_and(|es| !es.is_empty() && es.iter().all(|(k, _)| host_literal(*k, code))),
        "slice_type" if !map => {
            let mut any = false;
            named(body).all(|el| {
                any = true;
                el.fkind() == "literal_element"
                    && named(el).next().is_some_and(|v| host_literal(v, code))
            }) && any
        }
        _ => false,
    }
}

/// The value bound to the identifier `decl` by its declaring statement, when
/// the statement binds exactly that one name.
pub(super) fn declared_value<'t>(decl: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let p = decl.parent()?;
    match p.fkind() {
        "expression_list" => {
            let stmt = p.parent()?;
            if stmt.fkind() != "short_var_declaration" || !is_left(stmt, p) {
                return None;
            }
            only(p)?;
            Some((stmt, only(stmt.child_by_field_name("right")?)?))
        }
        "var_spec" => {
            if p.children_by_field_name("name", &mut p.walk()).count() != 1 {
                return None;
            }
            let stmt = p.parent()?;
            let stmt = if stmt.fkind() == "var_spec_list" {
                stmt.parent()?
            } else {
                stmt
            };
            Some((stmt, only(p.child_by_field_name("value")?)?))
        }
        _ => None,
    }
}

/// The package-level `var` identifier declaring `name` in this file, when it
/// is the only top-level declaration of that name.
pub(super) fn package_declaration<'t>(root: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let mut found = None;
    for decl in named(root) {
        let specs: Vec<Node> = match decl.fkind() {
            "var_declaration" | "const_declaration" => named(decl)
                .flat_map(|s| {
                    if matches!(s.fkind(), "var_spec_list" | "const_spec_list") {
                        named(s).collect::<Vec<_>>()
                    } else {
                        vec![s]
                    }
                })
                .collect(),
            "function_declaration" | "type_declaration" => vec![decl],
            _ => continue,
        };
        for spec in specs {
            if spec.kind() == "type_declaration" {
                if named(spec).any(|t| {
                    t.child_by_field_name("name")
                        .is_some_and(|n| node_str(n, code) == Some(name))
                }) {
                    return None;
                }
                continue;
            }
            for n in spec.children_by_field_name("name", &mut spec.walk()) {
                if node_str(n, code) == Some(name) {
                    if found.is_some() || spec.fkind() != "var_spec" {
                        return None;
                    }
                    found = Some(n);
                }
            }
        }
    }
    found
}

/// A package-level set the check reads: unexported, declared once in this
/// file as a literal of plain hosts, and only read anywhere in the file.
/// Whether other files of the package mention it is a project fact.
fn package_set(set: Node, map: bool, root: Node, code: &[u8]) -> Option<String> {
    let name = node_str(set, code)?;
    if !name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') {
        return None;
    }
    let decl = package_declaration(root, name, code)?;
    let (_, value) = declared_value(decl)?;
    (literal_hosts(value, map, code)
        && mentions_all(root, name, Some(decl), code, |n| set_use_reads(n, code)))
    .then(|| name.to_string())
}

/// A set declared by a statement of the checking function's own block, ahead
/// of the check, as a literal of plain hosts, and only read in the function.
fn local_set(set: Node, map: bool, function: Node, code: &[u8]) -> Option<bool> {
    let name = node_str(set, code)?;
    let decl = crate::labels::go_local_binding(set, name, code)?;
    let Some((stmt, value)) = declared_value(decl) else {
        return Some(false);
    };
    let top_level = stmt.parent().is_some_and(|list| {
        list.fkind() == "statement_list"
            && list
                .parent()
                .is_some_and(|b| b.fkind() == "block" && b.parent() == Some(function))
    });
    Some(
        top_level
            && stmt.end_byte() <= set.start_byte()
            && literal_hosts(value, map, code)
            && mentions_all(function, name, Some(decl), code, |n| set_use_reads(n, code)),
    )
}

fn is_map_test(check: &Check) -> bool {
    check.expr.fkind() == "index_expression"
}

/// Whether the check's set (if any) and parsed-URL variable meet the proofs
/// in the module docs.
fn proven(
    check: &Check,
    root: Node,
    code: &[u8],
    path: &Path,
    packages: Option<&MongoPackages>,
) -> bool {
    let Some(function) = outer_function(check.expr) else {
        return false;
    };
    let Some(subject) = node_str(check.subject, code) else {
        return false;
    };
    let Some(decl) = crate::labels::go_local_binding(check.subject, subject, code) else {
        return false;
    };
    if !mentions_all(function, subject, None, code, |n| {
        subject_use_keeps_value(n, code) && same_variable(n, decl, subject, code)
    }) {
        return false;
    }
    let Some(set) = check.set else {
        return true;
    };
    let map = is_map_test(check);
    match local_set(set, map, function, code) {
        Some(proof) => proof,
        None => package_set(set, map, root, code)
            .is_some_and(|name| packages.is_some_and(|p| p.package_name_sealed(path, &name))),
    }
}

/// Byte ranges at which a condition node may hold the test `expr`, with
/// whether the test holds when that node's expression is true (`holds` for
/// `expr` itself): the test itself,
/// each enclosing `(...)` and `!`, and the `if` statement whose whole
/// condition it is.
pub(super) fn condition_spans(expr: Node, holds: bool) -> Vec<((usize, usize), bool)> {
    let range = |n: Node| (n.start_byte(), n.end_byte());
    let mut holds = holds;
    let mut node = expr;
    let mut out = vec![(range(node), holds)];
    while let Some(p) = node.parent() {
        match p.fkind() {
            "parenthesized_expression" => {}
            "unary_expression"
                if p.child_by_field_name("operator")
                    .is_some_and(|o| o.fkind() == "!") =>
            {
                holds = !holds
            }
            "if_statement" if p.child_by_field_name("condition") == Some(node) => {
                out.push((range(p), holds));
                break;
            }
            _ => break,
        }
        node = p;
        out.push((range(node), holds));
    }
    out
}

/// Attach a [`GoHostAllowlist`] to every `If` node whose condition is a
/// proven host test.  Runs once per Go file.
pub(super) fn mark(
    bodies: &mut [BodyCfg],
    root: Node,
    code: &[u8],
    path: &Path,
    packages: Option<&MongoPackages>,
) {
    if !may_hold_checks(code) {
        return;
    }
    let mut facts: BTreeMap<(usize, usize), GoHostAllowlist> = BTreeMap::new();
    for check in checks(root, code) {
        if !proven(&check, root, code, path, packages) {
            continue;
        }
        let Some(subject) = node_str(check.subject, code) else {
            continue;
        };
        for (span, holds) in condition_spans(check.expr, check.holds) {
            facts.insert(
                span,
                GoHostAllowlist {
                    subject: subject.to_string(),
                    holds_on_true: holds,
                },
            );
        }
    }
    if facts.is_empty() {
        return;
    }
    for body in bodies.iter_mut() {
        for n in body.graph.node_weights_mut() {
            if n.kind == StmtKind::If
                && n.condition_text.is_some()
                && let Some(fact) = facts.get(&n.ast.span)
            {
                n.go_host_allowlist = Some(Box::new(fact.clone()));
            }
        }
    }
}

/// Names of package-level sets this file tests hosts against, for the
/// project pass that checks the other files of the package.
pub(super) fn package_set_names(root: Node, code: &[u8]) -> Vec<String> {
    if !may_hold_checks(code) {
        return Vec::new();
    }
    let mut out: BTreeSet<String> = BTreeSet::new();
    for check in checks(root, code) {
        let Some(set) = check.set else {
            continue;
        };
        let Some(name) = node_str(set, code) else {
            continue;
        };
        if crate::labels::go_local_binding(set, name, code).is_none()
            && let Some(name) = package_set(set, is_map_test(&check), root, code)
        {
            out.insert(name);
        }
    }
    out.into_iter().collect()
}

/// Whether `name` occurs in `bytes` as a whole identifier.
fn mentions_word(bytes: &[u8], name: &str) -> bool {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80;
    let name = name.as_bytes();
    let mut from = 0;
    while let Some(off) = bytes[from..].windows(name.len()).position(|w| w == name) {
        let at = from + off;
        let end = at + name.len();
        let before = at.checked_sub(1).map(|i| bytes[i]);
        if !before.is_some_and(ident) && !bytes.get(end).copied().is_some_and(ident) {
            return true;
        }
        from = at + 1;
    }
    false
}

fn is_test_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with("_test.go"))
}

/// Package-level host sets that no other file of their package mentions,
/// keyed by the canonical path of the declaring file.
///
/// `candidates` holds each declaring file with the set names it tests hosts
/// against.  A directory with a Go file the scan does not cover (excluded,
/// a symlink, unreadable) proves nothing.  Test files are left out unless the
/// declaring file is one: they are not part of the program that serves
/// requests.
pub(super) fn sealed_package_sets(
    files: &[PathBuf],
    candidates: Vec<(PathBuf, Vec<String>)>,
) -> BTreeMap<PathBuf, BTreeSet<String>> {
    let mut by_dir: BTreeMap<PathBuf, Vec<(PathBuf, Vec<String>)>> = BTreeMap::new();
    for (file, names) in candidates {
        let Some(file) = file.canonicalize().ok() else {
            continue;
        };
        if let Some(dir) = file.parent() {
            by_dir
                .entry(dir.to_path_buf())
                .or_default()
                .push((file, names));
        }
    }
    if by_dir.is_empty() {
        return BTreeMap::new();
    }
    // Go files of the scan in each candidate directory.
    let mut parents: BTreeMap<&Path, Option<PathBuf>> = BTreeMap::new();
    let mut scanned: BTreeSet<PathBuf> = BTreeSet::new();
    for path in files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "go"))
    {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let dir = parents
            .entry(parent)
            .or_insert_with(|| parent.canonicalize().ok());
        if let Some(dir) = dir.as_ref().filter(|d| by_dir.contains_key(*d)) {
            scanned.insert(dir.join(name));
        }
    }
    let mut out = BTreeMap::new();
    'dir: for (dir, declared) in by_dir {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let any_test_declaring = declared.iter().any(|(f, _)| is_test_file(f));
        let mut siblings = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                continue 'dir;
            };
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "go")
                || is_test_file(&path) && !any_test_declaring
            {
                continue;
            }
            if !entry.file_type().is_ok_and(|t| t.is_file()) || !scanned.contains(&path) {
                continue 'dir;
            }
            siblings.push(path);
        }
        let mut sealed: Vec<(PathBuf, BTreeSet<String>)> = declared
            .into_iter()
            .map(|(f, names)| (f, names.into_iter().collect()))
            .collect();
        for sibling in siblings {
            let Ok(bytes) = std::fs::read(&sibling) else {
                continue 'dir;
            };
            for (file, names) in sealed.iter_mut() {
                if *file != sibling {
                    names.retain(|n| !mentions_word(&bytes, n));
                }
            }
        }
        for (file, names) in sealed {
            if !names.is_empty() {
                out.insert(file, names);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_host_literals() {
        for ok in [
            "api.example.com",
            "localhost",
            "cdn-1.example.com",
            "a.b:8443",
        ] {
            assert!(plain_host(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            ":80",
            "a.b:",
            "a.b:x",
            "::1",
            "a b",
            "evil.com/x",
            "a%2e.b",
            "a.b@c",
        ] {
            assert!(!plain_host(bad), "{bad}");
        }
    }

    #[test]
    fn whole_word_mentions() {
        assert!(mentions_word(b"x := allowed[h]", "allowed"));
        assert!(!mentions_word(b"x := allowedHosts[h]", "allowed"));
        assert!(!mentions_word(b"x := notallowed[h]", "allowed"));
        assert!(mentions_word(b"allowed", "allowed"));
    }
}
