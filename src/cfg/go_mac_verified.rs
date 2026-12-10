//! Go branch conditions that authenticate a request value with a keyed MAC.
//!
//! ```go
//! mac := hmac.New(sha256.New, signingKey)
//! mac.Write([]byte(target))
//! expected := hex.EncodeToString(mac.Sum(nil))
//! if !hmac.Equal([]byte(sig), []byte(expected)) {
//!     return
//! }
//! http.Redirect(w, r, target, http.StatusFound)
//! ```
//!
//! Where the codes match, `target` is a value the server signed earlier
//! under a key the client does not hold, so a request or redirect to it goes
//! where the server chose.  The taint engine clears only `Cap::SSRF` and
//! `Cap::OPEN_REDIRECT` there: a signed value is still attacker-shaped text
//! for every other sink.
//!
//! The condition must be the whole condition of an `if` (inside `(...)` and
//! `!`): `hmac.Equal(a, b)` or `subtle.ConstantTimeCompare(a, b)` against
//! `1` or `0`, from `crypto/hmac` and `crypto/subtle`.  An ordinary `==` on
//! the codes leaks how many leading bytes match, which lets a client recover
//! the code of a value of its choosing, so it proves nothing here.
//!
//! One operand is the MAC: `m.Sum(nil)`, optionally through
//! `hex.EncodeToString` or a `base64` encoding's `EncodeToString`, written
//! inline or bound once to a local that nothing writes.  The other operand
//! is another local, and the taint engine requires it to carry request taint
//! at the branch, so a MAC compared with itself or a constant proves nothing.
//!
//! `m` is declared by `m := hmac.New(H, key)` with `H` a hash constructor of
//! `crypto/sha1`, `crypto/sha256`, `crypto/sha512` or
//! `golang.org/x/crypto/sha3`.  The key must be a non-empty string literal
//! converted to `[]byte`, inline, through a local that only feeds `hmac.New`,
//! or through an unexported package-level `var` of this file that only feeds
//! `hmac.New` and that no other file of the package mentions.  A key from the
//! request, the environment (`os.Getenv` gives `""` when unset, and anyone
//! can compute the MAC under an empty key) or any other expression proves
//! nothing.
//!
//! `m` is written exactly once, by `m.Write(v)` as a statement of its own,
//! with `v` a variable (`[]byte(v)` is allowed).  Every other mention of `m`
//! is a `Sum(nil)` after that write.  The `hmac.New`
//! declaration, the write, the declaration of a bound MAC and the `if` are
//! statements of one statement list in that order.  So the MAC is over
//! exactly one value of `v`; the taint engine binds that value by SSA at the
//! write and at the branch and refuses when they differ.
//!
//! Every mention of `v` in the enclosing function names one variable, none
//! takes its address and no closure assigns it, so SSA sees every write to it.
//! The taint engine then checks that the authenticated value reaches request
//! and redirect sinks only unchanged.

use super::fast_kind::FastKind;
use super::go_fixed_map_slots::{key_text, named, unwrap_parens};
use super::go_host_allowlist::{
    condition_spans, declared_value, field, is_package, outer_function, package_declaration,
    same_variable, selector_call, written_place,
};
use super::helpers::node_str;
use super::{BodyCfg, GoMacVerified, MongoPackages, StmtKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use tree_sitter::Node;

/// A constant-time comparison of two byte slices.
struct Compare<'t> {
    /// The comparison expression (the call, or the comparison of
    /// `ConstantTimeCompare` with `1` or `0`).
    expr: Node<'t>,
    operands: [Node<'t>; 2],
    /// Whether the slices are equal when `expr` is true.
    holds: bool,
}

/// Cheap byte-level gate: a file that never imports `crypto/hmac` or calls
/// `Sum` cannot hold a check.
fn may_hold_checks(code: &[u8]) -> bool {
    let has = |needle: &[u8]| code.windows(needle.len()).any(|w| w == needle);
    has(b"\"crypto/hmac\"") && has(b".Sum(")
}

/// `pkg.name(...)` with `pkg` the standard package `path` where it appears.
fn package_call(n: Node, path: &str, name: &str, code: &[u8]) -> bool {
    n.fkind() == "call_expression"
        && selector_call(n, code).is_some_and(|(p, f)| f == name && is_package(p, path, code))
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .map(|a| named(a).collect())
        .unwrap_or_default()
}

/// The comparison `e` performs, if any.
fn compare_at<'t>(e: Node<'t>, code: &[u8]) -> Option<Compare<'t>> {
    let pair = |call: Node<'t>| -> Option<[Node<'t>; 2]> {
        match arguments(call).as_slice() {
            [a, b] => Some([*a, *b]),
            _ => None,
        }
    };
    match e.fkind() {
        "call_expression" if package_call(e, "crypto/hmac", "Equal", code) => Some(Compare {
            expr: e,
            operands: pair(e)?,
            holds: true,
        }),
        "binary_expression" => {
            let equal = match e.child_by_field_name("operator")?.fkind() {
                "==" => true,
                "!=" => false,
                _ => return None,
            };
            let (l, r) = (
                unwrap_parens(e.child_by_field_name("left")?),
                unwrap_parens(e.child_by_field_name("right")?),
            );
            let is_compare =
                |n: Node| package_call(n, "crypto/subtle", "ConstantTimeCompare", code);
            let (call, result) = if is_compare(l) {
                (l, r)
            } else if is_compare(r) {
                (r, l)
            } else {
                return None;
            };
            let one = match (result.fkind(), node_str(result, code)?) {
                ("int_literal", "1") => true,
                ("int_literal", "0") => false,
                _ => return None,
            };
            Some(Compare {
                expr: e,
                operands: pair(call)?,
                holds: equal == one,
            })
        }
        _ => None,
    }
}

/// Every comparison in the file.
fn compares<'t>(root: Node<'t>, code: &[u8]) -> Vec<Compare<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if matches!(n.fkind(), "call_expression" | "binary_expression")
            && let Some(c) = compare_at(n, code)
        {
            out.push(c);
        }
        stack.extend(named(n));
    }
    out
}

fn is_byte_slice(ty: Node, code: &[u8]) -> bool {
    ty.fkind() == "slice_type"
        && ty
            .child_by_field_name("element")
            .and_then(|e| node_str(e, code))
            .is_some_and(|e| matches!(e, "byte" | "uint8"))
}

/// `n` with parentheses and one `[]byte(...)` conversion peeled.
fn strip_bytes<'t>(n: Node<'t>, code: &[u8]) -> Node<'t> {
    let n = unwrap_parens(n);
    if n.fkind() == "type_conversion_expression"
        && n.child_by_field_name("type")
            .is_some_and(|t| is_byte_slice(t, code))
        && let Some(operand) = n.child_by_field_name("operand")
    {
        return unwrap_parens(operand);
    }
    n
}

/// `m.Sum(nil)` with `m` an identifier: `m`.
fn sum_of<'t>(n: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let n = unwrap_parens(n);
    if n.fkind() != "call_expression" {
        return None;
    }
    let f = n.child_by_field_name("function")?;
    let operand = f.child_by_field_name("operand")?;
    let [arg] = arguments(n).try_into().ok()?;
    (f.fkind() == "selector_expression"
        && field(f, code)? == "Sum"
        && operand.fkind() == "identifier"
        && arg.fkind() == "nil")
        .then_some(operand)
}

/// The MAC variable of `m.Sum(nil)`, or of that encoded by
/// `hex.EncodeToString` or `base64.<Encoding>.EncodeToString`.
fn mac_expression<'t>(n: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let n = unwrap_parens(n);
    if let Some(m) = sum_of(n, code) {
        return Some(m);
    }
    if n.fkind() != "call_expression" {
        return None;
    }
    let f = n.child_by_field_name("function")?;
    if f.fkind() != "selector_expression" || field(f, code)? != "EncodeToString" {
        return None;
    }
    let encoder = f.child_by_field_name("operand")?;
    let known = match encoder.fkind() {
        "identifier" => is_package(encoder, "encoding/hex", code),
        "selector_expression" => {
            encoder
                .child_by_field_name("operand")
                .is_some_and(|p| is_package(p, "encoding/base64", code))
                && matches!(
                    field(encoder, code),
                    Some("StdEncoding" | "URLEncoding" | "RawStdEncoding" | "RawURLEncoding")
                )
        }
        _ => false,
    };
    let [arg] = arguments(n).try_into().ok()?;
    known.then(|| sum_of(arg, code)).flatten()
}

/// The MAC operand of a comparison: the MAC variable, and the declaring
/// identifier of the local that binds the MAC when the operand names one.
fn mac_operand<'t>(n: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Option<Node<'t>>)> {
    let n = strip_bytes(n, code);
    if let Some(m) = mac_expression(n, code) {
        return Some((m, None));
    }
    if n.fkind() != "identifier" {
        return None;
    }
    let decl = crate::labels::go_local_binding(n, node_str(n, code)?, code)?;
    let (_, value) = declared_value(decl)?;
    Some((mac_expression(value, code)?, Some(decl)))
}

/// `hmac.New(H, key)` with `H` a known hash constructor: `key`.
fn hmac_key<'t>(n: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let n = unwrap_parens(n);
    if !package_call(n, "crypto/hmac", "New", code) {
        return None;
    }
    let [hash, key] = arguments(n).try_into().ok()?;
    let hash = unwrap_parens(hash);
    if hash.fkind() != "selector_expression" {
        return None;
    }
    let package = hash.child_by_field_name("operand")?;
    let known = [
        "crypto/sha1",
        "crypto/sha256",
        "crypto/sha512",
        "golang.org/x/crypto/sha3",
    ]
    .iter()
    .any(|p| is_package(package, p, code));
    (known && field(hash, code)?.starts_with("New")).then_some(key)
}

/// `[]byte("...")` of a non-empty string literal.
fn literal_key(n: Node, code: &[u8]) -> bool {
    let n = unwrap_parens(n);
    n.fkind() == "type_conversion_expression"
        && n.child_by_field_name("type")
            .is_some_and(|t| is_byte_slice(t, code))
        && n.child_by_field_name("operand")
            .and_then(|o| key_text(o, code))
            .is_some_and(|t| !t.is_empty())
}

/// Whether the identifier `id` is the key argument of an `hmac.New` call.
fn feeds_hmac_new(id: Node, code: &[u8]) -> bool {
    id.parent()
        .filter(|p| p.fkind() == "argument_list")
        .and_then(|p| p.parent())
        .and_then(|call| hmac_key(call, code))
        == Some(id)
}

/// An unexported package-level `var` of this file bound to a literal key
/// and only passed to `hmac.New` anywhere in the file.  Whether other files
/// of the package mention it is a project fact.
fn package_key(name: &str, root: Node, file: &Names, code: &[u8]) -> bool {
    if !name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') {
        return false;
    }
    let Some(decl) = package_declaration(root, name, code) else {
        return false;
    };
    declared_value(decl).is_some_and(|(_, value)| literal_key(value, code))
        && file.all(name, Some(decl), |n| feeds_hmac_new(n, code))
}

/// Whether the `hmac.New` key `key` is a non-empty literal the client cannot
/// know or change (see the module docs).
fn key_proven(key: Node, function: &Names, scope: &Scope) -> bool {
    let Scope {
        root,
        code,
        path,
        packages,
        file,
    } = *scope;
    let key = unwrap_parens(key);
    if literal_key(key, code) {
        return true;
    }
    if key.fkind() != "identifier" {
        return false;
    }
    let Some(name) = node_str(key, code) else {
        return false;
    };
    match crate::labels::go_local_binding(key, name, code) {
        Some(decl) => {
            declared_value(decl).is_some_and(|(_, value)| literal_key(value, code))
                && function.all(name, Some(decl), |n| {
                    same_variable(n, decl, name, code) && feeds_hmac_new(n, code)
                })
        }
        None => {
            package_key(name, root, file, code)
                && packages.is_some_and(|p| p.package_name_sealed(path, name))
        }
    }
}

/// The identifiers under one syntax node, by spelling, so that each check
/// reads the mentions of a name without walking the function again.
struct Names<'t, 'c> {
    by_name: HashMap<&'c str, Vec<Node<'t>>>,
}

impl<'t, 'c> Names<'t, 'c> {
    fn new(scope: Node<'t>, code: &'c [u8]) -> Self {
        let mut by_name: HashMap<&'c str, Vec<Node<'t>>> = HashMap::new();
        let mut stack = vec![scope];
        while let Some(n) = stack.pop() {
            if n.fkind() == "identifier" {
                if let Some(name) = node_str(n, code) {
                    by_name.entry(name).or_default().push(n);
                }
                continue;
            }
            stack.extend(named(n));
        }
        Names { by_name }
    }

    /// Every identifier spelled `name`.
    fn of(&self, name: &str) -> &[Node<'t>] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// Whether every identifier spelled `name`, other than `except`,
    /// satisfies `ok`.
    fn all(&self, name: &str, except: Option<Node>, ok: impl Fn(Node<'t>) -> bool) -> bool {
        self.of(name).iter().all(|&n| Some(n) == except || ok(n))
    }
}

/// What every check of one file shares.
#[derive(Clone, Copy)]
struct Scope<'a, 't, 'c> {
    root: Node<'t>,
    code: &'c [u8],
    path: &'a Path,
    packages: Option<&'a MongoPackages>,
    file: &'a Names<'t, 'c>,
}

/// Whether `n` sits in a function literal inside `function`.
fn in_closure(n: Node, function: Node) -> bool {
    let mut cur = n.parent();
    while let Some(c) = cur {
        if c == function {
            return false;
        }
        if c.fkind() == "func_literal" {
            return true;
        }
        cur = c.parent();
    }
    false
}

/// Whether `n` is `&n`, possibly parenthesized.
fn address_taken(mut n: Node) -> bool {
    while let Some(p) = n.parent() {
        match p.fkind() {
            "parenthesized_expression" => n = p,
            "unary_expression" => {
                return p
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.fkind() == "&");
            }
            _ => return false,
        }
    }
    false
}

/// The statement of `list` that holds `n`.
fn statement_in<'t>(n: Node<'t>, list: Node<'t>) -> Option<Node<'t>> {
    let mut cur = n;
    loop {
        let p = cur.parent()?;
        if p == list {
            return Some(cur);
        }
        cur = p;
    }
}

/// The write of the MAC by the mention `m` of its variable: the statement
/// and the written variable, for `m.Write(v)` as a statement of its own.
fn mac_write<'t>(m: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
    let p = m.parent()?;
    if p.fkind() != "selector_expression"
        || p.child_by_field_name("operand") != Some(m)
        || field(p, code)? != "Write"
    {
        return None;
    }
    let call = p.parent().filter(|c| {
        c.fkind() == "call_expression" && c.child_by_field_name("function") == Some(p)
    })?;
    let [data] = arguments(call).try_into().ok()?;
    let stmt = call
        .parent()
        .filter(|s| s.fkind() == "expression_statement")?;
    let value = strip_bytes(data, code);
    (value.fkind() == "identifier").then_some((stmt, value))
}

/// Whether the mention `m` of the MAC variable is `m.Sum(nil)`.
fn is_sum(m: Node, code: &[u8]) -> bool {
    m.parent()
        .and_then(|p| p.parent())
        .is_some_and(|call| sum_of(call, code) == Some(m))
}

/// The `if` statement whose whole condition is `expr`, inside `(...)` and
/// `!`.
fn enclosing_if(expr: Node<'_>) -> Option<Node<'_>> {
    let mut node = expr;
    while let Some(p) = node.parent() {
        match p.fkind() {
            "parenthesized_expression" => {}
            "unary_expression"
                if p.child_by_field_name("operator")
                    .is_some_and(|o| o.fkind() == "!") => {}
            "if_statement" if p.child_by_field_name("condition") == Some(node) => {
                return Some(p);
            }
            _ => return None,
        }
        node = p;
    }
    None
}

/// The fact the comparison proves, with the MAC operand at `mac_at`.
fn proven_with<'t>(
    cmp: &Compare<'t>,
    mac_at: usize,
    function: Node<'t>,
    index: &Names<'t, '_>,
    scope: &Scope<'_, 't, '_>,
) -> Option<GoMacVerified> {
    let code = scope.code;
    let if_stmt = enclosing_if(cmp.expr)?;
    if if_stmt.child_by_field_name("initializer").is_some() {
        return None;
    }
    let list = if_stmt.parent().filter(|l| l.fkind() == "statement_list")?;
    let (mac, bound) = mac_operand(cmp.operands[mac_at], code)?;
    let client = strip_bytes(cmp.operands[1 - mac_at], code);
    if client.fkind() != "identifier" {
        return None;
    }

    // The MAC: declared by `hmac.New` under a proven key, written once, and
    // otherwise only summed after the write.
    let mac_name = node_str(mac, code)?;
    let mac_decl = crate::labels::go_local_binding(mac, mac_name, code)?;
    let (mac_stmt, mac_value) = declared_value(mac_decl)?;
    if mac_stmt.parent() != Some(list) {
        return None;
    }
    let key = hmac_key(mac_value, code)?;
    if !key_proven(key, index, scope) {
        return None;
    }
    let mut write = None;
    let mut sums = Vec::new();
    for &m in index.of(mac_name) {
        if m == mac_decl {
            continue;
        }
        if !same_variable(m, mac_decl, mac_name, code) {
            return None;
        }
        if is_sum(m, code) {
            sums.push(m.start_byte());
        } else if let Some(w) = mac_write(m, code)
            && write.is_none()
        {
            write = Some(w);
        } else {
            return None;
        }
    }
    let (write_stmt, value) = write?;
    if write_stmt.parent() != Some(list)
        || mac_stmt.end_byte() > write_stmt.start_byte()
        || write_stmt.end_byte() > if_stmt.start_byte()
        || sums.iter().any(|&s| s < write_stmt.end_byte())
    {
        return None;
    }

    // A bound MAC is declared between the write and the `if` and never
    // written again.
    let mut names = vec![mac_name];
    if let Some(decl) = bound {
        let stmt = statement_in(decl, list)?;
        let name = node_str(decl, code)?;
        if stmt.start_byte() < write_stmt.end_byte()
            || stmt.end_byte() > if_stmt.start_byte()
            || !index.all(name, Some(decl), |n| {
                same_variable(n, decl, name, code) && !written_place(n)
            })
        {
            return None;
        }
        names.push(name);
    }

    // The authenticated variable: one variable everywhere in the function,
    // every write to it visible to SSA.
    let value_name = node_str(value, code)?;
    let value_decl = crate::labels::go_local_binding(value, value_name, code)?;
    if names.contains(&value_name)
        || !index.all(value_name, None, |n| {
            same_variable(n, value_decl, value_name, code)
                && !address_taken(n)
                && !(written_place(n) && in_closure(n, function))
        })
    {
        return None;
    }
    names.push(value_name);

    // The code the client sent: another variable, one variable everywhere.
    let client_name = node_str(client, code)?;
    let client_decl = crate::labels::go_local_binding(client, client_name, code)?;
    if names.contains(&client_name)
        || !index.all(client_name, None, |n| {
            same_variable(n, client_decl, client_name, code)
        })
    {
        return None;
    }

    Some(GoMacVerified {
        value: value_name.to_string(),
        write_span: (write_stmt.start_byte(), write_stmt.end_byte()),
        client: client_name.to_string(),
        holds_on_true: cmp.holds,
    })
}

fn proven<'t, 'c>(
    cmp: &Compare<'t>,
    scope: &Scope<'_, 't, 'c>,
    functions: &mut HashMap<usize, Names<'t, 'c>>,
) -> Option<GoMacVerified> {
    let function = outer_function(cmp.expr)?;
    let names = functions
        .entry(function.id())
        .or_insert_with(|| Names::new(function, scope.code));
    proven_with(cmp, 0, function, names, scope)
        .or_else(|| proven_with(cmp, 1, function, names, scope))
}

/// Attach a [`GoMacVerified`] to every `If` node whose condition is a proven
/// MAC check.  Runs once per Go file.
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
    let file = Names::new(root, code);
    let scope = Scope {
        root,
        code,
        path,
        packages,
        file: &file,
    };
    let mut functions = HashMap::new();
    let mut facts: BTreeMap<(usize, usize), GoMacVerified> = BTreeMap::new();
    for cmp in compares(root, code) {
        let Some(fact) = proven(&cmp, &scope, &mut functions) else {
            continue;
        };
        for (span, holds) in condition_spans(cmp.expr, cmp.holds) {
            facts.insert(
                span,
                GoMacVerified {
                    holds_on_true: holds,
                    ..fact.clone()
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
                n.go_mac_verified = Some(Box::new(fact.clone()));
            }
        }
    }
}

/// Names of package-level keys this file passes to `hmac.New`, for the
/// project pass that checks the other files of the package.
pub(super) fn package_key_names(root: Node, code: &[u8]) -> Vec<String> {
    let file = Names::new(root, code);
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.fkind() == "call_expression"
            && let Some(key) = hmac_key(n, code).map(unwrap_parens)
            && key.fkind() == "identifier"
            && let Some(name) = node_str(key, code)
            && crate::labels::go_local_binding(key, name, code).is_none()
            && !out.contains(name)
            && package_key(name, root, &file, code)
        {
            out.insert(name.to_string());
        }
        stack.extend(named(n));
    }
    out.into_iter().collect()
}
