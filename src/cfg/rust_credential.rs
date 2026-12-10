//! Authentication and authorization decisions in returned HTTP responses.
mod denial;
use super::helpers::node_str;
use super::language::rust_returns::{resolved_functions, standard_name, standard_string_type};
use super::rust_format_dirs::{StringAccessor, accessor, method};
use super::rust_shell_words::{immutable_declaration, immutable_local, literal};
use crate::rust_resolve::has_uncertain_attribute;
use crate::summary::GlobalSummaries;
use std::cell::LazyCell;
use std::collections::HashMap;
use std::path::Path;
use tree_sitter::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CredentialMethodRole {
    KeyedHeader,
    Denial,
    Success,
    KeyedCookie,
    /// A query or form field lookup.
    KeyedInput,
}

const KEYED_READS: &[CredentialMethodRole] = &[
    CredentialMethodRole::KeyedHeader,
    CredentialMethodRole::KeyedCookie,
    CredentialMethodRole::KeyedInput,
];

fn one(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

/// Called only for concrete inherent methods whose transfer has already proven
/// that a standard string is copied from the receiver or stored in the response.
pub(super) fn method_role(
    function: Node,
    code: &[u8],
    string: bool,
    status: Option<u16>,
) -> Option<CredentialMethodRole> {
    let methods = function.parent()?;
    let implementation = methods.parent()?;
    if has_uncertain_attribute(function, code)
        || has_uncertain_attribute(implementation, code)
        || crate::rust_resolve::uncertain_module_body(methods, code)
        || crate::rust_resolve::uncertain_module_body(implementation.parent()?, code)
    {
        return None;
    }
    if let Some(status) = status {
        return match status {
            401 | 403 => Some(CredentialMethodRole::Denial),
            200..=299 => Some(CredentialMethodRole::Success),
            _ => None,
        };
    }
    if !string {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    if params.named_child_count() != 2 {
        return None;
    }
    let key = params.named_child(1)?.child_by_field_name("pattern")?;
    if key.kind() != "identifier" {
        return None;
    }
    let mut read = one(function.child_by_field_name("body")?)?;
    while read.kind() == "call_expression" {
        let (receiver, name, args) = method(read, code)?;
        match name {
            "cloned" | "unwrap_or_default" if args.named_child_count() == 0 => read = receiver,
            "get" if one(args).and_then(|n| node_str(n, code)) == node_str(key, code) => {
                if receiver.kind() != "field_expression"
                    || receiver.child_by_field_name("value")?.kind() != "self"
                {
                    return None;
                }
                let field = node_str(receiver.child_by_field_name("field")?, code)?;
                return if field.eq_ignore_ascii_case("headers") {
                    Some(CredentialMethodRole::KeyedHeader)
                } else if field == "cookies" {
                    Some(CredentialMethodRole::KeyedCookie)
                } else if matches!(
                    field,
                    "query" | "query_params" | "params" | "form" | "form_data"
                ) {
                    Some(CredentialMethodRole::KeyedInput)
                } else {
                    None
                };
            }
            _ => return None,
        }
    }
    None
}

#[derive(Clone, Debug)]
enum Decision {
    Credential {
        accessor: StringAccessor,
        expected: &'static [CredentialMethodRole],
    },
    UnreachableDenial,
}

#[derive(Clone, Debug)]
pub struct Comparison {
    pub source: usize,
    pub comparison: usize,
    pub uses_format: bool,
    decision: Decision,
    denied: StringAccessor,
    accepted: StringAccessor,
}
impl Comparison {
    pub(crate) fn diagnostic(&self) -> (&'static str, &'static str) {
        match self.decision {
            Decision::Credential { .. } => (
                "rs.authn.timing_unsafe_compare",
                "An incoming credential is compared with ordinary string equality to decide an authentication rejection. Use a constant-time credential check.",
            ),
            Decision::UnreachableDenial => (
                "rs.auth.unreachable_denial",
                "A constant boolean operand makes the branch that constructs a response with status 401 or 403 unreachable.",
            ),
        }
    }

    pub(crate) fn confirmed(
        &self,
        globals: &GlobalSummaries,
        namespace: &str,
        file: &Path,
        scan_root: Option<&Path>,
    ) -> bool {
        let root = scan_root.and_then(Path::to_str);
        let Some(filename) = file.to_str() else {
            return false;
        };
        let normalized = crate::symbol::normalize_namespace(filename, root);
        let Some(package) = namespace.strip_suffix(&normalized) else {
            return false;
        };
        let crate_src = LazyCell::new(|| {
            let src = crate::rust_resolve::find_crate_root(file, scan_root)?.join("src");
            let relative = file.strip_prefix(&src).ok()?;
            (!relative.starts_with("bin")).then_some(src)
        });
        let role = |method: &StringAccessor| {
            let mut parts = method.receiver_type.rsplit("::");
            let owner = parts.next()?;
            let module = match (parts.next(), parts.next(), parts.next()) {
                (None, None, None) => None,
                (Some(leaf), Some("crate"), None) => Some((crate_src.as_deref()?, leaf)),
                (Some(leaf), Some("super"), None) => {
                    let dir = match file.file_stem()?.to_str()? {
                        "lib" | "main" => return None,
                        "mod" => file.parent()?.parent()?,
                        _ => file.parent()?,
                    };
                    Some((dir, leaf))
                }
                _ => return None,
            };
            let qualified = format!("{owner}::{}", method.method);
            let mut keys = globals
                .keys_qualified(crate::symbol::Lang::Rust, &qualified)
                .iter()
                .filter(|key| {
                    let Some(relative) = key.namespace.strip_prefix(package) else {
                        return false;
                    };
                    let path = scan_root.unwrap_or_else(|| Path::new("")).join(relative);
                    match module {
                        None => path == file,
                        Some((dir, leaf)) => {
                            path == dir.join(leaf).with_extension("rs")
                                || path == dir.join(leaf).join("mod.rs")
                        }
                    }
                });
            let key = keys.next()?;
            if keys.next().is_some()
                || module.is_some_and(|(dir, leaf)| {
                    crate::ast::file_module_overridden(dir, leaf, scan_root)
                })
            {
                return None;
            }
            if module.is_some() && matches!(self.decision, Decision::UnreachableDenial) {
                let path = scan_root?.join(key.namespace.strip_prefix(package)?);
                if !crate::ast::unambiguous_response_module(&path, scan_root, false) {
                    return None;
                }
            }
            globals
                .get_body_shape(key)?
                .node_meta
                .get(&0)?
                .info
                .rust_credential_role
        };
        let source_confirmed = match &self.decision {
            Decision::Credential { accessor, expected } => {
                role(accessor).is_some_and(|r| expected.contains(&r))
            }
            Decision::UnreachableDenial => {
                crate::ast::unambiguous_response_module(file, scan_root, true)
            }
        };
        source_confirmed
            && role(&self.denied) == Some(CredentialMethodRole::Denial)
            && role(&self.accepted) == Some(CredentialMethodRole::Success)
    }
}

#[derive(Clone, Copy)]
enum FixedText {
    Scheme,
    Value,
    /// Blank text, which no credential can equal.
    Empty,
}

impl FixedText {
    fn from_literal(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return Some(Self::Empty);
        }
        // Public scheme names from the IANA HTTP Authentication Scheme Registry.
        const SCHEMES: &[&str] = &[
            "Basic",
            "Bearer",
            "Concealed",
            "Digest",
            "DPoP",
            "GNAP",
            "HOBA",
            "Mutual",
            "Negotiate",
            "OAuth",
            "PrivateToken",
            "SCRAM-SHA-1",
            "SCRAM-SHA-256",
            "vapid",
        ];
        Some(
            if SCHEMES.iter().any(|name| text.eq_ignore_ascii_case(name)) {
                Self::Scheme
            } else {
                Self::Value
            },
        )
    }
}

fn fixed_string(function: Node, code: &[u8]) -> Option<(FixedText, usize)> {
    let params = function.child_by_field_name("parameters")?;
    let ty = node_str(function.child_by_field_name("return_type")?, code)?;
    if !standard_string_type(ty) || super::rust_std_names::collection_method_ambiguous() {
        return None;
    }
    let (arity, param) = match params.named_child_count() {
        0 => (0, None),
        1 => {
            let param = params.named_child(0)?;
            let ty = param.child_by_field_name("type")?;
            if ty.kind() != "reference_type"
                || node_str(one(ty)?, code)? != "str"
                || !standard_name("str")
            {
                return None;
            }
            let name = param.child_by_field_name("pattern")?;
            match name.kind() {
                "identifier" => (1, Some(node_str(name, code)?)),
                // A wildcard parameter cannot be read by the body.
                "_" => (1, None),
                _ => return None,
            }
        }
        _ => return None,
    };
    let block = function.child_by_field_name("body")?;
    let mut cursor = block.walk();
    let mut statements = block.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = statements.next()?;
    let value = if first.kind() == "let_declaration" {
        let ignored = first.child_by_field_name("value")?;
        if first.child_by_field_name("type").is_some()
            || node_str(first.child_by_field_name("pattern")?, code)? != "_"
            || ignored.kind() != "identifier"
            || param != node_str(ignored, code)
            || param.is_none()
        {
            return None;
        }
        statements.next()?
    } else {
        first
    };
    if statements.next().is_some() {
        return None;
    }
    let (text, copy, args) = method(value, code)?;
    if !matches!(copy, "to_string" | "to_owned")
        || !standard_name(copy)
        || args.named_child_count() != 0
    {
        return None;
    }
    Some((FixedText::from_literal(literal(text, code)?)?, arity))
}

/// Only values whose evaluation preserves control flow can reach a response constructor.
fn response_argument(value: Node, code: &[u8]) -> bool {
    match value.kind() {
        "reference_expression" => value
            .child_by_field_name("value")
            .is_some_and(|v| response_argument(v, code)),
        "identifier" | "string_literal" | "raw_string_literal" => true,
        "macro_invocation" => super::rust_request::plain_format_macro(value, code),
        _ => false,
    }
}

fn constructor(tail: Node, function: Node, code: &[u8]) -> Option<StringAccessor> {
    let (arg, ctor) = super::rust_returned_text::returned_value(tail, function, code)?;
    if response_argument(arg, code) {
        ctor
    } else {
        None
    }
}

type Helpers<F> = LazyCell<HashMap<String, Helper>, F>;

enum Helper {
    Fixed(FixedText, usize),
    Response(StringAccessor, bool),
    Never,
}

fn helper(function: Node, code: &[u8]) -> Option<Helper> {
    if function
        .child_by_field_name("return_type")
        .is_some_and(|n| node_str(n, code) == Some("!"))
    {
        return Some(Helper::Never);
    }
    if let Some((value, arity)) = fixed_string(function, code) {
        return Some(Helper::Fixed(value, arity));
    }
    let ctor = constructor(
        after_ignored_names(function.child_by_field_name("body")?, code)?,
        function,
        code,
    )?;
    Some(Helper::Response(ctor, uses_format(function)))
}

/// The only statement of a block after leading `let _ = name;` or
/// `let _ = (a, b);` statements, which neither branch nor call anything.
fn after_ignored_names<'a>(block: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let mut statements = block
        .named_children(&mut block.walk())
        .filter(|n| !n.is_extra())
        .skip_while(|n| {
            n.kind() == "let_declaration"
                && n.child_by_field_name("type").is_none()
                && n.child_by_field_name("alternative").is_none()
                && n.child_by_field_name("pattern")
                    .and_then(|p| node_str(p, code))
                    == Some("_")
                && n.child_by_field_name("value").is_some_and(|v| {
                    v.kind() == "identifier"
                        || v.kind() == "tuple_expression"
                            && v.named_children(&mut v.walk())
                                .all(|item| item.kind() == "identifier")
                })
        })
        .collect::<Vec<_>>();
    let only = statements.pop()?;
    statements.is_empty().then_some(only)
}

fn uses_format(node: Node) -> bool {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "macro_invocation" {
            return true;
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    false
}

fn resolved_helpers(root: Node, code: &[u8]) -> HashMap<String, Helper> {
    let resolved = resolved_functions(root, code, |f, bytes| helper(f, bytes).is_some());
    root.named_children(&mut root.walk())
        .filter(|f| f.kind() == "function_item")
        .filter_map(|f| {
            let name = node_str(f.child_by_field_name("name")?, code)?;
            if !resolved.contains(name) {
                return None;
            }
            Some((name.to_owned(), helper(f, code)?))
        })
        .collect()
}

fn returned_response(
    tail: Node,
    function: Node,
    code: &[u8],
    wrappers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<(StringAccessor, bool)> {
    if let Some(ctor) = constructor(tail, function, code) {
        return Some((ctor, uses_format(tail)));
    }
    let call = match tail.kind() {
        "return_expression" => one(tail)?,
        "expression_statement" => one(one(tail).filter(|e| e.kind() == "return_expression")?)?,
        _ => tail,
    };
    let callee = call.child_by_field_name("function")?;
    if call.kind() != "call_expression" || callee.kind() != "identifier" {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    if !args
        .named_children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .all(|a| response_argument(a, code))
    {
        return None;
    }
    match wrappers.get(node_str(callee, code)?)? {
        Helper::Response(ctor, formatted) => Some((ctor.clone(), *formatted || uses_format(args))),
        _ => None,
    }
}

/// A return, early exit, deferred computation or conditional in an initializer
/// requires separate reachability analysis before the final comparison.
fn straight_line(
    node: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> bool {
    let mut pending = vec![node];
    while let Some(value) = pending.pop() {
        if value.kind() == "call_expression"
            && let Some(callee) = value.child_by_field_name("function")
            && let Some(name) = node_str(callee, code)
            && (matches!(
                name.trim_start_matches("::"),
                "std::process::exit" | "std::process::abort"
            ) || callee.kind() == "identifier"
                && matches!(helpers.get(name), Some(Helper::Never)))
        {
            return false;
        }
        if matches!(
            value.kind(),
            "block"
                | "return_expression"
                | "break_expression"
                | "try_expression"
                | "macro_invocation"
                | "closure_expression"
                | "if_expression"
                | "match_expression"
                | "loop_expression"
                | "attribute_item"
        ) {
            return false;
        }
        pending.extend(value.named_children(&mut value.walk()));
    }
    true
}

pub(super) fn collect(root: Node, code: &[u8]) -> Vec<Comparison> {
    if root.has_error()
        || !root
            .utf8_text(code)
            .is_ok_and(|s| s.contains("==") || s.contains("!="))
    {
        return Vec::new();
    }
    let helpers = LazyCell::new(|| resolved_helpers(root, code));
    root.named_children(&mut root.walk())
        .filter(|n| n.kind() == "function_item")
        .flat_map(|function| {
            let found = candidates(function, code, &helpers);
            if found.is_empty() {
                denial::candidate(function, code, &helpers)
                    .into_iter()
                    .collect()
            } else {
                found
            }
        })
        .collect()
}

fn session_credential_cookie(key: &str) -> bool {
    let key = key
        .strip_prefix("__Host-")
        .or_else(|| key.strip_prefix("__Secure-"))
        .unwrap_or(key);
    let parts = crate::patterns::crypto_purpose::segments(key);
    match parts.as_slice() {
        [one] => matches!(
            one.as_str(),
            "sessionid" | "sessionkey" | "sessiontoken" | "authtoken" | "accesstoken"
        ),
        [purpose, value] => matches!(
            (purpose.as_str(), value.as_str()),
            ("session", "id" | "key" | "token") | ("auth" | "access", "token")
        ),
        _ => false,
    }
}

/// A request field whose last word names a secret the client proves it holds:
/// a password, token, API key, signature or one-time code. Identifiers such as
/// `token_id`, anti-forgery tokens and the bare words `pwd` (a directory) and
/// `mac` (a hardware address) are not.
fn names_request_secret(key: &str) -> bool {
    let parts = crate::patterns::crypto_purpose::segments(key);
    if parts.iter().any(|p| matches!(p.as_str(), "csrf" | "xsrf"))
        || matches!(parts.as_slice(), [one] if one == "pwd")
    {
        return false;
    }
    if crate::patterns::go_secrets::names_credential(&parts) {
        return true;
    }
    let Some((last, rest)) = parts.split_last() else {
        return false;
    };
    let prev = rest.last().map(String::as_str).unwrap_or("");
    match last.as_str() {
        "signature" | "sig" | "hmac" | "otp" | "totp" | "hotp" | "passcode" => true,
        "code" => matches!(
            prev,
            "otp" | "totp" | "hotp" | "mfa" | "verification" | "verify" | "reset"
        ),
        _ => false,
    }
}

/// Getter roles that can supply the credential a request key names. Header
/// names and cookie name prefixes keep the credential to their own place.
fn credential_key(key: &str) -> Option<&'static [CredentialMethodRole]> {
    let cookie = key
        .strip_prefix("__Host-")
        .or_else(|| key.strip_prefix("__Secure-"));
    if ["Authorization", "X-Api-Key"]
        .iter()
        .any(|k| key.eq_ignore_ascii_case(k))
    {
        Some(&[CredentialMethodRole::KeyedHeader])
    } else if let Some(name) = cookie {
        (session_credential_cookie(key) || names_request_secret(name))
            .then_some(&[CredentialMethodRole::KeyedCookie])
    } else if names_request_secret(key) {
        Some(KEYED_READS)
    } else if session_credential_cookie(key) {
        Some(&[CredentialMethodRole::KeyedCookie])
    } else {
        None
    }
}

/// Equality tests joined by `&&` and `||`, with whether the test is `==`.
/// Each one pushes the whole condition the same way it goes itself. A `true`
/// or `false` operand can fix the outcome whatever the tests give, so such a
/// condition yields none and is left to the unreachable denial check.
fn equality_terms<'a>(cond: Node<'a>, code: &[u8]) -> Vec<(Node<'a>, bool)> {
    let mut terms = Vec::new();
    let mut pending = vec![cond];
    while let Some(mut n) = pending.pop() {
        while n.kind() == "parenthesized_expression" {
            let Some(inner) = one(n) else { break };
            n = inner;
        }
        if n.kind() == "boolean_literal" {
            return Vec::new();
        }
        if n.kind() != "binary_expression" {
            continue;
        }
        let (Some(op), Some(left), Some(right)) = (
            n.child_by_field_name("operator")
                .and_then(|o| node_str(o, code)),
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            continue;
        };
        match op {
            "&&" | "||" if terms.len() + pending.len() < 16 => pending.extend([right, left]),
            "==" | "!=" => terms.push((n, op == "==")),
            _ => {}
        }
    }
    terms
}

/// The names that make an expected value an echo of the request.
struct Incoming<'a, 'f> {
    credential: &'a str,
    request: &'a str,
    function: Node<'f>,
}

/// Methods that copy, view or unwrap their receiver without computing a new value.
fn copies_receiver(name: &str) -> bool {
    matches!(
        name,
        "clone"
            | "cloned"
            | "to_string"
            | "to_owned"
            | "as_str"
            | "as_ref"
            | "as_bytes"
            | "into"
            | "trim"
            | "trim_start"
            | "trim_end"
            | "to_lowercase"
            | "to_uppercase"
            | "to_ascii_lowercase"
            | "to_ascii_uppercase"
            | "unwrap"
            | "unwrap_or_default"
            | "expect"
    )
}

fn bare(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}

/// The value a name read at `at` was bound to, resolved where it is used so
/// that a later shadowing binding is not taken. A name from a flat tuple
/// pattern over a tuple of the same length gets its own element; one from a
/// tuple pattern over any other value gets that whole value.
fn bound_value<'a>(at: Node<'a>, name: &str, code: &[u8]) -> Option<Node<'a>> {
    let declaration = immutable_declaration(at, name, code)?;
    let pattern = declaration.child_by_field_name("pattern")?;
    let init = declaration.child_by_field_name("value")?;
    if pattern.kind() != "tuple_pattern" || init.kind() != "tuple_expression" {
        return Some(init);
    }
    let names = pattern
        .named_children(&mut pattern.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>();
    let items = init
        .named_children(&mut init.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>();
    let at = names
        .iter()
        .position(|n| node_str(*n, code).map(bare) == Some(name))?;
    if names.len() != items.len() || names.iter().any(|n| n.kind() != "identifier") {
        return None;
    }
    Some(items[at])
}

/// A call of a conversion such as `String::from(x)` or `Some(x)` that only
/// wraps or copies its single argument.
fn converted_argument<'a>(call: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let callee = call.child_by_field_name("function")?;
    let name = match callee.kind() {
        "scoped_identifier" => node_str(callee.child_by_field_name("name")?, code)?,
        "identifier" => node_str(callee, code)?,
        _ => return None,
    };
    let converts = match callee.kind() {
        "identifier" => matches!(name, "Some" | "Ok"),
        _ => {
            copies_receiver(name)
                || matches!(
                    name,
                    "from" | "new" | "from_utf8" | "from_utf8_lossy" | "Owned" | "Borrowed"
                )
        }
    };
    converts.then(|| one(call.child_by_field_name("arguments")?))?
}

/// Whether a value repeats text the client sent: the request or the incoming
/// credential, a field, method result or conversion of one, or a local bound
/// to one. A chain too long to follow counts as an echo, which keeps the
/// comparison silent.
fn echoes_request(value: Node, incoming: &Incoming, code: &[u8], depth: u8) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return true;
    };
    match value.kind() {
        "reference_expression" | "field_expression" => value
            .child_by_field_name("value")
            .is_some_and(|v| echoes_request(v, incoming, code, depth)),
        "parenthesized_expression" | "try_expression" | "unary_expression" => {
            one(value).is_some_and(|v| echoes_request(v, incoming, code, depth))
        }
        "identifier" => {
            let Some(name) = node_str(value, code).map(bare) else {
                return true;
            };
            if name == incoming.credential || name == incoming.request {
                return true;
            }
            match bound_value(value, name, code) {
                Some(init) => echoes_request(init, incoming, code, depth),
                // Another formal of a request type is request text as well.
                None => request_formal(incoming.function, name, code),
            }
        }
        "call_expression" => {
            if let Some((receiver, _, _)) = method(value, code) {
                return echoes_request(receiver, incoming, code, depth);
            }
            converted_argument(value, code)
                .is_some_and(|arg| echoes_request(arg, incoming, code, depth))
        }
        _ => false,
    }
}

fn request_formal(function: Node, name: &str, code: &[u8]) -> bool {
    let Some(params) = function.child_by_field_name("parameters") else {
        return false;
    };
    params
        .named_children(&mut params.walk())
        .filter(|p| {
            p.child_by_field_name("pattern")
                .and_then(|n| node_str(n, code))
                .map(bare)
                == Some(name)
        })
        .any(|p| {
            p.child_by_field_name("type")
                .and_then(|t| node_str(t, code))
                .is_some_and(|t| super::rust_request::is_handler_request_type(function, t))
        })
}

/// Classify the value an incoming credential is compared with. Stored,
/// configured and computed values count as `Value`. Text the client sent does
/// not: a request read, a copy, conversion or method result of one, the
/// incoming credential itself, or a call given the whole request or the
/// incoming credential. This is decided on the syntax alone, so that a MAC
/// computed over a request body remains a server value.
fn expected_text(
    value: Node,
    incoming: &Incoming,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
    depth: u8,
) -> Option<FixedText> {
    let depth = depth.checked_sub(1)?;
    match value.kind() {
        "string_literal" => FixedText::from_literal(literal(value, code)?),
        "reference_expression" | "field_expression" => expected_text(
            value.child_by_field_name("value")?,
            incoming,
            code,
            helpers,
            depth,
        ),
        "parenthesized_expression" => expected_text(one(value)?, incoming, code, helpers, depth),
        "identifier" => {
            let name = bare(node_str(value, code)?);
            if name == incoming.credential || name == incoming.request {
                return None;
            }
            expected_text(
                bound_value(value, name, code)?,
                incoming,
                code,
                helpers,
                depth,
            )
        }
        "call_expression" => {
            if !straight_line(value, code, helpers) {
                return None;
            }
            let callee = value.child_by_field_name("function")?;
            let args = value.child_by_field_name("arguments")?;
            if callee.kind() == "identifier"
                && let Some(helper) = helpers.get(node_str(callee, code)?)
            {
                let Helper::Fixed(text, arity) = helper else {
                    return None;
                };
                // The helper returns its literal whatever the argument is.
                return (args.named_child_count() == *arity).then_some(*text);
            }
            if let Some((receiver, name, _)) = method(value, code) {
                if copies_receiver(name) {
                    return expected_text(receiver, incoming, code, helpers, depth);
                }
                // `other.replace(..)` or `request.query(..)` reworks request text.
                if echoes_request(receiver, incoming, code, 8) {
                    return None;
                }
            } else if let Some(arg) = converted_argument(value, code) {
                return expected_text(arg, incoming, code, helpers, depth);
            }
            computed(value, incoming, code)
        }
        _ => None,
    }
}

/// A computed value that names neither the incoming credential nor the whole
/// request. Request text passed to a function, as in `sign(&request.body)`,
/// is part of a computation.
fn computed(value: Node, incoming: &Incoming, code: &[u8]) -> Option<FixedText> {
    let mut pending = vec![value];
    while let Some(n) = pending.pop() {
        let name = (n.kind() == "identifier")
            .then(|| node_str(n, code).map(bare))
            .flatten();
        if name == Some(incoming.credential) {
            return None;
        }
        if name == Some(incoming.request) {
            // Only a field or a method result other than a copy is a part of it.
            let part = n.parent().filter(|p| {
                p.kind() == "field_expression" && p.child_by_field_name("value") == Some(n)
            });
            let whole = match part {
                None => true,
                Some(field) => field.parent().is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call.child_by_field_name("function") == Some(field)
                        && field
                            .child_by_field_name("field")
                            .and_then(|f| node_str(f, code))
                            .is_none_or(copies_receiver)
                }),
            };
            if whole {
                return None;
            }
        }
        pending.extend(n.named_children(&mut n.walk()));
    }
    Some(FixedText::Value)
}

fn candidates(
    function: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Vec<Comparison> {
    decided_comparisons(function, code, helpers).unwrap_or_default()
}

/// Credential equality tests in the condition of the final `if`, or of an
/// `if` that returns early before the final response.
fn decided_comparisons(
    function: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<Vec<Comparison>> {
    if has_uncertain_attribute(function, code) {
        return None;
    }
    let block = function.child_by_field_name("body")?;
    let mut statements = block
        .named_children(&mut block.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>();
    let last = statements.pop()?;
    // A tail if is wrapped as an expression statement by tree-sitter-rust.
    // A semicolon discards its result, so that branch cannot select the response.
    let tail = if last.kind() == "expression_statement" {
        if last.children(&mut last.walk()).any(|n| n.kind() == ";") {
            None
        } else {
            one(last)
        }
    } else {
        Some(last)
    };
    let (branch, yes, no) = match tail {
        Some(branch) if branch.kind() == "if_expression" => (
            branch,
            one(branch.child_by_field_name("consequence")?)?,
            one(one(branch.child_by_field_name("alternative")?)?)?,
        ),
        _ => {
            // `if c { return accepted; } rejected`: the guard returns early.
            let guard = statements.pop()?;
            let guard = if guard.kind() == "expression_statement" {
                one(guard)?
            } else {
                guard
            };
            if guard.kind() != "if_expression" || guard.child_by_field_name("alternative").is_some()
            {
                return None;
            }
            let then = one(guard.child_by_field_name("consequence")?)?;
            let exit = if then.kind() == "expression_statement" {
                one(then)?
            } else {
                then
            };
            if exit.kind() != "return_expression" {
                return None;
            }
            (guard, then, last)
        }
    };
    if !statements
        .iter()
        .all(|n| n.kind() == "let_declaration" && straight_line(*n, code, helpers))
    {
        return None;
    }
    let cond = branch.child_by_field_name("condition")?;
    let terms = equality_terms(cond, code);
    if terms.is_empty() {
        return None;
    }
    let (yes, yes_format) = returned_response(yes, function, code, helpers)?;
    let (no, no_format) = returned_response(no, function, code, helpers)?;
    if yes.receiver_type != no.receiver_type
        || !super::rust_request::is_handler_response_type(function, &yes.receiver_type)
        || !super::rust_request::has_handler_shape(function, code)
    {
        return None;
    }
    let found = terms
        .into_iter()
        .filter_map(|(term, equal)| {
            let (accepted, denied) = if equal {
                (yes.clone(), no.clone())
            } else {
                (no.clone(), yes.clone())
            };
            let (source, decision) = credential_term(term, function, code, helpers)?;
            Some(Comparison {
                uses_format: yes_format || no_format,
                source,
                comparison: term.start_byte(),
                decision,
                denied,
                accepted,
            })
        })
        .collect();
    Some(found)
}

/// One side is a keyed request read of a credential and the other a value the
/// server holds or computes.
fn credential_term(
    term: Node,
    function: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<(usize, Decision)> {
    let operands = [
        term.child_by_field_name("left")?,
        term.child_by_field_name("right")?,
    ];
    for [incoming, expected] in [operands, [operands[1], operands[0]]] {
        if incoming.kind() != "identifier" {
            continue;
        }
        let Some(credential) = node_str(incoming, code) else {
            continue;
        };
        let Some(read) = immutable_local(term, credential, code) else {
            continue;
        };
        let Some((receiver, _, args)) = method(read, code) else {
            continue;
        };
        let Some(key) = one(args).and_then(|v| literal(v, code)) else {
            continue;
        };
        let Some(roles) = credential_key(key) else {
            continue;
        };
        let Some(request) = (receiver.kind() == "identifier")
            .then(|| node_str(receiver, code))
            .flatten()
        else {
            continue;
        };
        let access = accessor(read, code)?;
        if !super::rust_request::is_handler_request_type(function, &access.receiver_type) {
            continue;
        }
        let names = Incoming {
            credential: bare(credential),
            request: bare(request),
            function,
        };
        let fixed = expected_text(expected, &names, code, helpers, 8);
        if matches!(fixed, Some(FixedText::Value))
            || matches!(fixed, Some(FixedText::Scheme))
                && !key.eq_ignore_ascii_case("Authorization")
        {
            return Some((
                read.start_byte(),
                Decision::Credential {
                    accessor: access,
                    expected: roles,
                },
            ));
        }
    }
    None
}
