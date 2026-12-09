//! Rust handler decisions taken on request values the client sets.
//!
//! Two shapes in a handler that returns a project response type:
//!
//! An access decision compares a raw header, cookie or query value with a
//! privileged role (`"admin"`), a truthy admin flag (`?admin=1`) or a
//! permission level (`X-Permission-Level >= 10`), and selects between a
//! success response and a 401 or 403 on it
//! (`rs.auth.client_controlled_authorization`).  A test the server already
//! settled is not reported: the decision must be the first statement after
//! plain bindings, and a server check or privilege state in the same
//! condition settles it.
//!
//! A credential check `if verify(..) { success } else { 403 }` ends the
//! handler, and an earlier `if` on request data returns success before it
//! runs (`rs.authn.verify_bypass`).  The early return must build the same
//! response expression as the verified branch, or compare the credential
//! that the check receives with a fixed string.  A condition that also reads
//! server state, calls a helper or contains a boolean literal is not taken
//! for a request switch.
//!
//! Pass 1 records each candidate.  The request getter and the response
//! constructors usually live in another module, so pass 2 confirms through
//! method summaries ([`method_role`]) that each getter reads a keyed header,
//! cookie or query map of its receiver and that each constructor builds a
//! response with the needed status.
use super::helpers::node_str;
use super::language::rust_returns::resolved_functions;
use super::rust_format_dirs::{StringAccessor, method, method_key};
use super::rust_shell_words::{immutable_local, literal};
use crate::auth_analysis::config::names_privileged_role;
use crate::auth_analysis::model::ClientOrigin;
use crate::rust_resolve::{has_uncertain_attribute, uncertain_module_body};
use crate::summary::GlobalSummaries;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tree_sitter::Node;

/// What a concrete inherent method does, recorded on its summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MethodRole {
    /// Returns the text stored under its key argument in `self.headers`.
    Header,
    /// Returns the text stored under its key argument in `self.cookies`.
    Cookie,
    /// Returns the text stored under its key argument in a query map of `self`.
    Query,
    /// Builds a response with status 401 or 403.
    Denial,
    /// Builds a response with a 2xx status.
    Success,
}

fn one(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn statements(block: Node) -> Vec<Node> {
    block
        .named_children(&mut block.walk())
        .filter(|n| !n.is_extra())
        .collect()
}

fn ungroup(mut node: Node) -> Option<Node> {
    while node.kind() == "parenthesized_expression" {
        node = one(node)?;
    }
    Some(node)
}

/// Called for the same methods as the credential roles: concrete inherent
/// methods whose transfer proved that a standard string is copied from the
/// receiver or stored in the response.
pub(super) fn method_role(
    function: Node,
    code: &[u8],
    string: bool,
    status: Option<u16>,
) -> Option<MethodRole> {
    let methods = function.parent()?;
    let implementation = methods.parent()?;
    if has_uncertain_attribute(function, code)
        || has_uncertain_attribute(implementation, code)
        || uncertain_module_body(methods, code)
        || uncertain_module_body(implementation.parent()?, code)
    {
        return None;
    }
    if let Some(status) = status {
        return match status {
            401 | 403 => Some(MethodRole::Denial),
            200..=299 => Some(MethodRole::Success),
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
                return match field.to_ascii_lowercase().as_str() {
                    "headers" => Some(MethodRole::Header),
                    "cookies" => Some(MethodRole::Cookie),
                    "query" | "query_params" | "query_map" => Some(MethodRole::Query),
                    _ => None,
                };
            }
            _ => return None,
        }
    }
    None
}

/// A keyed read through a getter of the handler's request formal.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Read {
    accessor: StringAccessor,
    key: String,
    formal: String,
    at: usize,
}

impl Read {
    fn same_value(&self, other: &Read) -> bool {
        self.accessor == other.accessor && self.key == other.key && self.formal == other.formal
    }
}

#[derive(Clone, Debug)]
enum Kind {
    ClientPrivilege,
    /// `backdoor` when the early return compares the checked credential with
    /// a fixed string.
    VerifyBypass {
        backdoor: bool,
    },
}

#[derive(Clone, Debug)]
pub struct Decision {
    kind: Kind,
    /// Every request read the deciding condition depends on.
    reads: Vec<Read>,
    /// For a bypass, the reads passed to the credential check.
    checked: Vec<Read>,
    denied: StringAccessor,
    accepted: Vec<StringAccessor>,
    /// Every method called on a request formal the handler may mutate. Each
    /// must be a getter, so no call writes the value the decision reads.
    getters: Vec<StringAccessor>,
    pub uses_format: bool,
    pub source: usize,
    pub site: usize,
}

impl Decision {
    /// The rule id and message when the summaries confirm every getter and
    /// response constructor the candidate relies on.
    pub(crate) fn confirmed(
        &self,
        globals: &GlobalSummaries,
        namespace: &str,
    ) -> Option<(&'static str, String)> {
        let role = |accessor: &StringAccessor| {
            let key = method_key(accessor, globals, namespace)?;
            globals
                .get_body_shape(key)?
                .node_meta
                .get(&0)?
                .info
                .rust_client_role
        };
        let origin = |read: &Read| match role(&read.accessor)? {
            MethodRole::Header => Some(ClientOrigin::Header),
            MethodRole::Cookie => Some(ClientOrigin::Cookie),
            MethodRole::Query => Some(ClientOrigin::Query),
            _ => None,
        };
        if role(&self.denied) != Some(MethodRole::Denial)
            || !self
                .accepted
                .iter()
                .all(|a| role(a) == Some(MethodRole::Success))
            || !self.checked.iter().any(|r| origin(r).is_some())
            || !self.getters.iter().all(|g| {
                matches!(
                    role(g),
                    Some(MethodRole::Header | MethodRole::Cookie | MethodRole::Query)
                )
            })
        {
            return None;
        }
        let mut origins = Vec::with_capacity(self.reads.len());
        for read in &self.reads {
            origins.push(origin(read)?);
        }
        // An authenticating proxy sets its identity headers after signing
        // the user in, so a switch on them alone is the deployment's login.
        if matches!(self.kind, Kind::VerifyBypass { .. })
            && self.reads.iter().zip(&origins).all(|(read, origin)| {
                *origin == ClientOrigin::Header
                    && crate::auth_analysis::extract::common::is_proxy_identity_header(
                        &read.key.to_ascii_lowercase(),
                    )
            })
        {
            return None;
        }
        let first = self.reads.first()?;
        let (origin, place) = match origins.first()? {
            ClientOrigin::Header => (ClientOrigin::Header, "request header"),
            ClientOrigin::Cookie => (ClientOrigin::Cookie, "cookie"),
            _ => (ClientOrigin::Query, "query parameter"),
        };
        match self.kind {
            Kind::ClientPrivilege => {
                if crate::auth_analysis::extract::common::deployment_key(origin, &first.key) {
                    return None;
                }
                Some((
                    "rs.auth.client_controlled_authorization",
                    format!(
                        "The {place} `{}`, which the client sets, decides between a success response and a 401 or 403 response. Take the role from server-side session state or a verified token.",
                        first.key
                    ),
                ))
            }
            Kind::VerifyBypass { backdoor } => Some((
                "rs.authn.verify_bypass",
                if backdoor {
                    format!(
                        "A fixed value of the {place} `{}` returns a success response before the credential check runs, so that value works as a built-in credential.",
                        first.key
                    )
                } else {
                    format!(
                        "The {place} `{}` returns the same success response as the credential check before that check runs, so a client can skip verification.",
                        first.key
                    )
                },
            )),
        }
    }
}

type Helpers<F> = LazyCell<HashMap<String, Helper>, F>;

enum Helper {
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
    let tail = one(function.child_by_field_name("body")?)?;
    let ctor = constructor(tail, function, code)?;
    Some(Helper::Response(ctor, uses_format(tail)))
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

/// Only values whose evaluation preserves control flow can reach a response constructor.
fn inert_argument(value: Node, code: &[u8]) -> bool {
    match value.kind() {
        "reference_expression" => value
            .child_by_field_name("value")
            .is_some_and(|v| inert_argument(v, code)),
        "identifier" | "string_literal" | "raw_string_literal" => true,
        "macro_invocation" => super::rust_request::plain_format_macro(value, code),
        _ => false,
    }
}

fn constructor(value: Node, function: Node, code: &[u8]) -> Option<StringAccessor> {
    let (arg, ctor) = super::rust_returned_text::returned_value(value, function, code)?;
    if inert_argument(arg, code) {
        ctor
    } else {
        None
    }
}

/// The response constructor a returned expression reaches: a direct
/// constructor of the handler's response type, or a call of a same-file
/// helper whose body is one.
fn response(
    value: Node,
    function: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<(StringAccessor, bool)> {
    if let Some(ctor) = constructor(value, function, code) {
        return Some((ctor, uses_format(value)));
    }
    let callee = value.child_by_field_name("function")?;
    if value.kind() != "call_expression" || callee.kind() != "identifier" {
        return None;
    }
    let args = value.child_by_field_name("arguments")?;
    if !args
        .named_children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .all(|a| inert_argument(a, code))
    {
        return None;
    }
    match helpers.get(node_str(callee, code)?)? {
        Helper::Response(ctor, formatted) => Some((ctor.clone(), *formatted || uses_format(args))),
        Helper::Never => None,
    }
}

/// A plain binding whose initializer cannot leave the function, panic on a
/// failed check, or run code later.
fn plain_let(
    stmt: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> bool {
    if stmt.kind() != "let_declaration" || stmt.child_by_field_name("alternative").is_some() {
        return false;
    }
    let mut pending = vec![stmt];
    while let Some(value) = pending.pop() {
        if value.kind() == "call_expression"
            && let Some(callee) = value.child_by_field_name("function")
            && let Some(name) = node_str(callee, code)
        {
            if matches!(
                name.trim_start_matches("::"),
                "std::process::exit" | "std::process::abort"
            ) || (callee.kind() == "identifier"
                && matches!(helpers.get(name), Some(Helper::Never)))
            {
                return false;
            }
            if callee.kind() == "field_expression"
                && callee
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, code))
                    .is_some_and(|f| matches!(f, "unwrap" | "expect"))
            {
                return false;
            }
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
                | "while_expression"
                | "for_expression"
                | "attribute_item"
        ) {
            return false;
        }
        pending.extend(value.named_children(&mut value.walk()));
    }
    true
}

fn has_semicolon(stmt: Node) -> bool {
    stmt.children(&mut stmt.walk()).any(|n| n.kind() == ";")
}

/// The value a statement gives its block, and whether it returns it from
/// the function.  A semicolon discards a value that is not returned.
fn tail_value(stmt: Node) -> Option<(Node, bool)> {
    match stmt.kind() {
        "expression_statement" => {
            let inner = one(stmt)?;
            if inner.kind() == "return_expression" {
                return Some((one(inner)?, true));
            }
            if has_semicolon(stmt) {
                return None;
            }
            tail_value(inner)
        }
        "return_expression" => Some((one(stmt)?, true)),
        "let_declaration" | "empty_statement" => None,
        _ => Some((stmt, false)),
    }
}

/// The value a branch block ends in after plain bindings, and its bindings.
fn branch_value<'a>(
    block: Node<'a>,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<(Node<'a>, bool, Vec<Node<'a>>)> {
    if block.kind() != "block" {
        return None;
    }
    let mut stmts = statements(block);
    let last = stmts.pop()?;
    if !stmts.iter().all(|s| plain_let(*s, code, helpers)) {
        return None;
    }
    let (value, returns) = tail_value(last)?;
    Some((value, returns, stmts))
}

fn if_of(stmt: Node) -> Option<Node> {
    match stmt.kind() {
        "if_expression" => Some(stmt),
        "expression_statement" => one(stmt).filter(|n| n.kind() == "if_expression"),
        _ => None,
    }
}

fn else_block(if_node: Node) -> Option<Node> {
    one(if_node.child_by_field_name("alternative")?).filter(|b| b.kind() == "block")
}

/// Names a pattern in the function binds, so a request formal or a local
/// read through it is never taken for another value of the same name.
fn bound_names<'a>(body: Node, code: &'a [u8]) -> BTreeSet<&'a str> {
    let mut names = BTreeSet::new();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        let pattern = match n.kind() {
            "let_declaration" | "let_condition" | "for_expression" | "match_arm" => {
                n.child_by_field_name("pattern")
            }
            "closure_parameters" => Some(n),
            _ => None,
        };
        if let Some(pattern) = pattern {
            let mut inner = vec![pattern];
            while let Some(p) = inner.pop() {
                if matches!(p.kind(), "identifier" | "shorthand_field_identifier")
                    && let Some(name) = node_str(p, code)
                {
                    names.insert(name.trim_start_matches("r#"));
                }
                inner.extend(p.named_children(&mut p.walk()));
            }
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    names
}

struct Scope<'a> {
    function: Node<'a>,
    code: &'a [u8],
    /// Names bound by patterns inside the body, computed on first use.
    bound: Option<BTreeSet<&'a str>>,
    /// For each `&mut` request formal, whether every use calls a method
    /// with one literal key, the only calls pass 2 can confirm as getters.
    mutable: BTreeMap<&'a str, bool>,
    /// The methods those calls name.
    getters: Vec<StringAccessor>,
}

impl<'a> Scope<'a> {
    fn keyed_calls_only(&mut self, formal: &'a str, ty: &str) -> bool {
        if let Some(&known) = self.mutable.get(formal) {
            return known;
        }
        let code = self.code;
        let mut only = true;
        let mut stack: Vec<Node<'a>> = self
            .function
            .child_by_field_name("body")
            .into_iter()
            .collect();
        while let Some(n) = stack.pop() {
            if n.kind() == "identifier"
                && node_str(n, code).map(|s| s.trim_start_matches("r#")) == Some(formal)
            {
                let call = n
                    .parent()
                    .filter(|f| {
                        f.kind() == "field_expression"
                            && f.child_by_field_name("value").map(|v| v.id()) == Some(n.id())
                    })
                    .and_then(|f| f.parent())
                    .filter(|c| c.kind() == "call_expression");
                match call.and_then(|c| {
                    let (_, name, args) = method(c, code)?;
                    literal(one(args)?, code)?;
                    Some(name)
                }) {
                    Some(name) => {
                        let getter = StringAccessor {
                            receiver_type: ty.to_owned(),
                            method: name.to_owned(),
                        };
                        if !self.getters.contains(&getter) {
                            self.getters.push(getter);
                        }
                    }
                    None => only = false,
                }
            }
            stack.extend(n.named_children(&mut n.walk()));
        }
        self.mutable.insert(formal, only);
        only
    }

    fn formal_rebound(&mut self, name: &str) -> bool {
        let (function, code) = (self.function, self.code);
        self.bound
            .get_or_insert_with(|| {
                function
                    .child_by_field_name("body")
                    .map_or_else(BTreeSet::new, |b| bound_names(b, code))
            })
            .contains(name)
    }

    /// `req.header("X-Role")` on an unshadowed request formal of the handler.
    fn request_read(&mut self, call: Node<'a>) -> Option<Read> {
        let code = self.code;
        let (receiver, name, args) = method(call, code)?;
        if receiver.kind() != "identifier" {
            return None;
        }
        let key = literal(one(args)?, code)?;
        let formal = node_str(receiver, code)?.trim_start_matches("r#");
        let params = self.function.child_by_field_name("parameters")?;
        let param = params
            .named_children(&mut params.walk())
            .filter(|p| p.kind() == "parameter")
            .find(|p| {
                p.child_by_field_name("pattern")
                    .and_then(|n| node_str(n, code))
                    .map(|n| n.trim_start_matches("r#"))
                    == Some(formal)
            })?;
        let mut ty = param.child_by_field_name("type")?;
        let mut mutable = false;
        if ty.kind() == "reference_type" {
            mutable = ty
                .children(&mut ty.walk())
                .any(|c| c.kind() == "mutable_specifier");
            ty = ty.child_by_field_name("type")?;
        }
        let ty = node_str(ty, code)?;
        // An unqualified name in a generic function may be a type parameter.
        if (!ty.contains("::")
            && self
                .function
                .child_by_field_name("type_parameters")
                .is_some())
            || !ty
                .split("::")
                .all(|s| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
            || !super::rust_request::is_handler_request_type(self.function, ty)
            || self.formal_rebound(formal)
            || (mutable && !self.keyed_calls_only(formal, ty))
        {
            return None;
        }
        Some(Read {
            accessor: StringAccessor {
                receiver_type: ty.to_owned(),
                method: name.to_owned(),
            },
            key: key.to_owned(),
            formal: formal.to_owned(),
            at: call.start_byte(),
        })
    }

    /// The request read a text value is, through immutable locals and
    /// conversions that keep the client's text.
    fn text_read(&mut self, value: Node<'a>, depth: usize) -> Option<Read> {
        let value = ungroup(value)?;
        match value.kind() {
            "reference_expression" if depth < 8 => {
                self.text_read(value.child_by_field_name("value")?, depth + 1)
            }
            "identifier" if depth < 8 => {
                let name = node_str(value, self.code)?;
                let bound = immutable_local(value, name, self.code)?;
                self.text_read(bound, depth + 1)
            }
            "call_expression" => {
                let (receiver, name, args) = method(value, self.code)?;
                if args.named_child_count() == 0
                    && depth < 8
                    && matches!(
                        name,
                        "trim"
                            | "trim_start"
                            | "trim_end"
                            | "to_lowercase"
                            | "to_ascii_lowercase"
                            | "to_uppercase"
                            | "to_ascii_uppercase"
                            | "as_str"
                            | "to_string"
                            | "to_owned"
                            | "clone"
                    )
                {
                    return self.text_read(receiver, depth + 1);
                }
                self.request_read(value)
            }
            _ => None,
        }
    }

    /// The request read a number parsed from it comes from:
    /// `req.header("X-Permission-Level").parse::<u32>().unwrap_or(0)`.
    fn number_read(&mut self, value: Node<'a>, depth: usize) -> Option<Read> {
        let value = ungroup(value)?;
        if depth >= 8 {
            return None;
        }
        if value.kind() == "identifier" {
            let name = node_str(value, self.code)?;
            let bound = immutable_local(value, name, self.code)?;
            return self.number_read(bound, depth + 1);
        }
        if value.kind() != "call_expression" {
            return None;
        }
        let mut function = value.child_by_field_name("function")?;
        if function.kind() == "generic_function" {
            function = function.child_by_field_name("function")?;
        }
        if function.kind() != "field_expression" {
            return None;
        }
        let receiver = function.child_by_field_name("value")?;
        let name = node_str(function.child_by_field_name("field")?, self.code)?;
        let args = value.child_by_field_name("arguments")?;
        match (name, args.named_child_count()) {
            ("parse", 0) => self.text_read(receiver, depth + 1),
            ("unwrap_or_default" | "unwrap" | "ok", 0) => self.number_read(receiver, depth + 1),
            ("unwrap_or", 1) if one(args).is_some_and(|a| a.kind() == "integer_literal") => {
                self.number_read(receiver, depth + 1)
            }
            _ => None,
        }
    }

    /// A test of whether the client claims a privilege, with the polarity
    /// under which the test holds.
    fn privilege_test(
        &mut self,
        term: Node<'a>,
        flag_name: Option<&str>,
        depth: usize,
    ) -> Option<(Read, bool)> {
        let term = ungroup(term)?;
        let code = self.code;
        match term.kind() {
            "unary_expression" if depth < 8 && node_str(term, code)?.starts_with('!') => {
                let (read, grants) = self.privilege_test(one(term)?, flag_name, depth + 1)?;
                Some((read, !grants))
            }
            "binary_expression" => {
                let op = node_str(term.child_by_field_name("operator")?, code)?;
                let left = ungroup(term.child_by_field_name("left")?)?;
                let right = ungroup(term.child_by_field_name("right")?)?;
                match op {
                    "==" | "!=" => {
                        let (text, other) = match (literal(left, code), literal(right, code)) {
                            (Some(l), None) => (l, right),
                            (None, Some(r)) => (r, left),
                            _ => return None,
                        };
                        let read = self.text_privilege(text, other, flag_name)?;
                        Some((read, op == "=="))
                    }
                    ">=" | ">" | "<=" | "<" => {
                        let (other, literal_left) = match (left.kind(), right.kind()) {
                            (_, "integer_literal") => (left, false),
                            ("integer_literal", _) => (right, true),
                            _ => return None,
                        };
                        let read = self.number_read(other, 0)?;
                        if !names_permission_level(&read.key) {
                            return None;
                        }
                        // `level >= 10` and `10 <= level` hold for a higher level.
                        let higher = matches!(op, ">=" | ">") != literal_left;
                        Some((read, higher))
                    }
                    _ => None,
                }
            }
            "call_expression" => {
                let (receiver, name, args) = method(term, code)?;
                if name != "eq_ignore_ascii_case" {
                    return None;
                }
                let text = literal(one(args)?, code)?;
                Some((self.text_privilege(text, receiver, flag_name)?, true))
            }
            // `if is_admin`, a flag local bound once to a test of a client value.
            "identifier" if depth < 8 => {
                let name = node_str(term, code)?;
                let bound = immutable_local(term, name, code)?;
                self.privilege_test(bound, Some(name), depth + 1)
            }
            _ => None,
        }
    }

    /// A request value compared with a privileged role, or a truthy literal
    /// on a flag whose key or local names a privilege.
    fn text_privilege(
        &mut self,
        text: &str,
        value: Node<'a>,
        flag_name: Option<&str>,
    ) -> Option<Read> {
        let role = names_privileged_role(text);
        if !role && !is_truthy(text) {
            return None;
        }
        let read = self.text_read(value, 0)?;
        if !role
            && !names_privilege_flag(&read.key)
            && !flag_name.is_some_and(names_privileged_role)
        {
            return None;
        }
        Some(read)
    }

    /// The privilege test that decides `condition` with the wanted polarity.
    /// One client test in a conjunction (or, for a denial, a disjunction) is
    /// enough unless another term is settled by the server: a call, which
    /// may check the value or a privilege the server holds, or a name that
    /// holds privilege state.
    fn deciding_test(&mut self, condition: Node<'a>) -> Option<(Read, bool)> {
        let condition = ungroup(condition)?;
        let op = (condition.kind() == "binary_expression")
            .then(|| node_str(condition.child_by_field_name("operator")?, self.code))
            .flatten();
        let Some(op @ ("&&" | "||")) = op else {
            return self.privilege_test(condition, None, 0);
        };
        let mut terms = Vec::new();
        let mut stack = vec![condition];
        while let Some(n) = stack.pop() {
            let n = ungroup(n)?;
            if n.kind() == "binary_expression"
                && node_str(n.child_by_field_name("operator")?, self.code) == Some(op)
            {
                stack.push(n.child_by_field_name("right")?);
                stack.push(n.child_by_field_name("left")?);
            } else {
                terms.push(n);
            }
        }
        let mut found = None;
        for term in &terms {
            if let Some(test) = self.privilege_test(*term, None, 0) {
                if found.is_some() {
                    return None;
                }
                found = Some((term.id(), test));
            }
        }
        let (id, test) = found?;
        if (op == "&&") != test.1 || terms.iter().any(|t| t.id() != id && settles(*t, self.code)) {
            return None;
        }
        Some(test)
    }
}

/// A term the server decides, or one this analysis cannot evaluate.
fn settles(term: Node, code: &[u8]) -> bool {
    let mut stack = vec![term];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "call_expression" | "macro_invocation" | "boolean_literal" => return true,
            "identifier" | "field_identifier" => {
                let name = node_str(n, code).unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                if names_privileged_role(name)
                    || [
                        "role", "perm", "authoriz", "scope", "polic", "allow", "grant",
                    ]
                    .iter()
                    .any(|w| lower.contains(w))
                {
                    return true;
                }
            }
            _ => {}
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    false
}

fn is_truthy(text: &str) -> bool {
    matches!(
        text.to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

fn key_words(key: &str) -> impl Iterator<Item = String> + '_ {
    key.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
}

/// A key whose truthy value claims a privilege or a signed-in state.
fn names_privilege_flag(key: &str) -> bool {
    names_privileged_role(key)
        || key_words(key).any(|w| matches!(w.as_str(), "role" | "authenticated" | "authorized"))
}

/// `X-Permission-Level`, `access_level`: a level word next to an authority word.
fn names_permission_level(key: &str) -> bool {
    let words: Vec<String> = key_words(key).collect();
    words
        .iter()
        .any(|w| matches!(w.as_str(), "level" | "tier" | "rank" | "clearance"))
        && words.iter().any(|w| {
            matches!(
                w.as_str(),
                "permission"
                    | "permissions"
                    | "privilege"
                    | "access"
                    | "auth"
                    | "admin"
                    | "role"
                    | "security"
                    | "clearance"
            )
        })
}

/// A key that carries the credential itself.
fn names_credential(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "authorization",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "api-key",
        "api_key",
        "apikey",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

pub(super) fn collect(root: Node, code: &[u8]) -> Vec<Decision> {
    if root.has_error()
        || !code.windows(3).any(|w| w == b"if ")
        || uncertain_module_body(root, code)
    {
        return Vec::new();
    }
    let helpers = LazyCell::new(|| resolved_helpers(root, code));
    let mut out = Vec::new();
    for function in root
        .named_children(&mut root.walk())
        .filter(|n| n.kind() == "function_item")
    {
        if has_uncertain_attribute(function, code)
            || !super::rust_request::has_handler_shape(function, code)
        {
            continue;
        }
        let mut scope = Scope {
            function,
            code,
            bound: None,
            mutable: BTreeMap::new(),
            getters: Vec::new(),
        };
        if let Some(found) =
            client_privilege(&mut scope, &helpers).or_else(|| verify_bypass(&mut scope, &helpers))
        {
            out.push(found);
        }
    }
    out
}

/// Both responses must be built by one handler response type.
fn same_response_type(function: Node, code: &[u8], responses: &[&StringAccessor]) -> bool {
    let Some(first) = responses.first() else {
        return false;
    };
    super::rust_request::is_handler_response_type(function, &first.receiver_type)
        && !super::rust_request::type_parameter_shadows(function, &first.receiver_type, code)
        && responses
            .iter()
            .all(|r| r.receiver_type == first.receiver_type)
}

fn client_privilege<'a>(
    scope: &mut Scope<'a>,
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<Decision> {
    let (function, code) = (scope.function, scope.code);
    let body = function.child_by_field_name("body")?;
    let stmts = statements(body);
    let at = stmts.iter().position(|s| !plain_let(*s, code, helpers))?;
    let decision = if_of(stmts[at])?;
    if decision.child_by_field_name("alternative").is_some() && else_block(decision).is_none() {
        return None;
    }
    let rest = &stmts[at + 1..];
    let consequence = decision.child_by_field_name("consequence")?;
    let (inside, inside_returns, _) = branch_value(consequence, code, helpers)?;
    // `if C { grant } else { deny }` at the end, or `if C { return .. }`
    // followed by plain bindings and the other response.
    let outside = match else_block(decision) {
        Some(other) if rest.is_empty() => branch_value(other, code, helpers)?.0,
        None if inside_returns => {
            let (last, lets) = rest.split_last()?;
            if !lets.iter().all(|s| plain_let(*s, code, helpers)) {
                return None;
            }
            tail_value(*last)?.0
        }
        _ => return None,
    };
    let condition = decision.child_by_field_name("condition")?;
    let (read, grants) = scope.deciding_test(condition)?;
    let (granted, denied) = if grants {
        (inside, outside)
    } else {
        (outside, inside)
    };
    let (denied, deny_format) = response(denied, function, code, helpers)?;
    let (accepted, accept_format) = response(granted, function, code, helpers)?;
    if !same_response_type(function, code, &[&denied, &accepted]) {
        return None;
    }
    Some(Decision {
        kind: Kind::ClientPrivilege,
        source: read.at,
        site: condition.start_byte(),
        checked: vec![read.clone()],
        reads: vec![read],
        denied,
        accepted: vec![accepted],
        getters: scope.getters.clone(),
        uses_format: deny_format || accept_format,
    })
}

/// Request reads of a condition made only of request values, literals,
/// comparisons and standard string predicates.  Anything else (a helper
/// call, a server value, a boolean literal) gives `None`.
fn switch_reads<'a>(scope: &mut Scope<'a>, condition: Node<'a>) -> Option<Vec<Read>> {
    let code = scope.code;
    let mut reads = Vec::new();
    let mut stack = vec![condition];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "parenthesized_expression" | "reference_expression" => {
                stack.extend(n.named_children(&mut n.walk()));
            }
            "unary_expression" if node_str(n, code)?.starts_with('!') => stack.push(one(n)?),
            "binary_expression" => {
                if !matches!(
                    node_str(n.child_by_field_name("operator")?, code)?,
                    "==" | "!=" | "&&" | "||"
                ) {
                    return None;
                }
                stack.push(n.child_by_field_name("left")?);
                stack.push(n.child_by_field_name("right")?);
            }
            "string_literal" => {
                literal(n, code)?;
            }
            "identifier" => reads.push(scope.text_read(n, 0)?),
            "call_expression" => {
                if let Some(read) = scope.request_read(n) {
                    reads.push(read);
                    continue;
                }
                let (receiver, name, args) = method(n, code)?;
                let predicate = match (name, args.named_child_count()) {
                    ("is_empty", 0) => true,
                    ("eq_ignore_ascii_case" | "starts_with" | "ends_with" | "eq", 1) => {
                        literal(one(args)?, code).is_some()
                    }
                    _ => false,
                };
                if predicate {
                    stack.push(receiver);
                } else {
                    reads.push(scope.text_read(n, 0)?);
                }
            }
            _ => return None,
        }
    }
    (!reads.is_empty()).then_some(reads)
}

/// `value == "fixed"` where the value is one the credential check receives.
fn fixed_credential<'a>(scope: &mut Scope<'a>, condition: Node<'a>, checked: &[Read]) -> bool {
    let code = scope.code;
    let Some(condition) = ungroup(condition) else {
        return false;
    };
    let (text, value) = if condition.kind() == "binary_expression"
        && condition
            .child_by_field_name("operator")
            .and_then(|o| node_str(o, code))
            == Some("==")
    {
        let (Some(left), Some(right)) = (
            condition.child_by_field_name("left").and_then(ungroup),
            condition.child_by_field_name("right").and_then(ungroup),
        ) else {
            return false;
        };
        match (literal(left, code), literal(right, code)) {
            (Some(l), None) => (l, right),
            (None, Some(r)) => (r, left),
            _ => return false,
        }
    } else {
        return false;
    };
    if text.trim().is_empty()
        || ["Basic", "Bearer", "Digest", "Negotiate"]
            .iter()
            .any(|s| text.trim().eq_ignore_ascii_case(s))
    {
        return false;
    }
    scope.text_read(value, 0).is_some_and(|read| {
        names_credential(&read.key) && checked.iter().any(|c| c.same_value(&read))
    })
}

fn identifiers<'a>(node: Node, code: &'a [u8]) -> BTreeSet<&'a str> {
    let mut out = BTreeSet::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier"
            && let Some(name) = node_str(n, code)
        {
            out.insert(name.trim_start_matches("r#"));
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    out
}

fn same_expression(a: Node, b: Node, code: &[u8]) -> bool {
    let squash =
        |n: Node| -> Option<String> { Some(node_str(n, code)?.split_whitespace().collect()) };
    squash(a).is_some_and(|x| Some(x) == squash(b))
}

fn verify_bypass<'a>(
    scope: &mut Scope<'a>,
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<Decision> {
    let (function, code) = (scope.function, scope.code);
    let body = function.child_by_field_name("body")?;
    let mut stmts = statements(body);
    let tail = if_of(stmts.pop()?)?;
    if tail.parent()?.kind() == "expression_statement" && has_semicolon(tail.parent()?) {
        return None;
    }
    // `if verify(..) { success } else { 403 }`, either way round.
    let mut gate = ungroup(tail.child_by_field_name("condition")?)?;
    let mut negated = false;
    while gate.kind() == "unary_expression" && node_str(gate, code)?.starts_with('!') {
        gate = ungroup(one(gate)?)?;
        negated = !negated;
    }
    if gate.kind() != "call_expression" || scope.request_read(gate).is_some() {
        return None;
    }
    let args = gate.child_by_field_name("arguments")?;
    let mut checked = Vec::new();
    for arg in args
        .named_children(&mut args.walk())
        .filter(|n| !n.is_extra())
    {
        if let Some(read) = scope.text_read(arg, 0) {
            checked.push(read);
        }
    }
    if checked.is_empty() {
        return None;
    }
    let (yes, _, yes_lets) = branch_value(tail.child_by_field_name("consequence")?, code, helpers)?;
    let (no, _, no_lets) = branch_value(else_block(tail)?, code, helpers)?;
    let (verified, verified_lets, refused) = if negated {
        (no, no_lets, yes)
    } else {
        (yes, yes_lets, no)
    };
    let (denied, deny_format) = response(refused, function, code, helpers)?;
    let (accepted, accept_format) = response(verified, function, code, helpers)?;
    if !same_response_type(function, code, &[&denied, &accepted]) {
        return None;
    }
    // Plain bindings and early returns only, so each early return is
    // reached before the check unless an earlier one left.
    let mut found = None;
    for (index, stmt) in stmts.iter().enumerate() {
        if plain_let(*stmt, code, helpers) {
            continue;
        }
        let early = if_of(*stmt)?;
        if early.child_by_field_name("alternative").is_some() {
            return None;
        }
        let (value, returns, lets) =
            branch_value(early.child_by_field_name("consequence")?, code, helpers)?;
        if !returns {
            return None;
        }
        if found.is_some() {
            continue;
        }
        let Some((early_ctor, early_format)) = response(value, function, code, helpers) else {
            continue;
        };
        if early_ctor.receiver_type != accepted.receiver_type || !lets.is_empty() {
            continue;
        }
        let condition = early.child_by_field_name("condition")?;
        let Some(reads) = switch_reads(scope, condition) else {
            continue;
        };
        let backdoor = fixed_credential(scope, condition, &checked);
        // The early value names the same locals as the verified one only
        // when no later binding rebinds them.
        let same = same_expression(value, verified, code) && {
            let names = identifiers(value, code);
            !stmts[index + 1..]
                .iter()
                .chain(verified_lets.iter())
                .filter_map(|s| s.child_by_field_name("pattern"))
                .any(|p| identifiers(p, code).iter().any(|n| names.contains(n)))
        };
        if !backdoor && !same {
            continue;
        }
        found = Some(Decision {
            kind: Kind::VerifyBypass { backdoor },
            source: reads[0].at,
            site: condition.start_byte(),
            reads,
            checked: checked.clone(),
            denied: denied.clone(),
            accepted: vec![accepted.clone(), early_ctor],
            getters: scope.getters.clone(),
            uses_format: deny_format || accept_format || early_format,
        });
    }
    found
}
