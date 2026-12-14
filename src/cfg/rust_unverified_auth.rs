//! Authentication results that decide nothing.
//!
//! `rs.authn.jwt_unverified`: a function splits a request token into the
//! three dot-separated segments of a JWT, hands the payload segment to a
//! call, and lets that call's result reach a condition, the response or the
//! function's result, while nothing on the way passes the signature segment
//! to a call or hands the token to code that could check it.  Three segments
//! must be visible (`splitn(3, '.')`, a length test against 3, or a read of
//! the third part), so a two-part `key_id.secret` API key stays silent.  The
//! payload must go to a decode call, or the token must come from a credential
//! read (`Authorization`, a bearer or token value).  Helpers in the same file
//! that return such claims for a parameter are followed from their callers.
//!
//! `rs.authn.unenforced_verification` and `rs.auth.unenforced_permission_check`:
//! a credential verification or a permission check whose result is computed
//! and thrown away.  Either the call returns `bool` or `Result<bool, _>` and
//! the value is discarded (`let _ =`, a statement, `?` on a statement, or a
//! binding nobody reads), or, in a request handler, the check's only use is a
//! negated condition whose branch has no effect: it only logs, or calls
//! same-file functions that do nothing.  A branch that returns, assigns or
//! narrows a query is an effect and stays silent.

use super::helpers::node_str;
use super::language::rust_returns::resolved_functions;
use crate::rust_resolve::RustUseMap;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tree_sitter::Node;

pub(crate) const JWT_UNVERIFIED_RULE: &str = "rs.authn.jwt_unverified";
pub(crate) const UNENFORCED_VERIFICATION_RULE: &str = "rs.authn.unenforced_verification";
pub(crate) const UNENFORCED_PERMISSION_RULE: &str = "rs.auth.unenforced_permission_check";

/// Functions larger than this are generated code; the rules stay silent there
/// rather than walk them repeatedly.
const MAX_FUNCTION_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Domain {
    Authentication,
    Authorization,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    UnverifiedToken,
    Discarded(Domain),
    Unenforced(Domain),
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub source: usize,
    pub sink: usize,
    kind: Kind,
}

impl Finding {
    pub(crate) fn diagnostic(&self) -> (&'static str, &'static str) {
        match self.kind {
            Kind::UnverifiedToken => (
                JWT_UNVERIFIED_RULE,
                "Claims decoded from the payload segment of a request token decide this result, but the token's signature is never checked. Verify the signature over the header and payload before trusting a claim.",
            ),
            Kind::Discarded(Domain::Authentication) => (
                UNENFORCED_VERIFICATION_RULE,
                "The result of a credential verification is discarded, so the request proceeds whether or not the check passed.",
            ),
            Kind::Discarded(Domain::Authorization) => (
                UNENFORCED_PERMISSION_RULE,
                "The result of a permission check is discarded, so the action proceeds whether or not the check passed.",
            ),
            Kind::Unenforced(Domain::Authentication) => (
                UNENFORCED_VERIFICATION_RULE,
                "When this credential verification fails, the branch it guards has no effect, so the request proceeds anyway.",
            ),
            Kind::Unenforced(Domain::Authorization) => (
                UNENFORCED_PERMISSION_RULE,
                "When this permission check fails, the branch it guards has no effect, so the action proceeds anyway.",
            ),
        }
    }
}

pub(super) fn collect(
    root: Node,
    code: &[u8],
    packages: Option<&BTreeMap<String, Option<String>>>,
) -> Vec<Finding> {
    if root.has_error() {
        return Vec::new();
    }
    let mut functions = Vec::new();
    let mut macros = HashSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "function_item" {
            functions.push(n);
        } else if n.kind() == "macro_definition"
            && let Some(name) = n
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
        {
            macros.insert(name.trim_start_matches("r#"));
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    functions.sort_by_key(|f| f.start_byte());
    let resolved = resolved_functions(root, code, |_, _| true);
    // The scopes `resolved_functions` accepts; a method never answers a plain call.
    let plain = functions
        .iter()
        .filter(|f| {
            f.parent().is_some_and(|p| match p.kind() {
                "source_file" | "block" => true,
                "declaration_list" => p.parent().is_some_and(|m| m.kind() == "mod_item"),
                _ => false,
            })
        })
        .filter_map(|f| {
            let name = node_str(f.child_by_field_name("name")?, code)?;
            resolved.contains(name).then(|| (name.to_owned(), *f))
        })
        .collect();
    let jwt = contains(code, b"split") && (contains(code, b"'.'") || contains(code, b"\".\""));
    let mut cx = Cx {
        code,
        root,
        packages,
        plain,
        facts: HashMap::new(),
        splits: HashMap::new(),
        active: HashSet::new(),
        lets: HashMap::new(),
        macros,
        macro_use: contains(code, b"macro_use"),
        imports: RefCell::new(HashMap::new()),
    };
    let mut out = Vec::new();
    for f in functions {
        if test_only(f, code) || f.byte_range().len() > MAX_FUNCTION_BYTES {
            continue;
        }
        if jwt {
            cx.unverified_tokens(f, &mut out);
        }
        cx.unenforced_checks(f, &mut out);
    }
    out.sort_by_key(|f| (f.sink, f.source));
    out.dedup_by(|a, b| a.sink == b.sink && a.kind == b.kind);
    out
}

fn contains(code: &[u8], needle: &[u8]) -> bool {
    code.windows(needle.len()).any(|w| w == needle)
}

/// Test functions and `#[cfg(test)]` modules check behaviour on purpose.
fn test_only(f: Node, code: &[u8]) -> bool {
    let test_attribute = |item: Node| {
        let Some(attribute) = item.named_child(0) else {
            return false;
        };
        let path = attribute.named_child(0).and_then(|p| node_str(p, code));
        let leaf = path.map(|p| p.rsplit("::").next().unwrap_or(p));
        matches!(leaf, Some("test" | "rstest"))
            || path == Some("cfg")
                && node_str(attribute, code).is_some_and(|t| {
                    let words: Vec<&str> = t
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .collect();
                    words.contains(&"test") && !words.contains(&"not")
                })
    };
    let attributed = |item: Node| {
        std::iter::successors(item.prev_named_sibling(), |n| n.prev_named_sibling())
            .filter(|n| !n.is_extra())
            .take_while(|n| n.kind() == "attribute_item")
            .any(test_attribute)
    };
    attributed(f)
        || std::iter::successors(f.parent(), |n| n.parent())
            .any(|n| n.kind() == "mod_item" && attributed(n))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Root {
    Request,
    Param(usize),
}

/// Where a token value comes from.  `object` marks the request formal
/// itself, whose method calls are accessors rather than uses of a token.
#[derive(Clone, Copy)]
struct Origin<'t> {
    root: Root,
    read: Node<'t>,
    object: bool,
    credential: bool,
}

struct Consumer<'t> {
    call: Node<'t>,
    origin: Origin<'t>,
    decodes: bool,
    returned: bool,
    decided: bool,
}

#[derive(Default)]
struct Analysis<'t> {
    consumers: Vec<Consumer<'t>>,
    verified: Vec<Root>,
}

/// What a same-file function does with each parameter: `claims` returns
/// unverified claims of a token passed there, `evidence` says the claims
/// came from a decode call or a credential-named token, `verifies` passes
/// the value to something that may check it.
#[derive(Clone, Default)]
struct Facts {
    claims: BTreeSet<usize>,
    evidence: BTreeSet<usize>,
    verifies: BTreeSet<usize>,
    opaque: bool,
}

enum Binding<'t> {
    Let(Node<'t>),
    Param(Node<'t>, usize),
}

enum Callee<'t> {
    Plain { path: Node<'t>, leaf: &'t str },
    Method { receiver: Node<'t>, name: &'t str },
}

enum Step<'t> {
    Up(Node<'t>),
    Arg(Node<'t>),
    Receiver(Node<'t>, &'t str),
    Bind(Node<'t>),
    /// The value is matched by a `match` or an `if let`: what it decides
    /// is what the arms do with the names their patterns bind.
    Scrutinee(Node<'t>),
    Condition,
    Return,
    Stop,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Returns {
    Bool,
    ResultBool,
}

struct Cx<'t, 'c> {
    code: &'c [u8],
    root: Node<'t>,
    packages: Option<&'c BTreeMap<String, Option<String>>>,
    /// Same-file functions whose plain calls resolve to them.
    plain: HashMap<String, Node<'t>>,
    facts: HashMap<usize, Facts>,
    /// Functions that split a value on `.` themselves.
    splits: HashMap<usize, bool>,
    active: HashSet<usize>,
    /// Origins of `let` values by statement and search depth, so a chain of
    /// bindings whose calls take many arguments is searched once.
    lets: HashMap<(usize, u8), Option<Origin<'t>>>,
    macros: HashSet<&'c str>,
    macro_use: bool,
    imports: RefCell<HashMap<usize, ScopeImports<'t>>>,
}

#[derive(Default)]
struct ScopeImports<'t> {
    uses: RustUseMap,
    blocked: BTreeSet<String>,
    statement_macros: smallvec::SmallVec<[Node<'t>; 4]>,
    uncertain: bool,
}

impl<'t> ScopeImports<'t> {
    fn new(scope: Node<'t>, code: &[u8]) -> Self {
        if scope.named_child_count() > 4096
            || crate::rust_resolve::uncertain_module_body(scope, code)
            || scope
                .named_children(&mut scope.walk())
                .any(|item| item.kind() == "use_declaration" && item.descendant_count() > 256)
        {
            return Self {
                uncertain: true,
                ..Self::default()
            };
        }
        let mut blocked = BTreeSet::new();
        let uses = crate::rust_resolve::lexical_scope_uses(code, scope, &mut blocked);
        let mut statement_macros = smallvec::SmallVec::new();
        for item in scope.named_children(&mut scope.walk()) {
            let name = match item.kind() {
                "extern_crate_declaration" => item
                    .child_by_field_name("alias")
                    .or_else(|| item.child_by_field_name("name")),
                "mod_item" | "type_item" | "struct_item" | "enum_item" | "union_item"
                | "trait_item" | "function_item" | "const_item" | "static_item" => {
                    item.child_by_field_name("name")
                }
                _ => None,
            };
            if let Some(name) = name.and_then(|name| node_str(name, code)) {
                blocked.insert(name.trim_start_matches("r#").to_owned());
            }
            let invocation = if item.kind() == "expression_statement" {
                item.named_child(0)
            } else {
                Some(item)
            };
            if let Some(call) = invocation.filter(|call| call.kind() == "macro_invocation") {
                if scope.kind() != "block" || statement_macros.len() == 32 {
                    return Self {
                        uncertain: true,
                        ..Self::default()
                    };
                }
                if let Some(path) = call.child_by_field_name("macro") {
                    statement_macros.push(path);
                }
            }
        }
        Self {
            uses,
            blocked,
            statement_macros,
            uncertain: false,
        }
    }
}

impl<'t, 'c: 't> Cx<'t, 'c> {
    fn text(&self, n: Node) -> &'c str {
        node_str(n, self.code).unwrap_or_default()
    }

    // ── rs.authn.jwt_unverified ─────────────────────────────────────────

    fn unverified_tokens(&mut self, f: Node<'t>, out: &mut Vec<Finding>) {
        if !self.may_claim(f) {
            return;
        }
        let analysis = self.analyse(f);
        if analysis.verified.contains(&Root::Request) {
            return;
        }
        for c in analysis.consumers {
            if c.origin.root == Root::Request
                && (c.decodes || c.origin.credential)
                && (c.returned || c.decided)
            {
                out.push(Finding {
                    source: c.origin.read.start_byte(),
                    sink: c.call.start_byte(),
                    kind: Kind::UnverifiedToken,
                });
            }
        }
    }

    /// Whether `f` splits a value on `.`, or calls a same-file function that
    /// does: only then can it read claims of a token.
    fn may_claim(&mut self, f: Node<'t>) -> bool {
        let Some(body) = f.child_by_field_name("body") else {
            return false;
        };
        let own = calls(body);
        if self.splits_on_dot(f, &own) {
            return true;
        }
        own.iter().any(|call| match self.callee(*call) {
            Some(Callee::Plain { path, .. }) if path.kind() == "identifier" => {
                match self.plain.get(self.text(path)).copied() {
                    Some(g) => g
                        .child_by_field_name("body")
                        .is_some_and(|b| self.splits_on_dot(g, &calls(b))),
                    None => false,
                }
            }
            _ => false,
        })
    }

    fn splits_on_dot(&mut self, f: Node<'t>, calls: &[Node<'t>]) -> bool {
        if let Some(known) = self.splits.get(&f.start_byte()) {
            return *known;
        }
        let found = calls.iter().any(|call| {
            matches!(
                self.callee(*call),
                Some(Callee::Method {
                    name: "split" | "splitn",
                    ..
                })
            ) && call.child_by_field_name("arguments").is_some_and(|args| {
                named(args)
                    .last()
                    .is_some_and(|sep| matches!(self.text(*sep), "'.'" | "\".\""))
            })
        });
        self.splits.insert(f.start_byte(), found);
        found
    }

    fn facts(&mut self, g: Node<'t>) -> Facts {
        let key = g.start_byte();
        if let Some(facts) = self.facts.get(&key) {
            return facts.clone();
        }
        // Helpers are followed two calls deep; a longer chain or a cycle is
        // treated as code that may check the token.
        if g.byte_range().len() > MAX_FUNCTION_BYTES
            || self.active.len() > 2
            || !self.active.insert(key)
        {
            return Facts {
                opaque: true,
                ..Facts::default()
            };
        }
        let analysis = self.analyse(g);
        let mut facts = Facts::default();
        for root in &analysis.verified {
            if let Root::Param(i) = root {
                facts.verifies.insert(*i);
            }
        }
        for c in &analysis.consumers {
            if let Root::Param(i) = c.origin.root
                && c.returned
                && !facts.verifies.contains(&i)
            {
                facts.claims.insert(i);
                if c.decodes || c.origin.credential {
                    facts.evidence.insert(i);
                }
            }
        }
        self.active.remove(&key);
        self.facts.insert(key, facts.clone());
        facts
    }

    fn analyse(&mut self, f: Node<'t>) -> Analysis<'t> {
        let mut out = Analysis::default();
        let Some(body) = f.child_by_field_name("body") else {
            return out;
        };
        for call in calls(body) {
            let Some(args) = call.child_by_field_name("arguments") else {
                continue;
            };
            let args = named(args);
            match self.callee(call) {
                Some(Callee::Method { receiver, name }) => {
                    if matches!(name, "split" | "splitn") {
                        self.split(f, call, receiver, name, &args, &mut out);
                    } else if split_name(name)
                        && args
                            .last()
                            .is_some_and(|sep| matches!(self.text(*sep), "'.'" | "\".\""))
                    {
                        // `rsplit_once('.')` and its kin take the signature
                        // off a token to check it; their parts are not
                        // followed, so the token counts as checked.
                        if let Some(o) = self.origin(f, receiver, 0) {
                            out.verified.push(o.root);
                        }
                    } else if !harmless_method(name)
                        && let Some(o) = self.origin(f, receiver, 0)
                        && !(o.object && accessor_method(name))
                    {
                        out.verified.push(o.root);
                    }
                    for arg in args {
                        if let Some(o) = self.origin(f, arg, 0) {
                            out.verified.push(o.root);
                        }
                    }
                }
                Some(Callee::Plain { path, leaf }) => {
                    let target = (path.kind() == "identifier")
                        .then(|| self.plain.get(self.text(path)).copied())
                        .flatten();
                    let neutral = matches!(
                        leaf,
                        "Some"
                            | "Ok"
                            | "Err"
                            | "from"
                            | "from_utf8"
                            | "from_utf8_lossy"
                            | "dangerous_insecure_decode"
                            | "insecure_decode"
                            | "decode_header"
                    ) || leaf == "decode"
                        && args.len() == 3
                        && self.insecure_validation(f, args[2]);
                    for (i, arg) in args.iter().enumerate() {
                        let Some(o) = self.origin(f, *arg, 0) else {
                            continue;
                        };
                        if let Some(g) = target {
                            let facts = self.facts(g);
                            if facts.opaque || facts.verifies.contains(&i) {
                                out.verified.push(o.root);
                            }
                            if facts.claims.contains(&i) {
                                let (returned, decided) = self.decide(f, call, 0);
                                out.consumers.push(Consumer {
                                    call,
                                    origin: o,
                                    decodes: facts.evidence.contains(&i),
                                    returned,
                                    decided,
                                });
                            }
                        } else if !neutral {
                            out.verified.push(o.root);
                        }
                    }
                }
                None => {}
            }
        }
        out
    }

    /// `token.split('.')` or `token.splitn(3, '.')` on a token value.
    fn split(
        &mut self,
        f: Node<'t>,
        call: Node<'t>,
        receiver: Node<'t>,
        name: &str,
        args: &[Node<'t>],
        out: &mut Analysis<'t>,
    ) {
        let Some(o) = self.origin(f, receiver, 0) else {
            return;
        };
        let (limit, separator) = match (name, args) {
            ("splitn", [n, s]) => (Some(self.integer(*n)), *s),
            ("split", [s]) => (None, *s),
            _ => return,
        };
        if !matches!(self.text(separator), "'.'" | "\".\"") || limit.is_some_and(|n| n != Some(3)) {
            return;
        }
        let mut three = limit.is_some();
        let mut segments: Vec<(usize, Node<'t>)> = Vec::new();
        let mut escapes = false;
        if let Some((next, method, margs)) = method_parent(call, self.code) {
            match method {
                "collect" => {
                    let Some(stmt) = let_of(next) else {
                        return;
                    };
                    let Some(pattern) = stmt.child_by_field_name("pattern") else {
                        return;
                    };
                    if pattern.kind() != "identifier" {
                        return;
                    }
                    for u in self.uses(f, stmt, self.text(pattern)) {
                        match self.part_use(u) {
                            PartUse::Segment(i, n) => segments.push((i, n)),
                            PartUse::Three => three = true,
                            PartUse::Escape => escapes = true,
                            PartUse::Ignore => {}
                        }
                    }
                }
                "nth" => match margs.first().map(|a| self.integer(*a)) {
                    Some(Some(i)) => segments.push((i, next)),
                    _ => return,
                },
                _ => return,
            }
        } else {
            // `let mut parts = token.split('.'); parts.next(); ...`
            let Some(stmt) = let_of(call) else {
                return;
            };
            let Some(pattern) = stmt
                .child_by_field_name("pattern")
                .filter(|p| p.kind() == "identifier")
            else {
                return;
            };
            let mut taken = 0;
            for u in self.uses(f, stmt, self.text(pattern)) {
                match method_parent(u, self.code) {
                    Some((next, "next", _)) => {
                        segments.push((taken, next));
                        taken += 1;
                    }
                    _ if u.parent().is_some_and(|p| p.kind() == "token_tree") => {}
                    _ => escapes = true,
                }
            }
        }
        if escapes {
            out.verified.push(o.root);
            return;
        }
        three |= segments.iter().any(|(i, _)| *i == 2);
        if !three {
            return;
        }
        for (i, segment) in &segments {
            if *i == 2 && self.reaches_call(f, *segment, 0) {
                out.verified.push(o.root);
            }
        }
        for (i, segment) in segments {
            if i != 1 {
                continue;
            }
            for consumer in self.payload_consumers(f, segment, 0) {
                let (returned, decided) = self.decide(f, consumer, 0);
                let decodes = match self.callee(consumer) {
                    Some(Callee::Plain { leaf, .. }) => decode_name(leaf),
                    Some(Callee::Method { name, .. }) => decode_name(name),
                    None => false,
                };
                out.consumers.push(Consumer {
                    call: consumer,
                    origin: o,
                    decodes,
                    returned,
                    decided,
                });
            }
        }
    }

    fn part_use(&self, u: Node<'t>) -> PartUse<'t> {
        let Some(parent) = u.parent() else {
            return PartUse::Ignore;
        };
        match parent.kind() {
            "index_expression" if parent.named_child(0) == Some(u) => {
                match parent.named_child(1).map(|i| self.integer(i)) {
                    Some(Some(i)) => PartUse::Segment(i, parent),
                    _ => PartUse::Escape,
                }
            }
            "field_expression" => match method_parent(u, self.code) {
                Some((call, "len", _)) => {
                    let compared = call.parent().filter(|b| b.kind() == "binary_expression");
                    if compared.is_some_and(|b| {
                        [
                            b.child_by_field_name("left"),
                            b.child_by_field_name("right"),
                        ]
                        .into_iter()
                        .flatten()
                        .any(|side| self.integer(side) == Some(3))
                    }) {
                        PartUse::Three
                    } else {
                        PartUse::Ignore
                    }
                }
                Some((call, "get", args)) => match args.first().map(|a| self.integer(*a)) {
                    Some(Some(i)) => PartUse::Segment(i, call),
                    _ => PartUse::Escape,
                },
                Some((call, "first", _)) => PartUse::Segment(0, call),
                Some((_, "is_empty", _)) => PartUse::Ignore,
                _ => PartUse::Escape,
            },
            "token_tree" => PartUse::Ignore,
            _ => PartUse::Escape,
        }
    }

    fn integer(&self, n: Node) -> Option<usize> {
        (n.kind() == "integer_literal")
            .then(|| self.text(n).trim_end_matches("usize").parse().ok())
            .flatten()
    }

    /// `jsonwebtoken::decode(.., &validation)` after
    /// `validation.insecure_disable_signature_validation()` checks nothing.
    fn insecure_validation(&self, f: Node<'t>, arg: Node<'t>) -> bool {
        let arg = peel_reference(arg);
        if arg.kind() != "identifier" {
            return false;
        }
        let name = self.text(arg);
        let Some(Binding::Let(stmt)) = binding(arg, name, self.code) else {
            return false;
        };
        self.uses(f, stmt, name).into_iter().any(|u| {
            matches!(
                method_parent(u, self.code),
                Some((_, "insecure_disable_signature_validation", _))
            )
        })
    }

    /// Calls that take the payload segment (or a local holding it).
    fn payload_consumers(&self, f: Node<'t>, segment: Node<'t>, depth: u8) -> Vec<Node<'t>> {
        let mut cur = segment;
        loop {
            match climb(cur, self.code) {
                Step::Up(n) => cur = n,
                Step::Receiver(call, name) => {
                    if decode_name(name) {
                        return vec![call];
                    }
                    cur = call;
                }
                Step::Arg(call) => return vec![call],
                Step::Bind(stmt) if depth < 4 => {
                    return pattern_names(stmt, self.code)
                        .into_iter()
                        .flat_map(|name| self.uses(f, stmt, name))
                        .flat_map(|u| self.payload_consumers(f, u, depth + 1))
                        .collect();
                }
                _ => return Vec::new(),
            }
        }
    }

    /// Whether the value reaches any call, which may check the signature.
    fn reaches_call(&self, f: Node<'t>, value: Node<'t>, depth: u8) -> bool {
        let mut cur = value;
        loop {
            match climb(cur, self.code) {
                Step::Up(n) => cur = n,
                Step::Receiver(call, name) => {
                    if !harmless_method(name) {
                        return true;
                    }
                    cur = call;
                }
                Step::Arg(_) => return true,
                Step::Bind(stmt) if depth < 4 => {
                    return pattern_names(stmt, self.code).into_iter().any(|name| {
                        self.uses(f, stmt, name)
                            .into_iter()
                            .any(|u| self.reaches_call(f, u, depth + 1))
                    });
                }
                _ => return false,
            }
        }
    }

    /// Whether the value reaches the function's result (`.0`) or a
    /// condition (`.1`).
    fn decide(&self, f: Node<'t>, value: Node<'t>, depth: u8) -> (bool, bool) {
        let mut cur = value;
        loop {
            match climb(cur, self.code) {
                Step::Up(n) => cur = n,
                // Whether a decode failed says nothing about the claims.
                Step::Receiver(_, "is_ok" | "is_err") => return (false, false),
                Step::Receiver(call, _) | Step::Arg(call) => cur = call,
                Step::Bind(stmt) if depth < 6 => {
                    let mut acc = (false, false);
                    for name in pattern_names(stmt, self.code) {
                        for u in self.uses(f, stmt, name) {
                            let (r, d) = self.decide(f, u, depth + 1);
                            acc = (acc.0 || r, acc.1 || d);
                        }
                    }
                    return acc;
                }
                // `match decode(..) { Ok(c) => .., Err(_) => .. }` and
                // `if let Ok(c) = decode(..)` test only that decoding worked;
                // the claims decide something only where the bound names do.
                Step::Scrutinee(s) if depth < 6 && self.shape_only(s) => {
                    let mut acc = (false, false);
                    for u in self.pattern_uses(s) {
                        let (r, d) = self.decide(f, u, depth + 1);
                        acc = (acc.0 || r, acc.1 || d);
                    }
                    return acc;
                }
                Step::Scrutinee(_) | Step::Condition => return (false, true),
                Step::Return => return (true, false),
                _ => return (false, false),
            }
        }
    }

    /// The patterns that match a scrutinee `s` (a `match` or a `let`
    /// condition), each with the arm or branch that sees its bindings.
    fn scrutinee_patterns(&self, s: Node<'t>) -> Vec<(Node<'t>, Node<'t>)> {
        if s.kind() == "let_condition" {
            let Some(pattern) = s.child_by_field_name("pattern") else {
                return Vec::new();
            };
            let owner = std::iter::successors(s.parent(), |n| n.parent())
                .find(|n| matches!(n.kind(), "if_expression" | "while_expression" | "match_arm"));
            return owner.map(|o| vec![(pattern, o)]).unwrap_or_default();
        }
        let Some(arms) = s.child_by_field_name("body") else {
            return Vec::new();
        };
        named(arms)
            .into_iter()
            .filter(|arm| arm.kind() == "match_arm")
            .filter_map(|arm| {
                let matched = arm.child_by_field_name("pattern")?;
                let condition = matched.child_by_field_name("condition");
                let pattern = named(matched).into_iter().find(|p| Some(*p) != condition)?;
                Some((pattern, arm))
            })
            .collect()
    }

    /// Whether every pattern on `s` only takes a `Result` apart (`Ok(c)`,
    /// `Err(_)`, names, wildcards and destructuring): it tests whether a
    /// decode worked.  A literal, another variant, or `Some`/`None` (the
    /// presence of a claim) tests the value itself.
    fn shape_only(&self, s: Node<'t>) -> bool {
        self.scrutinee_patterns(s).into_iter().all(|(pattern, _)| {
            let mut stack = vec![pattern];
            while let Some(n) = stack.pop() {
                let kind = n.kind();
                if kind.ends_with("_literal") || kind == "scoped_identifier" {
                    return false;
                }
                if kind == "identifier" {
                    let text = self.text(n);
                    let variant = n.parent().and_then(|p| p.child_by_field_name("type")) == Some(n);
                    if matches!(text, "Some" | "None") || variant && !matches!(text, "Ok" | "Err") {
                        return false;
                    }
                }
                stack.extend(n.named_children(&mut n.walk()));
            }
            true
        })
    }

    /// Uses of the names that the patterns on `s` bind, inside the arm or
    /// branch that sees them.
    fn pattern_uses(&self, s: Node<'t>) -> Vec<Node<'t>> {
        let mut found = Vec::new();
        for (pattern, scope) in self.scrutinee_patterns(s) {
            let mut names = Vec::new();
            let mut stack = vec![pattern];
            while let Some(n) = stack.pop() {
                if matches!(n.kind(), "identifier" | "shorthand_field_identifier") {
                    if n.parent().and_then(|p| p.child_by_field_name("type")) != Some(n)
                        && let Some(name) = node_str(n, self.code)
                    {
                        names.push(name);
                    }
                    continue;
                }
                if !matches!(n.kind(), "scoped_identifier" | "generic_type") {
                    stack.extend(n.named_children(&mut n.walk()));
                }
            }
            if names.is_empty() {
                continue;
            }
            let mut stack = vec![scope];
            while let Some(n) = stack.pop() {
                if n.end_byte() <= pattern.end_byte()
                    || n.kind() == "function_item"
                    || n.kind() == "else_clause" && n.parent() == Some(scope)
                {
                    continue;
                }
                if n.kind() == "identifier" {
                    let text = self.text(n);
                    if names.iter().any(|m| same_name(m, text))
                        && binding(n, text, self.code).is_none()
                    {
                        found.push(n);
                    }
                    continue;
                }
                stack.extend(n.named_children(&mut n.walk()));
            }
        }
        found.sort_by_key(|n| n.start_byte());
        found
    }

    /// The request read or parameter a token value comes from.  Splitting
    /// or decoding produces parts or claims, which are not the token.
    fn origin(&mut self, f: Node<'t>, expr: Node<'t>, depth: u8) -> Option<Origin<'t>> {
        if depth > 8 {
            return None;
        }
        match expr.kind() {
            "parenthesized_expression" | "try_expression" | "await_expression" => {
                self.origin(f, expr.named_child(0)?, depth + 1)
            }
            "reference_expression" => self.origin(f, expr.child_by_field_name("value")?, depth + 1),
            "unary_expression" if self.text(expr).starts_with('*') => {
                self.origin(f, expr.named_child(0)?, depth + 1)
            }
            "field_expression" => {
                let mut o = self.origin(f, expr.child_by_field_name("value")?, depth + 1)?;
                o.object = false;
                Some(o)
            }
            "call_expression" => {
                let args = named(expr.child_by_field_name("arguments")?);
                match self.callee(expr)? {
                    Callee::Method { receiver, name } => {
                        if split_name(name) || decode_name(name) {
                            return None;
                        }
                        let mut o = self.origin(f, receiver, depth + 1)?;
                        if o.object {
                            o.read = expr;
                        }
                        o.object = false;
                        o.credential |=
                            name == "token" || args.iter().any(|a| credential_key(self.text(*a)));
                        Some(o)
                    }
                    Callee::Plain { path, leaf } => {
                        if decode_name(leaf) {
                            return None;
                        }
                        if path.kind() == "identifier"
                            && let Some(g) = self.plain.get(self.text(path)).copied()
                            && self.may_claim(g)
                            && !self.facts(g).claims.is_empty()
                        {
                            return None;
                        }
                        for arg in args {
                            if let Some(mut o) = self.origin(f, arg, depth + 1) {
                                o.object = false;
                                return Some(o);
                            }
                        }
                        None
                    }
                }
            }
            "identifier" => {
                let name = self.text(expr);
                match binding(expr, name, self.code)? {
                    Binding::Param(param, i) => {
                        let credential = credential_name(name);
                        if request_formal(f, param, self.code) {
                            Some(Origin {
                                root: Root::Request,
                                read: expr,
                                object: true,
                                credential,
                            })
                        } else {
                            Some(Origin {
                                root: Root::Param(i),
                                read: expr,
                                object: false,
                                credential,
                            })
                        }
                    }
                    Binding::Let(stmt) => {
                        let key = (stmt.id(), depth);
                        let value = match self.lets.get(&key) {
                            Some(known) => *known,
                            None => {
                                let found = stmt
                                    .child_by_field_name("value")
                                    .and_then(|v| self.origin(f, v, depth + 1));
                                self.lets.insert(key, found);
                                found
                            }
                        };
                        let mut o = value?;
                        o.credential |= credential_name(name);
                        Some(o)
                    }
                }
            }
            _ => None,
        }
    }

    fn callee(&self, call: Node<'t>) -> Option<Callee<'t>> {
        let mut function = call.child_by_field_name("function")?;
        if function.kind() == "generic_function" {
            function = function.child_by_field_name("function")?;
        }
        match function.kind() {
            "identifier" => Some(Callee::Plain {
                path: function,
                leaf: self.text(function),
            }),
            "scoped_identifier" => Some(Callee::Plain {
                path: function,
                leaf: self.text(function.child_by_field_name("name")?),
            }),
            "field_expression" => Some(Callee::Method {
                receiver: function.child_by_field_name("value")?,
                name: self.text(function.child_by_field_name("field")?),
            }),
            _ => None,
        }
    }

    /// Identifiers after `stmt` in `f` that name the binding `stmt` makes.
    fn uses(&self, f: Node<'t>, stmt: Node<'t>, name: &str) -> Vec<Node<'t>> {
        let Some(body) = f.child_by_field_name("body") else {
            return Vec::new();
        };
        let mut found = Vec::new();
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            if n.end_byte() <= stmt.end_byte() || n.kind() == "function_item" {
                continue;
            }
            if n.kind() == "identifier" {
                if same_name(self.text(n), name)
                    && matches!(binding(n, name, self.code), Some(Binding::Let(s)) if s == stmt)
                {
                    found.push(n);
                }
                continue;
            }
            stack.extend(n.named_children(&mut n.walk()));
        }
        found.sort_by_key(|n| n.start_byte());
        found
    }

    // ── unenforced verification and permission checks ──────────────────

    fn unenforced_checks(&mut self, f: Node<'t>, out: &mut Vec<Finding>) {
        let Some(body) = f.child_by_field_name("body") else {
            return;
        };
        let calls = calls(body);
        let mut called: HashMap<&str, usize> = HashMap::new();
        for call in &calls {
            if let Some(Callee::Plain { leaf: name, .. } | Callee::Method { name, .. }) =
                self.callee(*call)
            {
                *called.entry(name.trim_start_matches("r#")).or_default() += 1;
            }
        }
        let mut handler = None;
        for &call in &calls {
            let (name, library) = match self.callee(call) {
                Some(Callee::Plain { path, leaf }) => (leaf, self.library(path)),
                Some(Callee::Method { name, .. }) => (name, None),
                None => continue,
            };
            let Some(domain) = library
                .map(|_| Domain::Authentication)
                .or_else(|| check_domain(name))
            else {
                continue;
            };
            if let Some(returns) = library.or_else(|| self.returns(f, call))
                && let Some(stmt) = self.discarded(f, call, returns)
            {
                out.push(Finding {
                    source: call.start_byte(),
                    sink: stmt.start_byte(),
                    kind: Kind::Discarded(domain),
                });
                continue;
            }
            if *handler.get_or_insert_with(|| {
                params(f)
                    .into_iter()
                    .any(|p| request_formal(f, p, self.code))
            }) && called.get(name.trim_start_matches("r#")) == Some(&1)
                && !reports_failure(name)
                && let Some(branch) = self.ignored_failure(f, call)
            {
                out.push(Finding {
                    source: call.start_byte(),
                    sink: branch.start_byte(),
                    kind: Kind::Unenforced(domain),
                });
            }
        }
    }

    /// The declared result of a same-file function or of a `self` method of
    /// the enclosing impl.
    fn returns(&self, f: Node<'t>, call: Node<'t>) -> Option<Returns> {
        let target = match self.callee(call)? {
            Callee::Plain { path, .. } if path.kind() == "identifier" => {
                *self.plain.get(self.text(path))?
            }
            Callee::Method { receiver, name } if receiver.kind() == "self" => {
                let methods = f.parent().filter(|p| p.kind() == "declaration_list")?;
                if methods.parent()?.kind() != "impl_item" {
                    return None;
                }
                methods.named_children(&mut methods.walk()).find(|m| {
                    m.kind() == "function_item"
                        && m.child_by_field_name("name")
                            .is_some_and(|n| same_name(self.text(n), name))
                })?
            }
            _ => return None,
        };
        let declared: String = self
            .text(target.child_by_field_name("return_type")?)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if declared == "bool" {
            return Some(Returns::Bool);
        }
        let (head, rest) = declared.split_once('<')?;
        if head.rsplit("::").next() != Some("Result")
            || !(rest.starts_with("bool,") || rest == "bool>")
        {
            return None;
        }
        // A check that answers only `Ok(true)` and denies with `Err` is
        // enforced by `?`; its `bool` carries nothing.
        let answers: Vec<Node> = calls(target.child_by_field_name("body")?)
            .into_iter()
            .filter(|c| {
                matches!(self.callee(*c), Some(Callee::Plain { path, leaf: "Ok" }) if path.kind() == "identifier")
            })
            .collect();
        let always_true = !answers.is_empty()
            && answers.iter().all(|c| {
                c.child_by_field_name("arguments")
                    .map(named)
                    .is_some_and(|a| matches!(a.as_slice(), [v] if self.text(*v) == "true"))
            });
        (!always_true).then_some(Returns::ResultBool)
    }

    /// Password verification functions of the hashing crates, by path.
    fn library(&self, path: Node<'t>) -> Option<Returns> {
        let written = self.text(path).trim_start_matches("::");
        if !matches!(
            written.rsplit("::").next(),
            Some("verify" | "verify_encoded" | "verify_password")
        ) {
            return None;
        }
        if path.kind() == "identifier" && binding(path, written, self.code).is_some() {
            return None;
        }
        let full = self.external_path(path, true)?;
        let segments: Vec<&str> = full.split("::").collect();
        match segments.as_slice() {
            ["bcrypt", "verify"] | ["argon2", "verify_encoded"] => Some(Returns::ResultBool),
            ["pwhash", _, "verify"] | ["libpasta", "verify_password"] => Some(Returns::Bool),
            _ => None,
        }
    }

    /// Expand explicit imports in their declaration scope. A local item,
    /// conditional binding, or wildcard can leave the crate name uncertain.
    fn external_path(&self, node: Node<'t>, check_statement_macros: bool) -> Option<String> {
        if node.descendant_count() > 64 {
            return None;
        }
        let normalize = |path: &str| {
            path.split("::")
                .map(|name| name.trim_start_matches("r#"))
                .collect::<Vec<_>>()
                .join("::")
        };
        let mut path = normalize(&crate::rust_resolve::lexical_module_path(node, self.code)?);
        let mut start = node;
        'resolve: for _ in 0..16 {
            let absolute = path.starts_with("::");
            let written = path.trim_start_matches("::");
            let (head, tail) = written.split_once("::").unwrap_or((written, ""));
            if path.len() > 512 || matches!(head, "" | "crate" | "self" | "super") {
                return None;
            }
            let scope_start = if absolute { self.root } else { start };
            for scope in std::iter::successors(Some(scope_start), |scope| scope.parent()).take(256)
            {
                let module = scope.kind() == "source_file"
                    || scope.kind() == "declaration_list"
                        && scope.parent().is_some_and(|n| n.kind() == "mod_item");
                if !module && scope.kind() != "block" {
                    if crate::cfg::rust_request::type_parameter_shadows(scope, head, self.code) {
                        return None;
                    }
                    continue;
                }
                let macros = {
                    let mut cache = self.imports.borrow_mut();
                    let here = cache
                        .entry(scope.id())
                        .or_insert_with(|| ScopeImports::new(scope, self.code));
                    if check_statement_macros && !absolute {
                        here.statement_macros.clone()
                    } else {
                        smallvec::SmallVec::new()
                    }
                };
                // Resolving a macro invocation does not depend on items
                // emitted by that very invocation.
                if macros
                    .into_iter()
                    .any(|path| path != node && !self.known_statement_macro(path))
                {
                    return None;
                }
                let cache = self.imports.borrow();
                let here = &cache[&scope.id()];
                if here.uncertain || here.blocked.iter().any(|name| same_name(name, head)) {
                    return None;
                }
                if !absolute
                    && let Some((_, origin)) = here
                        .uses
                        .aliases
                        .iter()
                        .find(|(name, _)| same_name(name, head))
                {
                    let mut full = normalize(origin);
                    if !tail.is_empty() {
                        full.push_str("::");
                        full.push_str(tail);
                    }
                    if full != path {
                        path = full;
                        start = scope;
                        continue 'resolve;
                    }
                }
                if !absolute && !here.uses.wildcards.is_empty() {
                    return None;
                }
                if module {
                    if !tail.is_empty()
                        && let Some(package) = self.packages.and_then(|packages| packages.get(head))
                    {
                        let package = package.as_deref().filter(|name| *name != "std")?;
                        return Some(format!("{package}::{tail}"));
                    }
                    return Some(written.to_owned());
                }
            }
            return None;
        }
        None
    }

    fn macro_path(&self, path: Node<'t>, check_statement_macros: bool) -> Option<String> {
        if path.kind() == "identifier" {
            let bare = self.text(path).trim_start_matches("r#");
            if self.macro_use || self.macros.contains(bare) {
                return None;
            }
        }
        self.external_path(path, check_statement_macros)
    }

    // These standard macros expand to an expression or a runtime statement.
    // Prove their names without assuming what other block macros can emit.
    fn known_statement_macro(&self, path: Node<'t>) -> bool {
        let Some(full) = self.macro_path(path, false) else {
            return false;
        };
        let bare = full.strip_prefix("std::").unwrap_or(&full);
        self.known_logging_path(&full)
            || matches!(
                bare,
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
                    | "format"
                    | "format_args"
                    | "panic"
                    | "todo"
                    | "unimplemented"
                    | "unreachable"
                    | "vec"
                    | "write"
                    | "writeln"
            ) && (full.starts_with("std::")
                || super::language::rust_returns::standard_name(bare))
    }

    fn known_logging_path(&self, path: &str) -> bool {
        let bare = path.strip_prefix("std::").unwrap_or(path);
        matches!(bare, "println" | "eprintln" | "print" | "eprint")
            && (path.starts_with("std::") || super::language::rust_returns::standard_name(bare))
            || matches!(
                path.split_once("::"),
                Some((
                    "tracing",
                    "trace" | "debug" | "info" | "warn" | "error" | "event"
                )) | Some(("log", "trace" | "debug" | "info" | "warn" | "error" | "log"))
            )
    }

    /// The statement that throws the check's result away, when something
    /// still follows it in the block.
    fn discarded(&self, f: Node<'t>, call: Node<'t>, returns: Returns) -> Option<Node<'t>> {
        let mut value = call;
        if let Some(p) = call.parent()
            && p.kind() == "try_expression"
        {
            if returns != Returns::ResultBool {
                return None;
            }
            value = p;
        }
        let stmt = value.parent()?;
        let thrown = match stmt.kind() {
            "expression_statement" => has_semicolon(stmt),
            "let_declaration" if stmt.child_by_field_name("value") == Some(value) => {
                let pattern = stmt.child_by_field_name("pattern")?;
                let name = self.text(pattern);
                pattern.kind() == "_"
                    || name == "_"
                    || pattern.kind() == "identifier" && self.uses(f, stmt, name).is_empty()
            }
            _ => false,
        };
        (thrown
            && stmt.parent()?.kind() == "block"
            && next_statement(stmt).is_some()
            && !self.timing_decoy(call, stmt))
        .then_some(stmt)
    }

    /// `let _ = verify(password, DUMMY_HASH); return Err(..)`: a check run
    /// against a constant on a path that returns right after, so that a
    /// missing account takes as long to refuse as a wrong password.
    fn timing_decoy(&self, call: Node<'t>, stmt: Node<'t>) -> bool {
        let constant = call
            .child_by_field_name("arguments")
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .map(peel_reference)
            .any(|a| match a.kind() {
                "string_literal" | "raw_string_literal" => true,
                "identifier" | "scoped_identifier" => {
                    let leaf = if a.kind() == "identifier" {
                        Some(a)
                    } else {
                        a.child_by_field_name("name")
                    }
                    .map(|n| self.text(n))
                    .unwrap_or_default();
                    leaf.chars().any(|c| c.is_ascii_uppercase())
                        && leaf
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                        && (a.kind() == "scoped_identifier"
                            || binding(a, leaf, self.code).is_none())
                }
                _ => false,
            });
        if !constant {
            return false;
        }
        let Some(block) = stmt.parent() else {
            return false;
        };
        let let_else = block.parent().is_some_and(|p| {
            p.kind() == "let_declaration" && p.child_by_field_name("alternative") == Some(block)
        });
        let_else
            || std::iter::successors(next_statement(stmt), |n| next_statement(*n)).any(|n| {
                n.kind() == "return_expression"
                    || n.kind() == "expression_statement"
                        && n.named_child(0)
                            .is_some_and(|e| e.kind() == "return_expression")
            })
    }

    /// `if !check(..) { <no effect> }` as a statement.  The caller has made
    /// sure the function calls the check nowhere else.
    fn ignored_failure(&self, f: Node<'t>, call: Node<'t>) -> Option<Node<'t>> {
        let mut tested = call;
        if let Some(stmt) = let_of(call) {
            let pattern = stmt.child_by_field_name("pattern")?;
            if pattern.kind() != "identifier" {
                return None;
            }
            let uses = self.uses(f, stmt, self.text(pattern));
            let [only] = uses.as_slice() else {
                return None;
            };
            tested = *only;
        }
        let mut parent = tested.parent()?;
        while parent.kind() == "parenthesized_expression" {
            parent = parent.parent()?;
        }
        let negated = match parent.kind() {
            "unary_expression" => self.text(parent).starts_with('!'),
            "binary_expression" => {
                self.text(parent.child_by_field_name("operator")?) == "=="
                    && [
                        parent.child_by_field_name("left"),
                        parent.child_by_field_name("right"),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|side| side.kind() == "boolean_literal" && self.text(side) == "false")
            }
            _ => false,
        };
        let branch = parent.parent()?;
        if !negated
            || branch.kind() != "if_expression"
            || branch.child_by_field_name("condition") != Some(parent)
            || branch.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        let stmt = branch
            .parent()
            .filter(|s| s.kind() == "expression_statement")?;
        if stmt.parent()?.kind() != "block" || next_statement(stmt).is_none() {
            return None;
        }
        self.no_effect(branch.child_by_field_name("consequence")?, 0)
            .then_some(branch)
    }

    /// Every statement only logs, binds a literal to `_`, or calls a
    /// same-file function with plain arguments whose body has no effect.
    fn no_effect(&self, block: Node<'t>, depth: u8) -> bool {
        depth <= 3
            && named(block).into_iter().all(|s| match s.kind() {
                "expression_statement" => s
                    .named_child(0)
                    .is_some_and(|e| self.no_effect_expression(e, depth)),
                "empty_statement" => true,
                "let_declaration" => {
                    s.child_by_field_name("pattern")
                        .is_some_and(|p| self.text(p) == "_")
                        && s.child_by_field_name("value")
                            .is_some_and(|v| self.plain_value(v))
                }
                _ => self.no_effect_expression(s, depth),
            })
    }

    fn no_effect_expression(&self, e: Node<'t>, depth: u8) -> bool {
        match e.kind() {
            "unit_expression" => true,
            "macro_invocation" => {
                e.child_by_field_name("macro")
                    .and_then(|path| self.macro_path(path, true))
                    .is_some_and(|path| self.known_logging_path(&path))
                    && e.named_children(&mut e.walk())
                        .filter(|t| t.kind() == "token_tree")
                        .all(|t| {
                            !t.named_children(&mut t.walk())
                                .any(|c| c.kind() == "token_tree")
                        })
            }
            "call_expression" => {
                let Some(Callee::Plain { path, .. }) = self.callee(e) else {
                    return false;
                };
                let Some(target) = (path.kind() == "identifier")
                    .then(|| self.plain.get(self.text(path)).copied())
                    .flatten()
                else {
                    return false;
                };
                e.child_by_field_name("arguments")
                    .is_some_and(|a| named(a).into_iter().all(|v| self.plain_value(v)))
                    && target
                        .child_by_field_name("return_type")
                        .is_none_or(|t| self.text(t) == "()")
                    && target
                        .child_by_field_name("body")
                        .is_some_and(|b| self.no_effect(b, depth + 1))
            }
            _ => false,
        }
    }

    /// A literal, a name, or a field or reference of one: reading it has
    /// no effect.
    fn plain_value(&self, v: Node<'t>) -> bool {
        match v.kind() {
            "identifier" | "string_literal" | "raw_string_literal" | "integer_literal"
            | "float_literal" | "boolean_literal" | "char_literal" | "self" => true,
            "reference_expression" => v
                .child_by_field_name("value")
                .is_some_and(|x| self.plain_value(x)),
            "field_expression" => v
                .child_by_field_name("value")
                .is_some_and(|x| self.plain_value(x)),
            "tuple_expression" => named(v).into_iter().all(|x| self.plain_value(x)),
            _ => false,
        }
    }
}

enum PartUse<'t> {
    Segment(usize, Node<'t>),
    Three,
    Escape,
    Ignore,
}

fn named(n: Node) -> Vec<Node> {
    n.named_children(&mut n.walk())
        .filter(|c| !c.is_extra())
        .collect()
}

fn params(f: Node) -> Vec<Node> {
    f.child_by_field_name("parameters")
        .map(|p| {
            named(p)
                .into_iter()
                .filter(|p| p.kind() == "parameter")
                .collect()
        })
        .unwrap_or_default()
}

/// Calls in `body` in source order, without nested function items.
fn calls(body: Node) -> Vec<Node> {
    let mut found = Vec::new();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        if n.kind() == "function_item" {
            continue;
        }
        if n.kind() == "call_expression" {
            found.push(n);
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    found.sort_by_key(|n| n.start_byte());
    found
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim_start_matches("r#") == b.trim_start_matches("r#")
}

fn has_semicolon(stmt: Node) -> bool {
    stmt.children(&mut stmt.walk()).any(|c| c.kind() == ";")
}

fn next_statement(stmt: Node) -> Option<Node> {
    std::iter::successors(stmt.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())
}

fn peel_reference(mut n: Node) -> Node {
    while matches!(
        n.kind(),
        "reference_expression" | "parenthesized_expression"
    ) {
        let Some(inner) = n.child_by_field_name("value").or_else(|| n.named_child(0)) else {
            break;
        };
        n = inner;
    }
    n
}

/// The `let` whose value is exactly `expr`.
fn let_of(expr: Node) -> Option<Node> {
    let stmt = expr.parent()?;
    (stmt.kind() == "let_declaration" && stmt.child_by_field_name("value") == Some(expr))
        .then_some(stmt)
}

/// The method call whose receiver is `n`: `(call, name, arguments)`.
fn method_parent<'t>(n: Node<'t>, code: &'t [u8]) -> Option<(Node<'t>, &'t str, Vec<Node<'t>>)> {
    let field = n.parent()?;
    if field.kind() != "field_expression" || field.child_by_field_name("value") != Some(n) {
        return None;
    }
    let mut function = field;
    let mut call = field.parent()?;
    if call.kind() == "generic_function" {
        function = call;
        call = call.parent()?;
    }
    if call.kind() != "call_expression" || call.child_by_field_name("function") != Some(function) {
        return None;
    }
    let name = node_str(field.child_by_field_name("field")?, code)?;
    Some((call, name, named(call.child_by_field_name("arguments")?)))
}

/// One step from a value to the expression that uses it.
fn climb<'t>(n: Node<'t>, code: &'t [u8]) -> Step<'t> {
    let Some(p) = n.parent() else {
        return Step::Stop;
    };
    match p.kind() {
        "parenthesized_expression"
        | "reference_expression"
        | "index_expression"
        | "try_expression"
        | "await_expression"
        | "type_cast_expression"
        | "binary_expression"
        | "unary_expression"
        | "tuple_expression"
        | "array_expression"
        | "else_clause"
        | "field_initializer"
        | "shorthand_field_initializer"
        | "field_initializer_list"
        | "struct_expression"
        | "macro_invocation" => Step::Up(p),
        "token_tree" => {
            match std::iter::successors(Some(p), |x| x.parent()).find(|x| x.kind() != "token_tree")
            {
                Some(m) if m.kind() == "macro_invocation" => Step::Up(m),
                _ => Step::Stop,
            }
        }
        "field_expression" if p.child_by_field_name("value") == Some(n) => {
            match method_parent(n, code) {
                Some((call, name, _)) => Step::Receiver(call, name),
                None => Step::Up(p),
            }
        }
        "arguments" => match p.parent() {
            Some(call) if call.kind() == "call_expression" => Step::Arg(call),
            _ => Step::Stop,
        },
        "let_declaration" if p.child_by_field_name("value") == Some(n) => Step::Bind(p),
        "let_condition" if p.child_by_field_name("value") == Some(n) => Step::Scrutinee(p),
        "let_condition" | "let_chain" => Step::Condition,
        "match_pattern" if p.child_by_field_name("condition") == Some(n) => Step::Condition,
        "if_expression" | "while_expression" => {
            if p.child_by_field_name("condition") == Some(n) {
                Step::Condition
            } else {
                Step::Up(p)
            }
        }
        "match_expression" if p.child_by_field_name("value") == Some(n) => Step::Scrutinee(p),
        "match_arm" if p.child_by_field_name("value") == Some(n) => {
            match p.parent().and_then(|b| b.parent()) {
                Some(m) => Step::Up(m),
                None => Step::Stop,
            }
        }
        "expression_statement" if !has_semicolon(p) => Step::Up(p),
        "block" => {
            let tail = next_statement(n).is_none()
                && n.kind() != "let_declaration"
                && !(n.kind() == "expression_statement" && has_semicolon(n));
            match p.parent().map(|g| g.kind()) {
                _ if !tail => Step::Stop,
                Some("function_item") => Step::Return,
                Some("closure_expression") | None => Step::Stop,
                _ => Step::Up(p),
            }
        }
        "return_expression" => {
            let in_closure = std::iter::successors(Some(p), |x| x.parent())
                .take_while(|x| x.kind() != "function_item")
                .any(|x| x.kind() == "closure_expression");
            if in_closure { Step::Stop } else { Step::Return }
        }
        _ => Step::Stop,
    }
}

fn pattern_names<'t>(stmt: Node<'t>, code: &'t [u8]) -> Vec<&'t str> {
    let Some(pattern) = stmt.child_by_field_name("pattern") else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut stack = vec![pattern];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" {
            if n.parent().and_then(|p| p.child_by_field_name("type")) != Some(n)
                && let Some(name) = node_str(n, code)
            {
                names.push(name);
            }
            continue;
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    names
}

fn binds(pattern: Node, name: &str, code: &[u8]) -> bool {
    let mut stack = vec![pattern];
    while let Some(n) = stack.pop() {
        if matches!(n.kind(), "identifier" | "shorthand_field_identifier") {
            if n.parent().and_then(|p| p.child_by_field_name("type")) != Some(n)
                && node_str(n, code).is_some_and(|s| same_name(s, name))
            {
                return true;
            }
            continue;
        }
        if !matches!(n.kind(), "scoped_identifier" | "generic_type") {
            stack.extend(n.named_children(&mut n.walk()));
        }
    }
    false
}

/// The nearest binding of `name` visible at `at`: a `let` earlier in an
/// enclosing block or a formal of the enclosing function.  A closure,
/// match arm, `if let` or loop pattern that binds the name hides it.
fn binding<'t>(at: Node<'t>, name: &str, code: &[u8]) -> Option<Binding<'t>> {
    let mut cur = at;
    for _ in 0..256 {
        let parent = cur.parent()?;
        match parent.kind() {
            "block" => {
                let mut prev = cur.prev_named_sibling();
                while let Some(stmt) = prev {
                    if stmt.kind() == "let_declaration"
                        && stmt
                            .child_by_field_name("pattern")
                            .is_some_and(|p| binds(p, name, code))
                    {
                        return Some(Binding::Let(stmt));
                    }
                    prev = stmt.prev_named_sibling();
                }
            }
            "function_item" => {
                return params(parent).into_iter().enumerate().find_map(|(i, p)| {
                    p.child_by_field_name("pattern")
                        .is_some_and(|pat| binds(pat, name, code))
                        .then_some(Binding::Param(p, i))
                });
            }
            "closure_expression" => {
                if parent
                    .child_by_field_name("parameters")
                    .is_some_and(|p| binds(p, name, code))
                {
                    return None;
                }
            }
            "match_arm" | "for_expression" => {
                if parent
                    .child_by_field_name("pattern")
                    .is_some_and(|p| binds(p, name, code))
                {
                    return None;
                }
            }
            "if_expression" | "while_expression"
                if parent.child_by_field_name("condition") != Some(cur)
                    && parent
                        .child_by_field_name("condition")
                        .is_some_and(|c| binds_in_condition(c, name, code)) =>
            {
                return None;
            }
            _ => {}
        }
        cur = parent;
    }
    None
}

fn binds_in_condition(condition: Node, name: &str, code: &[u8]) -> bool {
    let mut stack = vec![condition];
    while let Some(n) = stack.pop() {
        if n.kind() == "let_condition" {
            if n.child_by_field_name("pattern")
                .is_some_and(|p| binds(p, name, code))
            {
                return true;
            }
            continue;
        }
        if matches!(
            n.kind(),
            "let_chain" | "binary_expression" | "parenthesized_expression"
        ) {
            stack.extend(n.named_children(&mut n.walk()));
        }
    }
    false
}

/// A formal that holds the inbound request of a server handler.
fn request_formal(f: Node, param: Node, code: &[u8]) -> bool {
    let Some(ty) = param
        .child_by_field_name("type")
        .and_then(|t| node_str(t, code))
    else {
        return false;
    };
    let head = ty
        .trim_start_matches('&')
        .trim_start()
        .trim_start_matches("mut ")
        .split('<')
        .next()
        .unwrap_or_default()
        .trim();
    super::rust_request::is_server_request_type(ty, Some(f))
        || super::rust_request::request_extractor_caps(ty).is_some()
        || (super::rust_request::is_handler_request_type(f, ty)
            || head.rsplit("::").next() == Some("HeaderMap"))
            && super::rust_request::has_handler_shape(f, code)
}

fn split_name(name: &str) -> bool {
    matches!(
        name,
        "split"
            | "splitn"
            | "rsplit"
            | "rsplitn"
            | "split_once"
            | "rsplit_once"
            | "split_terminator"
    )
}

fn decode_name(name: &str) -> bool {
    name.to_ascii_lowercase().contains("decode")
}

/// String and option plumbing on a token value, which checks nothing.
fn harmless_method(name: &str) -> bool {
    split_name(name)
        || matches!(
            name,
            "to_str"
                | "to_string"
                | "to_owned"
                | "as_str"
                | "as_ref"
                | "as_bytes"
                | "as_deref"
                | "trim"
                | "trim_start"
                | "trim_end"
                | "trim_start_matches"
                | "trim_end_matches"
                | "strip_prefix"
                | "strip_suffix"
                | "starts_with"
                | "ends_with"
                | "contains"
                | "len"
                | "is_empty"
                | "unwrap"
                | "unwrap_or"
                | "unwrap_or_default"
                | "unwrap_or_else"
                | "expect"
                | "ok"
                | "ok_or"
                | "ok_or_else"
                | "map"
                | "map_err"
                | "and_then"
                | "cloned"
                | "clone"
                | "into"
                | "get"
                | "headers"
                | "header"
                | "value"
                | "token"
                | "collect"
                | "chars"
                | "bytes"
                | "to_lowercase"
                | "to_ascii_lowercase"
        )
}

/// Request accessors that read a part of the request without checking it.
fn accessor_method(name: &str) -> bool {
    matches!(
        name,
        "header"
            | "headers"
            | "cookie"
            | "cookies"
            | "param"
            | "params"
            | "query"
            | "query_string"
            | "uri"
            | "path"
            | "match_info"
            | "connection_info"
            | "body"
            | "body_str"
            | "token"
    )
}

fn credential_name(name: &str) -> bool {
    words(name).iter().any(|w| {
        matches!(
            w.as_str(),
            "token" | "jwt" | "bearer" | "auth" | "authorization" | "session"
        )
    })
}

/// A header key or constant that names a credential.
fn credential_key(arg: &str) -> bool {
    let text = arg.trim_matches('"');
    text.rsplit("::")
        .next()
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case("authorization"))
        || arg.starts_with('"') && credential_name(text)
}

fn words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.trim_start_matches("r#").chars() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A check that answers `true` for the failing case (`is_expired`,
/// `is_revoked`): its negation guards the passing side.
fn reports_failure(name: &str) -> bool {
    words(name).iter().any(|w| {
        matches!(
            w.as_str(),
            "expired"
                | "expire"
                | "expires"
                | "revoked"
                | "blocked"
                | "banned"
                | "locked"
                | "denied"
                | "forbidden"
                | "invalid"
                | "disabled"
                | "suspended"
        )
    })
}

/// Whether a call named `name` checks a credential or a permission.
fn check_domain(name: &str) -> Option<Domain> {
    // `is` alone does not verify: `is_jwt` and `is_password_strong` test a
    // shape, `is_token_valid` and `is_logged_in` decide.
    const VERIFY: &[&str] = &[
        "verify", "verified", "check", "validate", "valid", "confirm", "compare", "correct",
        "matches",
    ];
    const ASK: &[&str] = &[
        "verify", "check", "validate", "is", "has", "can", "may", "ensure", "require",
    ];
    // A presence or configuration test is not a decision on a credential.
    const STATE: &[&str] = &[
        "present",
        "presence",
        "exists",
        "exist",
        "provided",
        "missing",
        "empty",
        "configured",
        "enabled",
        "supported",
        "set",
        // Password policy and token shape tests.
        "strength",
        "strong",
        "weak",
        "complexity",
        "length",
        "format",
    ];
    const CREDENTIALS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "pw",
        "credential",
        "credentials",
        "creds",
        "signature",
        "sig",
        "hmac",
        "token",
        "jwt",
        "otp",
        "totp",
        "mfa",
        "bcrypt",
        "argon2",
        "scrypt",
        "pbkdf2",
        "login",
        "logged",
        "secret",
    ];
    const ACTIONS: &[&str] = &[
        "view",
        "see",
        "read",
        "list",
        "edit",
        "write",
        "update",
        "modify",
        "change",
        "delete",
        "remove",
        "create",
        "add",
        "manage",
        "administer",
        "access",
        "publish",
        "post",
        "comment",
        "upload",
        "download",
        "invite",
        "approve",
        "moderate",
        "ban",
        "kick",
        "execute",
        "perform",
        "act",
        "share",
        "transfer",
        "assign",
        "impersonate",
        "archive",
        "restore",
        "export",
        "import",
        "configure",
    ];
    const PERMISSIONS: &[&str] = &[
        "permission",
        "permissions",
        "perm",
        "perms",
        "permitted",
        "access",
        "admin",
        "administrator",
        "owner",
        "owns",
        "ownership",
        "role",
        "roles",
        "privilege",
        "privileges",
        "privileged",
        "authorized",
        "authorised",
        "member",
        "membership",
        "superuser",
        "staff",
        "moderator",
        "acl",
        "grant",
        "granted",
        "rights",
    ];
    let words = words(name);
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    if has(STATE) {
        return None;
    }
    if words
        .iter()
        .any(|w| matches!(w.as_str(), "authenticate" | "authenticated"))
        || has(VERIFY) && has(CREDENTIALS)
        || has(&["logged", "signed"]) && has(&["in"])
    {
        return Some(Domain::Authentication);
    }
    // `has_access_token` asks whether a credential is there, not whether
    // the caller may act.
    if has(CREDENTIALS) {
        return None;
    }
    let authorize = words
        .iter()
        .any(|w| matches!(w.as_str(), "authorize" | "authorise"));
    // `can_edit` asks for a permission, `can_cache` and `can_retry` do not.
    let modal = words.len() >= 2
        && matches!(words[0].as_str(), "can" | "may")
        && ACTIONS.contains(&words[1].as_str());
    (authorize || modal || has(ASK) && has(PERMISSIONS)).then_some(Domain::Authorization)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_names_split_into_credential_and_permission_checks() {
        for name in [
            "bcrypt_verify",
            "verify_password",
            "is_authenticated",
            "checkToken",
            "is_logged_in",
            "is_token_valid",
            "is_password_correct",
        ] {
            assert_eq!(check_domain(name), Some(Domain::Authentication), "{name}");
        }
        for name in [
            "check_permission",
            "is_admin",
            "has_role",
            "can_edit",
            "can_view_document",
            "authorize",
        ] {
            assert_eq!(check_domain(name), Some(Domain::Authorization), "{name}");
        }
        for name in [
            "is_valid",
            "check",
            "is_allowed_extension",
            "verify_checksum",
            "is_empty",
            "has_access_token",
            "is_token_present",
            "is_jwt",
            "is_password_strong",
            "check_password_strength",
            "can_cache",
            "can_retry",
        ] {
            assert_eq!(check_domain(name), None, "{name}");
        }
    }
}
