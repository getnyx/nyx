//! Go request credentials compared with ordinary equality.
//!
//! `go.authn.timing_unsafe_compare` reports `==`, `!=`, `strings.Compare`,
//! `bytes.Equal` and `bytes.Compare` between a credential taken from the
//! request and a value the server holds, when the comparison decides an
//! authentication rejection.  These comparisons stop at the first differing
//! byte, so response timing tells an attacker how much of a guess is right;
//! `subtle.ConstantTimeCompare`, `hmac.Equal` and the password hash verify
//! functions are not matched.
//!
//! The incoming side is a request read whose key names a credential (a
//! password, secret, token, API key, signature or session id), read through
//! a `net/http` request, a gin, echo or fiber context, chi `URLParam` or
//! gorilla `mux.Vars`: a header, query, form or path value, a cookie value,
//! the password of `BasicAuth()`, or a credential-named field of a struct
//! the request body is decoded into.  Trimming, decoding and conversions
//! keep the evidence.  Splitting the value or passing the request to a
//! helper loses which part is the credential, so such a value counts only
//! when it is bound to a local whose name names a credential
//! (`username, password := parts[0], parts[1]`).  Names alone are never
//! evidence: the value must come from the request.
//!
//! The expected side must be a value the request does not supply: a local
//! read from storage, a parameter, a field, a package value or a computed
//! digest.  A literal, `nil`, a length, a request read of any key, a value
//! derived from one or a helper's parse of the request credential is not
//! judged, so password confirmation and two copies of one credential in the
//! same request stay silent.
//!
//! The comparison must be part of an `if` condition whose branches reject
//! with 401 or 403: a status constant of `net/http` or fiber, an echo or
//! fiber `Err*` value, or a literal 401 or 403 passed to a call, in the
//! consequence, the alternative, or the statement right after an `if` whose
//! consequence returns.  Packages are resolved through the file's imports,
//! never by the qualifier's spelling.

use crate::evidence::Confidence;
use crate::patterns::crypto_purpose::segments;
use crate::patterns::go_jwt::{Binding, descendants, list_items, node_bindings, unparen};
use crate::patterns::go_secrets::names_credential;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

pub(crate) const RULE_ID: &str = "go.authn.timing_unsafe_compare";

/// The first capture is `@vuln`, the reported comparison.
pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "Request credential is compared with ordinary equality to decide an authentication rejection; use subtle.ConstantTimeCompare",
    query: r#"
(binary_expression operator: ["==" "!="]) @vuln
((call_expression function: (selector_expression field: (field_identifier) @f)) @vuln
  (#match? @f "^(Compare|Equal)$"))
"#,
    severity: Severity::Medium,
    tier: PatternTier::B,
    category: PatternCategory::Crypto,
    confidence: Confidence::Medium,
};

/// Size limit of a function whose comparisons are judged.
const MAX_SCOPE_BYTES: usize = 64 * 1024;

/// How many bindings, calls and selectors one value is followed through.
const MAX_DEPTH: u8 = 16;

/// Values followed per comparison; past it a value counts as request data
/// that is no credential, which silences the comparison.
const BUDGET: u32 = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pkg {
    Http,
    Gin,
    Echo,
    Fiber,
    Chi,
    Mux,
    Strings,
    Bytes,
    Json,
    Xml,
    Yaml,
    Base64,
    Hex,
    Url,
    Io,
}

/// `path` without a `/vN` major version suffix equals `module`.
fn versioned(path: &str, module: &str) -> bool {
    path.strip_prefix(module).is_some_and(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix("/v")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn pkg_for_path(path: &str) -> Option<Pkg> {
    Some(match path {
        "net/http" => Pkg::Http,
        "github.com/gin-gonic/gin" => Pkg::Gin,
        "github.com/gorilla/mux" => Pkg::Mux,
        "strings" => Pkg::Strings,
        "bytes" => Pkg::Bytes,
        "encoding/json" => Pkg::Json,
        "encoding/xml" => Pkg::Xml,
        "gopkg.in/yaml.v2" | "gopkg.in/yaml.v3" | "sigs.k8s.io/yaml" => Pkg::Yaml,
        "encoding/base64" => Pkg::Base64,
        "encoding/hex" => Pkg::Hex,
        "net/url" => Pkg::Url,
        "io" | "io/ioutil" => Pkg::Io,
        _ if versioned(path, "github.com/labstack/echo") => Pkg::Echo,
        _ if versioned(path, "github.com/gofiber/fiber") => Pkg::Fiber,
        _ if versioned(path, "github.com/go-chi/chi") => Pkg::Chi,
        _ => return None,
    })
}

/// What a request object is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    /// `*http.Request`.
    Http,
    /// `*gin.Context`.
    Gin,
    /// `echo.Context`.
    Echo,
    /// `*fiber.Ctx` or the fiber v3 `fiber.Ctx` interface.
    Fiber,
}

/// Where a request-supplied value came from.  A value the request does not
/// supply has no origin.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    /// Request data that is not a credential: another key, a username, the
    /// request body or header map.
    Plain,
    /// Request data in which the credential's place is not known: a part of
    /// a split credential, a helper's result over the request.
    Unkeyed,
    /// A request credential, by its key or its place.
    Credential,
}

impl Origin {
    /// A part or a transformation of the value.
    fn part(self) -> Self {
        match self {
            Origin::Credential => Origin::Unkeyed,
            other => other,
        }
    }
}

/// A key or local name that names a credential.  A bare `key`, `id`,
/// `code` or `hash` is a lookup key or a digest, not a credential, and an
/// anti-forgery token (`csrf_token`) proves no identity.
fn credential_name(name: &str) -> bool {
    let segs = segments(name);
    if segs.iter().any(|s| s == "csrf" || s == "xsrf") {
        return false;
    }
    if names_credential(&segs) {
        return true;
    }
    match segs.as_slice() {
        [.., last] if last == "signature" || last == "hmac" => true,
        [.., session, last] if session == "session" => {
            matches!(last.as_str(), "id" | "key" | "token")
        }
        [one] => matches!(one.as_str(), "sessionid" | "sessionkey" | "sessiontoken"),
        _ => false,
    }
}

/// The comparisons of one Go file that compare a request credential with
/// ordinary equality to decide a rejection.  Built once per file, on the
/// first match of [`PATTERN`].
#[derive(Default)]
pub(crate) struct GoCredentialIndex {
    reported: BTreeSet<(usize, usize)>,
}

impl GoCredentialIndex {
    pub(crate) fn build(root: Node<'_>, code: &[u8]) -> Self {
        let mut index = GoCredentialIndex::default();
        let imports: Vec<(String, Pkg)> = crate::cfg::go_imports(root, code)
            .into_iter()
            .filter_map(|i| Some((i.name, pkg_for_path(&i.path)?)))
            .collect();
        if !imports
            .iter()
            .any(|(_, p)| matches!(p, Pkg::Http | Pkg::Gin | Pkg::Echo | Pkg::Fiber))
        {
            return index;
        }
        let consts = package_strings(root, code);
        let mut cursor = root.walk();
        for function in root.named_children(&mut cursor) {
            if !matches!(
                function.kind(),
                "function_declaration" | "method_declaration"
            ) || function.end_byte() - function.start_byte() > MAX_SCOPE_BYTES
            {
                continue;
            }
            let (scope, candidates) = Scope::collect(function, code, &imports, &consts);
            if !scope.has_request_param() {
                continue;
            }
            for cmp in candidates {
                if scope.reports(cmp) {
                    index.reported.insert((cmp.start_byte(), cmp.end_byte()));
                }
            }
        }
        index
    }

    pub(crate) fn reports(&self, vuln: Node<'_>) -> bool {
        self.reported
            .contains(&(vuln.start_byte(), vuln.end_byte()))
    }
}

/// The content of a Go string literal without escapes.
fn string_literal<'t>(n: Node<'t>, code: &'t [u8]) -> Option<&'t str> {
    let text = n.utf8_text(code).ok()?;
    match n.kind() {
        "interpreted_string_literal" if !text.contains('\\') => {
            text.strip_prefix('"')?.strip_suffix('"')
        }
        "raw_string_literal" => text.strip_prefix('`')?.strip_suffix('`'),
        _ => None,
    }
}

/// Package-level constants bound to a string literal (`const apiKeyHeader
/// = "X-API-Key"`).  Variables are left out: `init` may assign them.
fn package_strings<'t>(root: Node<'t>, code: &'t [u8]) -> BTreeMap<&'t str, Option<&'t str>> {
    let mut out: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    let mut cursor = root.walk();
    for decl in root.named_children(&mut cursor) {
        if decl.kind() != "const_declaration" {
            continue;
        }
        for spec in descendants(decl).filter(|n| n.kind() == "const_spec") {
            node_bindings(spec, code, |name, binding| {
                let value = match binding {
                    Binding::Value(v) => string_literal(unparen(v), code),
                    _ => None,
                };
                out.entry(name).and_modify(|v| *v = None).or_insert(value);
            });
        }
    }
    out
}

/// The locals of one top-level function, closures included.
struct Scope<'a, 't> {
    code: &'t [u8],
    imports: &'a [(String, Pkg)],
    consts: &'a BTreeMap<&'t str, Option<&'t str>>,
    bindings: BTreeMap<&'t str, SmallVec<[Binding<'t>; 2]>>,
    address_taken: BTreeSet<&'t str>,
    /// Calls that receive the local, or its address, as an argument.
    passed: BTreeMap<&'t str, SmallVec<[Node<'t>; 2]>>,
    /// Values written into a place that is not a plain local, by its path
    /// (`form.Secret`, `s.m` for `s.m[k]`, `ch` for `ch <- v`), and the
    /// values a compound assignment, a range, a receive or a type switch
    /// gives a local.
    stores: BTreeMap<String, SmallVec<[Node<'t>; 2]>>,
    /// Locals used as the operand of a selector, index or slice, which a
    /// method or a slice copy can write.
    reached: BTreeSet<&'t str>,
    budget: std::cell::Cell<u32>,
}

/// The place `e` names: a local and a field chain, an indexed or
/// dereferenced place by its container.
fn place(e: Node<'_>, code: &[u8]) -> Option<String> {
    let mut fields: SmallVec<[&str; 4]> = SmallVec::new();
    let mut e = unparen(e);
    loop {
        e = match e.kind() {
            "identifier" => break,
            "selector_expression" => {
                let (operand, field) = selector(e)?;
                fields.push(field.utf8_text(code).ok()?);
                operand
            }
            "index_expression" => e.child_by_field_name("operand")?,
            "unary_expression"
                if e.child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "*") =>
            {
                e.child_by_field_name("operand")?
            }
            _ => return None,
        };
        e = unparen(e);
    }
    let mut out = e.utf8_text(code).ok()?.to_owned();
    for field in fields.iter().rev() {
        out.push('.');
        out.push_str(field);
    }
    Some(out)
}

impl<'a, 't> Scope<'a, 't> {
    /// The scope of `function` and its candidate comparisons, in one walk.
    fn collect(
        function: Node<'t>,
        code: &'t [u8],
        imports: &'a [(String, Pkg)],
        consts: &'a BTreeMap<&'t str, Option<&'t str>>,
    ) -> (Self, Vec<Node<'t>>) {
        let mut scope = Scope {
            code,
            imports,
            consts,
            bindings: BTreeMap::new(),
            address_taken: BTreeSet::new(),
            passed: BTreeMap::new(),
            stores: BTreeMap::new(),
            reached: BTreeSet::new(),
            budget: std::cell::Cell::new(0),
        };
        let mut candidates = Vec::new();
        for n in descendants(function) {
            node_bindings(n, code, |name, binding| {
                scope.bindings.entry(name).or_default().push(binding);
            });
            scope.record_stores(n);
            match n.kind() {
                "binary_expression" => {
                    if n.child_by_field_name("operator")
                        .is_some_and(|op| matches!(scope.text(op), "==" | "!="))
                    {
                        candidates.push(n);
                    }
                }
                "call_expression" => {
                    if n.child_by_field_name("function").is_some_and(|f| {
                        f.kind() == "selector_expression"
                            && f.child_by_field_name("field")
                                .is_some_and(|m| matches!(scope.text(m), "Compare" | "Equal"))
                    }) {
                        candidates.push(n);
                    }
                }
                "identifier" => {
                    if n.parent().is_some_and(|p| {
                        matches!(
                            p.kind(),
                            "selector_expression" | "index_expression" | "slice_expression"
                        ) && p.child_by_field_name("operand").map(|o| o.id()) == Some(n.id())
                    }) {
                        scope.reached.insert(scope.text(n));
                    }
                    let mut arg = n;
                    if let Some(p) = n.parent().filter(|p| is_address_of(*p)) {
                        scope.address_taken.insert(scope.text(n));
                        arg = p;
                    }
                    if let Some(call) = arg
                        .parent()
                        .filter(|l| l.kind() == "argument_list")
                        .and_then(|l| l.parent())
                    {
                        scope.passed.entry(scope.text(n)).or_default().push(call);
                    }
                }
                _ => {}
            }
        }
        (scope, candidates)
    }

    fn text(&self, n: Node<'t>) -> &'t str {
        n.utf8_text(self.code).unwrap_or("")
    }

    fn store(&mut self, target: Node<'t>, value: Node<'t>) {
        if let Some(place) = place(target, self.code).filter(|p| p != "_") {
            self.stores.entry(place).or_default().push(value);
        }
    }

    /// The writes `n` makes that are not a plain local binding: a field,
    /// element or pointee assignment, a compound assignment, a channel
    /// send, and the locals a range, a receive or a type switch fills.
    fn record_stores(&mut self, n: Node<'t>) {
        match n.kind() {
            "assignment_statement" => {
                let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return;
                };
                let compound = n
                    .child_by_field_name("operator")
                    .is_some_and(|op| self.text(op) != "=");
                let targets = list_items(left);
                let values = list_items(right);
                for (i, t) in targets.iter().enumerate() {
                    if unparen(*t).kind() == "identifier" && !compound {
                        continue;
                    }
                    let value = match values.as_slice() {
                        _ if values.len() == targets.len() => values[i],
                        [one] => *one,
                        _ => continue,
                    };
                    self.store(*t, value);
                }
            }
            "send_statement" => {
                if let (Some(channel), Some(value)) = (
                    n.child_by_field_name("channel"),
                    n.child_by_field_name("value"),
                ) {
                    self.store(channel, value);
                }
            }
            "range_clause" | "receive_statement" => {
                if let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    for t in list_items(left) {
                        self.store(t, right);
                    }
                }
            }
            "type_switch_statement" => {
                if let Some(value) = n.child_by_field_name("value") {
                    let mut w = n.walk();
                    let aliases: SmallVec<[Node<'t>; 2]> = n
                        .children_by_field_name("alias", &mut w)
                        .flat_map(list_items)
                        .collect();
                    for t in aliases {
                        self.store(t, value);
                    }
                }
            }
            _ => {}
        }
    }

    /// The values stored into `place`: into the place itself, into a
    /// container it lies in and, with `fields`, into a field inside it.
    fn stored(&self, place: &str, fields: bool) -> SmallVec<[Node<'t>; 4]> {
        let mut out: SmallVec<[Node<'t>; 4]> = SmallVec::new();
        if let Some(values) = self.stores.get(place) {
            out.extend(values.iter().copied());
        }
        for (i, _) in place.match_indices('.') {
            if let Some(values) = self.stores.get(&place[..i]) {
                out.extend(values.iter().copied());
            }
        }
        if fields {
            let prefix = format!("{place}.");
            for (_, values) in self
                .stores
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                out.extend(values.iter().copied());
            }
        }
        out
    }

    /// `base` joined with the values stored into the place: a place that
    /// holds request data anywhere is request data.
    fn with_stores(
        &self,
        base: Option<Origin>,
        stored: SmallVec<[Node<'t>; 4]>,
        depth: u8,
    ) -> Option<Origin> {
        if stored.iter().any(|v| self.origin(*v, depth).is_some()) {
            return Some(base.unwrap_or(Origin::Plain).max(Origin::Plain));
        }
        base
    }

    /// A local declared without a value that nothing can write: it holds
    /// the zero value.  Passing it by value writes nothing.
    fn zero_value(&self, name: &str) -> bool {
        matches!(
            self.bindings.get(name).map(|b| b.as_slice()),
            Some([Binding::Declared(_)])
        ) && !self.address_taken.contains(name)
            && !self.reached.contains(name)
            && self.stored(name, true).is_empty()
    }

    /// A function literal, or a local bound to one.
    fn local_function(&self, callee: Node<'t>) -> bool {
        let callee = unparen(callee);
        callee.kind() == "func_literal"
            || callee.kind() == "identifier"
                && self.bindings.get(self.text(callee)).is_some_and(|bs| {
                    bs.iter().any(
                        |b| matches!(b, Binding::Value(v) if unparen(*v).kind() == "func_literal"),
                    )
                })
    }

    fn has_request_param(&self) -> bool {
        self.bindings.values().flatten().any(|b| match b {
            Binding::Param(t) => self.request_type(*t).is_some(),
            _ => false,
        })
    }

    /// The package an identifier names, when no local shadows it.
    fn package(&self, n: Node<'t>) -> Option<Pkg> {
        if !matches!(n.kind(), "identifier" | "package_identifier") {
            return None;
        }
        let name = self.text(n);
        if self.bindings.contains_key(name) {
            return None;
        }
        self.imports
            .iter()
            .find(|(local, _)| local == name)
            .map(|(_, p)| *p)
    }

    /// `pkg.Name` as a selector or a qualified type.
    fn qualified(&self, n: Node<'t>) -> Option<(Pkg, &'t str)> {
        let (pkg, name) = match n.kind() {
            "qualified_type" => (
                n.child_by_field_name("package")?,
                n.child_by_field_name("name")?,
            ),
            "selector_expression" => (
                n.child_by_field_name("operand")?,
                n.child_by_field_name("field")?,
            ),
            _ => return None,
        };
        Some((self.package(unparen(pkg))?, self.text(name)))
    }

    fn request_type(&self, t: Node<'t>) -> Option<Request> {
        if t.kind() == "pointer_type" {
            return match self.qualified(t.named_child(0)?)? {
                (Pkg::Http, "Request") => Some(Request::Http),
                (Pkg::Gin, "Context") => Some(Request::Gin),
                (Pkg::Fiber, "Ctx") => Some(Request::Fiber),
                _ => None,
            };
        }
        match self.qualified(t)? {
            (Pkg::Echo, "Context") => Some(Request::Echo),
            (Pkg::Fiber, "Ctx") => Some(Request::Fiber),
            _ => None,
        }
    }

    /// The one binding of a local nothing writes through its address.
    fn sole(&self, name: &str) -> Option<Binding<'t>> {
        match self.bindings.get(name)?.as_slice() {
            [one] if !self.address_taken.contains(name) => Some(*one),
            _ => None,
        }
    }

    /// What request object `e` is: a request formal, gin's `c.Request`,
    /// echo's `c.Request()`, or a local bound once to one of those.
    fn request_object(&self, e: Node<'t>, depth: u8) -> Option<Request> {
        let e = unparen(e);
        if depth == 0 {
            return None;
        }
        match e.kind() {
            "identifier" => match self.sole(self.text(e))? {
                Binding::Param(t) => self.request_type(t),
                Binding::Value(v) => self.request_object(v, depth - 1),
                _ => None,
            },
            "selector_expression" => {
                let (operand, field) = selector(e)?;
                (self.text(field) == "Request"
                    && self.request_object(operand, depth - 1) == Some(Request::Gin))
                .then_some(Request::Http)
            }
            "call_expression" => {
                let (operand, method, args) = method_call(e)?;
                (self.text(method) == "Request"
                    && args.is_empty()
                    && self.request_object(operand, depth - 1) == Some(Request::Echo))
                .then_some(Request::Http)
            }
            _ => None,
        }
    }

    /// A request object, or a field chain of one (`r.Header`, `r.Body`).
    fn request_part(&self, e: Node<'t>) -> bool {
        let e = unparen(e);
        if self.request_object(e, MAX_DEPTH).is_some() {
            return true;
        }
        e.kind() == "selector_expression"
            && selector(e).is_some_and(|(operand, _)| self.request_part(operand))
    }

    /// The text of a string literal or of a package-level string constant.
    fn key(&self, e: Node<'t>) -> Option<&'t str> {
        let e = unparen(e);
        if e.kind() == "identifier" && !self.bindings.contains_key(self.text(e)) {
            return *self.consts.get(self.text(e))?;
        }
        string_literal(e, self.code)
    }

    fn keyed(&self, key: Option<Node<'t>>) -> Origin {
        match key.and_then(|k| self.key(k)) {
            Some(k) if credential_name(k) => Origin::Credential,
            _ => Origin::Plain,
        }
    }

    /// A request read that returns its value directly, judged by its key.
    fn direct_read(&self, call: Node<'t>) -> Option<Origin> {
        let callee = unparen(call.child_by_field_name("function")?);
        let args = arguments(call);
        if let Some((Pkg::Chi, "URLParam")) = self.qualified(callee) {
            return (args.len() == 2
                && self.request_object(args[0], MAX_DEPTH) == Some(Request::Http))
            .then(|| self.keyed(args.get(1).copied()));
        }
        let (operand, method, _) = method_call(call)?;
        let method = self.text(method);
        let key = args.first().copied();
        if let Some(request) = self.request_object(operand, MAX_DEPTH) {
            let keyed = match request {
                Request::Http => matches!(method, "FormValue" | "PostFormValue"),
                Request::Gin => matches!(
                    method,
                    "GetHeader"
                        | "Query"
                        | "DefaultQuery"
                        | "PostForm"
                        | "DefaultPostForm"
                        | "Param"
                ),
                Request::Echo => matches!(method, "QueryParam" | "FormValue" | "Param"),
                Request::Fiber => {
                    matches!(method, "Get" | "Query" | "FormValue" | "Params" | "Cookies")
                }
            };
            return Some(if keyed {
                self.keyed(key)
            } else {
                Origin::Plain
            });
        }
        // `r.Header.Get(k)`, `r.Form.Get(k)`, `r.URL.Query().Get(k)`.
        if method == "Get" {
            let holder = unparen(operand);
            let map = match holder.kind() {
                "selector_expression" => selector(holder).filter(|(o, f)| {
                    matches!(self.text(*f), "Header" | "Form" | "PostForm")
                        && self.request_object(*o, MAX_DEPTH) == Some(Request::Http)
                }),
                "call_expression" => method_call(holder).and_then(|(o, m, a)| {
                    let url = unparen(o);
                    (self.text(m) == "Query"
                        && a.is_empty()
                        && url.kind() == "selector_expression")
                        .then_some(())?;
                    selector(url).filter(|(r, f)| {
                        self.text(*f) == "URL"
                            && self.request_object(*r, MAX_DEPTH) == Some(Request::Http)
                    })
                }),
                _ => None,
            };
            if map.is_some() {
                return Some(self.keyed(key));
            }
        }
        None
    }

    /// Where `e` came from, if the request supplies it.
    fn origin(&self, e: Node<'t>, depth: u8) -> Option<Origin> {
        let e = unparen(e);
        if depth == 0 || self.budget.get() == 0 {
            // Unknown: request data for the expected side, no credential
            // for the incoming side.
            return Some(Origin::Plain);
        }
        self.budget.set(self.budget.get() - 1);
        let depth = depth - 1;
        let own = self.own_origin(e, depth);
        match e.kind() {
            "identifier" => self.with_stores(own, self.stored(self.text(e), false), depth),
            "selector_expression" => match place(e, self.code) {
                Some(place) => self.with_stores(own, self.stored(&place, true), depth),
                None => own,
            },
            _ => own,
        }
    }

    /// [`Self::origin`] of `e` itself, before the stores into its place.
    fn own_origin(&self, e: Node<'t>, depth: u8) -> Option<Origin> {
        match e.kind() {
            "identifier" => {
                let name = self.text(e);
                if self.request_object(e, MAX_DEPTH).is_some() || self.decoded(name, depth) {
                    return Some(Origin::Plain);
                }
                let bindings = self.bindings.get(name)?;
                if let Some(one) = self.sole(name) {
                    let origin = self.binding_origin(one, depth)?;
                    return Some(if origin == Origin::Unkeyed && credential_name(name) {
                        Origin::Credential
                    } else {
                        origin
                    });
                }
                // A local assigned more than once (`token = r.URL.Query().Get(..)`
                // when the header is empty) holds a credential only when
                // every assignment stores one; `var token string` holds "".
                let origins: SmallVec<[Option<Origin>; 2]> = bindings
                    .iter()
                    .filter(|b| !matches!(b, Binding::Declared(_)))
                    .map(|b| self.binding_origin(*b, depth))
                    .collect();
                if !self.address_taken.contains(name)
                    && !origins.is_empty()
                    && origins.iter().all(|o| *o == Some(Origin::Credential))
                {
                    return Some(Origin::Credential);
                }
                origins.iter().any(Option::is_some).then_some(Origin::Plain)
            }
            "type_conversion_expression" | "type_assertion_expression" => {
                self.origin(e.child_by_field_name("operand")?, depth)
            }
            "call_expression" => self.call_origin(e, depth),
            "selector_expression" => {
                let (operand, field) = selector(e)?;
                if let Some(root) = selector_root(operand)
                    && root.kind() == "identifier"
                    && self.decoded(self.text(root), depth)
                {
                    return Some(if credential_name(self.text(field)) {
                        Origin::Credential
                    } else {
                        Origin::Plain
                    });
                }
                if self.text(field) == "Value"
                    && let Some(key) = self.cookie_key(operand)
                {
                    return Some(self.keyed(key));
                }
                if self.request_object(operand, MAX_DEPTH).is_some() {
                    return Some(Origin::Plain);
                }
                self.origin(operand, depth).map(Origin::part)
            }
            "index_expression" => {
                let operand = unparen(e.child_by_field_name("operand")?);
                if operand.kind() == "call_expression"
                    && let Some((Pkg::Mux, "Vars")) = operand
                        .child_by_field_name("function")
                        .and_then(|f| self.qualified(unparen(f)))
                    && arguments(operand)
                        .first()
                        .is_some_and(|r| self.request_object(*r, MAX_DEPTH) == Some(Request::Http))
                {
                    return Some(self.keyed(e.child_by_field_name("index")));
                }
                self.origin(operand, depth).map(Origin::part)
            }
            // `auth[len("Bearer "):]` drops a scheme prefix.
            "slice_expression" => self.origin(e.child_by_field_name("operand")?, depth),
            // `*p`, `<-ch`, `&v`.
            "unary_expression" => self.origin(e.child_by_field_name("operand")?, depth),
            // A struct, slice or map literal holds request data when one of
            // its elements does.
            "composite_literal" => {
                let mut elements: SmallVec<[Node<'t>; 8]> = SmallVec::new();
                let mut pending: SmallVec<[Node<'t>; 4]> = SmallVec::new();
                pending.extend(e.child_by_field_name("body"));
                while let Some(body) = pending.pop() {
                    let mut cursor = body.walk();
                    for element in body.named_children(&mut cursor) {
                        let value = if element.kind() == "keyed_element" {
                            element.child_by_field_name("value")
                        } else {
                            Some(element)
                        };
                        match value.and_then(|v| v.named_child(0)) {
                            Some(v) if v.kind() == "literal_value" => pending.push(v),
                            Some(v) => elements.push(v),
                            None => {}
                        }
                    }
                }
                elements
                    .iter()
                    .filter_map(|v| self.origin(*v, depth))
                    .max()
                    .map(Origin::part)
            }
            "binary_expression" => {
                let left = self.origin(e.child_by_field_name("left")?, depth);
                let right = self.origin(e.child_by_field_name("right")?, depth);
                left.max(right).map(Origin::part)
            }
            _ => None,
        }
    }

    fn binding_origin(&self, binding: Binding<'t>, depth: u8) -> Option<Origin> {
        match binding {
            Binding::Value(v) => self.origin(v, depth),
            Binding::Result(call, i) if unparen(call).kind() == "call_expression" => {
                self.result_origin(unparen(call), i, depth)
            }
            // `v, ok := x.(T)` and `v, ok := m[k]`.
            Binding::Result(value, 0) => self.origin(value, depth),
            _ => None,
        }
    }

    /// The key of `r.Cookie(k)` or echo `c.Cookie(k)` when `holder` is a
    /// local bound once to its cookie.
    fn cookie_key(&self, holder: Node<'t>) -> Option<Option<Node<'t>>> {
        let holder = unparen(holder);
        if holder.kind() != "identifier" {
            return None;
        }
        let Binding::Result(call, 0) = self.sole(self.text(holder))? else {
            return None;
        };
        let (operand, method, args) = method_call(unparen(call))?;
        (self.text(method) == "Cookie"
            && matches!(
                self.request_object(operand, MAX_DEPTH),
                Some(Request::Http | Request::Echo)
            ))
        .then(|| args.first().copied())
    }

    /// Strings and bytes functions that return their argument trimmed or
    /// case-folded.
    fn keeps_value(pkg: Pkg, name: &str) -> bool {
        matches!(pkg, Pkg::Strings | Pkg::Bytes)
            && matches!(
                name,
                "TrimPrefix"
                    | "TrimSuffix"
                    | "TrimSpace"
                    | "Trim"
                    | "TrimLeft"
                    | "TrimRight"
                    | "ToLower"
                    | "ToUpper"
            )
            || matches!(pkg, Pkg::Hex | Pkg::Url)
                && matches!(name, "EncodeToString" | "QueryEscape" | "PathEscape")
    }

    fn call_origin(&self, call: Node<'t>, depth: u8) -> Option<Origin> {
        let callee = unparen(call.child_by_field_name("function")?);
        let args = arguments(call);
        // `string(x)` and `[]byte(x)`.
        if (callee.kind() == "identifier"
            && self.text(callee) == "string"
            && !self.bindings.contains_key("string")
            || matches!(callee.kind(), "slice_type" | "parenthesized_type"))
            && args.len() == 1
        {
            return self.origin(args[0], depth);
        }
        if let Some(origin) = self.direct_read(call) {
            return Some(origin);
        }
        if let Some((pkg, name)) = self.qualified(callee) {
            if Self::keeps_value(pkg, name) {
                return self.origin(*args.first()?, depth);
            }
            if matches!(
                pkg,
                Pkg::Strings | Pkg::Bytes | Pkg::Hex | Pkg::Url | Pkg::Base64
            ) {
                return args
                    .iter()
                    .filter_map(|a| self.origin(*a, depth))
                    .max()
                    .map(Origin::part);
            }
        }
        // `base64.StdEncoding.EncodeToString(x)`.
        if let Some((operand, method, _)) = method_call(call)
            && self.text(method) == "EncodeToString"
            && matches!(self.qualified(unparen(operand)), Some((Pkg::Base64, _)))
        {
            return self.origin(*args.first()?, depth);
        }
        self.helper_origin(call, depth)
    }

    /// A call the rule does not model returns request data when it is given
    /// the request, its header map or a request credential: it parses them.
    /// Given only other request data it looks something up or computes a
    /// digest, and the result is the server's.
    fn helper_origin(&self, call: Node<'t>, depth: u8) -> Option<Origin> {
        let callee = unparen(call.child_by_field_name("function")?);
        let receiver = (callee.kind() == "selector_expression")
            .then(|| selector(callee).map(|(o, _)| o))
            .flatten()
            .filter(|o| {
                self.qualified(unparen(*o)).is_none() && self.package(unparen(*o)).is_none()
            });
        if receiver
            .into_iter()
            .chain(arguments(call))
            .any(|a| self.request_part(a) || self.origin(a, depth) >= Some(Origin::Unkeyed))
        {
            return Some(Origin::Unkeyed);
        }
        // A closure of this function can read the request itself.
        self.local_function(callee).then_some(Origin::Plain)
    }

    fn result_origin(&self, call: Node<'t>, i: usize, depth: u8) -> Option<Origin> {
        let callee = unparen(call.child_by_field_name("function")?);
        let args = arguments(call);
        if let Some((operand, method, _)) = method_call(call)
            && let Some(request) = self.request_object(operand, MAX_DEPTH)
        {
            let method = self.text(method);
            return Some(match (request, method, i) {
                (Request::Http, "BasicAuth", 1) => Origin::Credential,
                (Request::Gin, "GetQuery" | "GetPostForm" | "Cookie", 0) => {
                    self.keyed(args.first().copied())
                }
                _ => Origin::Plain,
            });
        }
        if let Some((pkg, name)) = self.qualified(callee) {
            return match (pkg, name, i) {
                (Pkg::Strings, "Cut", 0 | 1) => {
                    self.origin(*args.first()?, depth).map(Origin::part)
                }
                (Pkg::Hex, "DecodeString", 0)
                | (Pkg::Url, "QueryUnescape" | "PathUnescape", 0)
                | (Pkg::Io, "ReadAll", 0) => self.origin(*args.first()?, depth),
                (Pkg::Strings | Pkg::Bytes | Pkg::Hex | Pkg::Url | Pkg::Io, _, _) => args
                    .iter()
                    .filter_map(|a| self.origin(*a, depth))
                    .max()
                    .map(Origin::part),
                _ => self.helper_origin(call, depth),
            };
        }
        // `base64.StdEncoding.DecodeString(x)`.
        if let Some((operand, method, _)) = method_call(call)
            && self.text(method) == "DecodeString"
            && matches!(self.qualified(unparen(operand)), Some((Pkg::Base64, _)))
        {
            return if i == 0 {
                self.origin(*args.first()?, depth)
            } else {
                None
            };
        }
        self.helper_origin(call, depth)
    }

    /// Whether the local `name` is filled from the request body: its
    /// address (or the pointer it holds) goes to a JSON, XML or YAML decode
    /// of request data, to a binding method of a request context, or to a
    /// helper that also receives the request.
    fn decoded(&self, name: &str, depth: u8) -> bool {
        let Some(calls) = self.passed.get(name) else {
            return false;
        };
        let pointer = self.bindings.get(name).is_some_and(|bs| {
            bs.iter().any(|b| match b {
                Binding::Value(v) => {
                    let v = unparen(*v);
                    is_address_of(v)
                        || v.kind() == "call_expression"
                            && v.child_by_field_name("function")
                                .is_some_and(|f| self.text(f) == "new")
                }
                _ => false,
            })
        });
        calls.iter().any(|call| {
            let args = arguments(*call);
            let target = |a: &Node<'t>| {
                let a = unparen(*a);
                let inner = if is_address_of(a) {
                    a.child_by_field_name("operand").map(unparen)
                } else if pointer {
                    Some(a)
                } else {
                    None
                };
                inner.is_some_and(|i| i.kind() == "identifier" && self.text(i) == name)
            };
            if !args.iter().any(target) {
                return false;
            }
            let others = || args.iter().filter(|a| !target(a));
            let callee = call.child_by_field_name("function").map(unparen);
            if let Some((Pkg::Json | Pkg::Xml | Pkg::Yaml, "Unmarshal")) =
                callee.and_then(|c| self.qualified(c))
            {
                return others().any(|a| self.origin(*a, depth).is_some());
            }
            if let Some((operand, method, _)) = method_call(*call) {
                if self.request_object(operand, MAX_DEPTH).is_some() {
                    return true;
                }
                if self.text(method) == "Decode" && self.decoder_of_request(operand, depth) {
                    return true;
                }
            }
            others()
                .any(|a| self.request_part(*a) || self.origin(*a, depth) >= Some(Origin::Unkeyed))
        })
    }

    /// `json.NewDecoder(x)` or `xml.NewDecoder(x)` over request data, or a
    /// local bound once to one.
    fn decoder_of_request(&self, e: Node<'t>, depth: u8) -> bool {
        let e = unparen(e);
        match e.kind() {
            "identifier" => match self.sole(self.text(e)) {
                Some(Binding::Value(v)) if depth > 0 => self.decoder_of_request(v, depth - 1),
                _ => false,
            },
            "call_expression" => {
                matches!(
                    e.child_by_field_name("function")
                        .and_then(|f| self.qualified(unparen(f))),
                    Some((Pkg::Json | Pkg::Xml, "NewDecoder"))
                ) && arguments(e)
                    .first()
                    .is_some_and(|a| self.origin(*a, depth).is_some())
            }
            _ => false,
        }
    }

    /// A value the server holds: not a literal, `nil`, a length or request
    /// data.
    fn expected(&self, e: Node<'t>) -> bool {
        let mut e = unparen(e);
        while let Some(inner) = self.conversion_operand(e) {
            e = unparen(inner);
        }
        match e.kind() {
            "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            | "imaginary_literal"
            | "rune_literal"
            | "nil"
            | "true"
            | "false"
            | "iota" => return false,
            "call_expression"
                if e.child_by_field_name("function")
                    .is_some_and(|f| matches!(self.text(f), "len" | "cap")) =>
            {
                return false;
            }
            "identifier" if self.zero_value(self.text(e)) => return false,
            _ => {}
        }
        self.traced(e).is_none()
    }

    /// [`Self::origin`] of one compared value, with a fresh budget.
    fn traced(&self, e: Node<'t>) -> Option<Origin> {
        self.budget.set(BUDGET);
        self.origin(e, MAX_DEPTH)
    }

    fn conversion_operand(&self, e: Node<'t>) -> Option<Node<'t>> {
        match e.kind() {
            "type_conversion_expression" => e.child_by_field_name("operand"),
            "call_expression" => {
                let callee = unparen(e.child_by_field_name("function")?);
                let args = arguments(e);
                ((callee.kind() == "identifier" && self.text(callee) == "string"
                    || matches!(callee.kind(), "slice_type" | "parenthesized_type"))
                    && args.len() == 1)
                    .then(|| args[0])
            }
            _ => None,
        }
    }

    /// The two compared values of a candidate.
    fn operands(&self, cmp: Node<'t>) -> Option<[Node<'t>; 2]> {
        if cmp.kind() == "binary_expression" {
            return Some([
                cmp.child_by_field_name("left")?,
                cmp.child_by_field_name("right")?,
            ]);
        }
        let callee = unparen(cmp.child_by_field_name("function")?);
        match self.qualified(callee)? {
            (Pkg::Strings, "Compare") | (Pkg::Bytes, "Equal" | "Compare") => {}
            _ => return None,
        }
        match arguments(cmp).as_slice() {
            [a, b] => Some([*a, *b]),
            _ => None,
        }
    }

    fn reports(&self, cmp: Node<'t>) -> bool {
        let Some([left, right]) = self.operands(cmp) else {
            return false;
        };
        if !self.decides_rejection(cmp) {
            return false;
        }
        let credential = |e| self.traced(e) == Some(Origin::Credential);
        (credential(left) && self.expected(right)) || (credential(right) && self.expected(left))
    }

    /// The comparison is a term of an `if` condition one of whose outcomes
    /// rejects the request.
    fn decides_rejection(&self, cmp: Node<'t>) -> bool {
        let mut n = cmp;
        let branch = loop {
            let Some(p) = n.parent() else {
                return false;
            };
            match p.kind() {
                "parenthesized_expression" => {}
                "unary_expression"
                    if p.child_by_field_name("operator")
                        .is_some_and(|op| self.text(op) == "!") => {}
                "binary_expression"
                    if p.child_by_field_name("operator")
                        .is_some_and(|op| matches!(self.text(op), "&&" | "||" | "==" | "!=")) => {}
                "if_statement"
                    if p.child_by_field_name("condition").map(|c| c.id()) == Some(n.id()) =>
                {
                    break p;
                }
                _ => return false,
            }
            n = p;
        };
        let Some(consequence) = branch.child_by_field_name("consequence") else {
            return false;
        };
        if self.rejects(consequence)
            || branch
                .child_by_field_name("alternative")
                .is_some_and(|a| self.rejects(a))
        {
            return true;
        }
        // `if ok { ...; return }` followed by the rejection.
        let returns = statements(consequence)
            .last()
            .is_some_and(|s| s.kind() == "return_statement");
        let next = std::iter::successors(branch.next_named_sibling(), |s| s.next_named_sibling())
            .find(|s| s.kind() != "comment");
        returns
            && next.is_some_and(|s| {
                matches!(s.kind(), "expression_statement" | "return_statement") && self.rejects(s)
            })
    }

    /// Whether `node` answers 401 or 403, outside nested function literals.
    fn rejects(&self, node: Node<'t>) -> bool {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "func_literal" => continue,
                "selector_expression" => {
                    if let Some(rejection) = self.qualified(n) {
                        let status =
                            matches!(rejection.1, "StatusUnauthorized" | "StatusForbidden");
                        let error = matches!(rejection.1, "ErrUnauthorized" | "ErrForbidden");
                        if match rejection.0 {
                            Pkg::Http => status,
                            Pkg::Fiber => status || error,
                            Pkg::Echo => error,
                            _ => false,
                        } {
                            return true;
                        }
                    }
                }
                "int_literal"
                    if matches!(self.text(n), "401" | "403")
                        && n.parent().is_some_and(|p| p.kind() == "argument_list") =>
                {
                    return true;
                }
                _ => {}
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        false
    }
}

fn is_address_of(n: Node) -> bool {
    n.kind() == "unary_expression" && n.child(0).is_some_and(|op| op.kind() == "&")
}

fn selector(e: Node) -> Option<(Node, Node)> {
    Some((
        e.child_by_field_name("operand")?,
        e.child_by_field_name("field")?,
    ))
}

/// The identifier a selector chain starts from (`req` of `req.Auth.Token`).
fn selector_root(mut e: Node) -> Option<Node> {
    loop {
        e = unparen(e);
        if e.kind() != "selector_expression" {
            return Some(e);
        }
        e = e.child_by_field_name("operand")?;
    }
}

/// Receiver, method name and arguments of `recv.M(args)`.
fn method_call(call: Node) -> Option<(Node, Node, SmallVec<[Node; 4]>)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = unparen(call.child_by_field_name("function")?);
    if callee.kind() != "selector_expression" {
        return None;
    }
    let (operand, method) = selector(callee)?;
    Some((operand, method, arguments(call)))
}

fn arguments(call: Node) -> SmallVec<[Node; 4]> {
    call.child_by_field_name("arguments")
        .map(|a| {
            a.named_children(&mut a.walk())
                .filter(|c| !c.is_extra())
                .collect()
        })
        .unwrap_or_default()
}

/// The statements of a block.
fn statements(block: Node) -> SmallVec<[Node; 8]> {
    let mut out = SmallVec::new();
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() == "statement_list" {
            let mut inner = child.walk();
            out.extend(child.named_children(&mut inner).filter(|s| !s.is_extra()));
        } else if !child.is_extra() {
            out.push(child);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reported_lines(src: &str) -> Vec<usize> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let index = GoCredentialIndex::build(tree.root_node(), src.as_bytes());
        index
            .reported
            .iter()
            .map(|(start, _)| src[..*start].matches('\n').count() + 1)
            .collect()
    }

    #[test]
    fn credential_names_need_a_credential_word() {
        for name in [
            "X-API-Key",
            "Authorization",
            "password",
            "client_secret",
            "X-Hub-Signature-256",
            "session_id",
            "refresh_token",
        ] {
            assert!(credential_name(name), "{name}");
        }
        for name in [
            "key",
            "X-Key-Id",
            "username",
            "tenant",
            "user_id",
            "code",
            "next_page_token",
            "otp",
            "csrf_token",
            "X-XSRF-Token",
        ] {
            assert!(!credential_name(name), "{name}");
        }
    }

    #[test]
    fn split_basic_credentials_keep_only_the_password() {
        let src = "package p\n\nimport (\n\t\"encoding/base64\"\n\t\"net/http\"\n\t\"strings\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request, user, pass string) {\n\tauth := r.Header.Get(\"Authorization\")\n\traw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, \"Basic \"))\n\tparts := strings.SplitN(string(raw), \":\", 2)\n\tname, password := parts[0], parts[1]\n\tif name != user || password != pass {\n\t\thttp.Error(w, \"no\", http.StatusUnauthorized)\n\t\treturn\n\t}\n\tif parts[1] != pass {\n\t\tw.WriteHeader(401)\n\t}\n}\n";
        assert_eq!(reported_lines(src), vec![14]);
    }
}
