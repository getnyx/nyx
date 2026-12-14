//! Go values whose contents an archive author or a remote peer picks.
//!
//! The entries of an `archive/zip` reader and the headers an `archive/tar`
//! reader returns carry names chosen by whoever built the archive, and the
//! requests an `x/crypto/ssh` channel delivers carry the client's payload.
//! None of these values is a call the label rules can match by name: the
//! attacker data is a field read (`f.Name`, `hdr.Name`, `req.Payload`) on a
//! local whose type is only known from how it was bound.  This module infers
//! those types inside one function body and hands each binding name a
//! canonical receiver prefix (`ZipEntry`, `TarHeader`, `SshRequest`), so the
//! type-qualified source rules in `labels/go.rs` match the field read through
//! the receiver-alias frame (`f.Name` classifies as `ZipEntry.Name`).
//!
//! A name gets a prefix only when every binding of it in the function,
//! nested closures included, proves the same type: a formal or `var` with a
//! declared type, a call result of a known constructor or method (`zip.
//! OpenReader`, `tar.NewReader`, `(*tar.Reader).Next`, `ssh.NewServerConn`,
//! `(ssh.NewChannel).Accept`), or a `range` over a typed value (`r.File`, a
//! request channel).  Any other binding of the name, including a reuse for an
//! unrelated value, drops it.  Package qualifiers are resolved through the
//! file's imports, so a local package named `zip` does not count.
//!
//! The same inference types server-side web sessions, whose stores are sinks
//! for request data (CWE-501): a gorilla `*sessions.Session` (also what
//! echo-contrib's `session.Get` returns), a gin-contrib `sessions.Session` and
//! an alexedwards/scs `*scs.SessionManager`. A Gorilla session can come from
//! a typed store declared in the same package, including in a sibling file.
//! Archive and SSH values are static builds only. Sessions are typed in
//! every build.

use super::text_of;
use crate::cfg::fast_kind::FastKind;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PeerType {
    ZipReader,
    ZipEntry,
    TarReader,
    TarHeader,
    SshNewChannel,
    SshNewChannelChan,
    SshRequest,
    SshRequestChan,
    GorillaStore,
    GorillaSession,
    GinSession,
    ScsManager,
}

impl PeerType {
    fn is_session(self) -> bool {
        matches!(
            self,
            Self::GorillaStore | Self::GorillaSession | Self::GinSession | Self::ScsManager
        )
    }

    fn prefix(self) -> Option<&'static str> {
        match self {
            PeerType::ZipEntry => Some("ZipEntry"),
            PeerType::TarHeader => Some("TarHeader"),
            PeerType::SshRequest => Some("SshRequest"),
            PeerType::GorillaSession => Some("GorillaSession"),
            PeerType::GinSession => Some("@go/GinSession"),
            PeerType::ScsManager => Some("@go/ScsSessionManager"),
            _ => None,
        }
    }
}

/// Local package names the file gives the modelled packages.
#[derive(Default, Clone)]
struct Packages {
    zip: Vec<String>,
    tar: Vec<String>,
    ssh: Vec<String>,
    gorilla_sessions: Vec<String>,
    gin_sessions: Vec<String>,
    echo_session: Vec<String>,
    scs: Vec<String>,
}

impl Packages {
    fn is_empty(&self) -> bool {
        self.zip.is_empty()
            && self.tar.is_empty()
            && self.ssh.is_empty()
            && self.gorilla_sessions.is_empty()
            && self.gin_sessions.is_empty()
            && self.echo_session.is_empty()
            && self.scs.is_empty()
    }
    fn is(list: &[String], q: &str) -> bool {
        list.iter().any(|p| p == q)
    }
    fn is_zip(&self, q: &str) -> bool {
        self.zip.iter().any(|p| p == q)
    }
    fn is_tar(&self, q: &str) -> bool {
        self.tar.iter().any(|p| p == q)
    }
    fn is_ssh(&self, q: &str) -> bool {
        self.ssh.iter().any(|p| p == q)
    }
}

thread_local! {
    /// The file's modelled package names, computed on the first Go function
    /// of a file.  `Some(None)` when the file imports none of them.  Cleared
    /// with the other per-file Go builder state.
    static GO_PEER_PACKAGES: RefCell<Option<Option<Packages>>> = const { RefCell::new(None) };
}

pub(super) fn clear() {
    GO_PEER_PACKAGES.with(|c| *c.borrow_mut() = None);
}

fn file_packages(func_node: Node<'_>, code: &[u8]) -> Option<Packages> {
    GO_PEER_PACKAGES.with(|cell| {
        let mut cell = cell.borrow_mut();
        cell.get_or_insert_with(|| {
            let mut root = func_node;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            let pk = index_imports(root, code);
            (!pk.is_empty()).then_some(pk)
        })
        .clone()
    })
}

fn index_imports(root: Node<'_>, code: &[u8]) -> Packages {
    let mut pk = Packages::default();
    for import in super::go_imports(root, code) {
        let slot = match import.path.as_str() {
            #[cfg(not(feature = "dynamic"))]
            "archive/zip" | "github.com/klauspost/compress/zip" => &mut pk.zip,
            #[cfg(not(feature = "dynamic"))]
            "archive/tar" => &mut pk.tar,
            #[cfg(not(feature = "dynamic"))]
            "golang.org/x/crypto/ssh" => &mut pk.ssh,
            "github.com/gorilla/sessions" => &mut pk.gorilla_sessions,
            "github.com/gin-contrib/sessions" => &mut pk.gin_sessions,
            "github.com/labstack/echo-contrib/session" => &mut pk.echo_session,
            "github.com/alexedwards/scs/v2" | "github.com/alexedwards/scs" => &mut pk.scs,
            _ => continue,
        };
        slot.push(import.name);
    }
    pk
}

/// How one binding of a name gets its value.
enum Binding<'a> {
    /// A formal or `var` with a declared type.
    Declared(String),
    /// Result `idx` of a call (`r, err := zip.OpenReader(p)`).
    CallResult(Node<'a>, usize),
    /// A single-valued expression (`x := y`).
    Expr(Node<'a>),
    /// Binder `idx` of a `range` clause.
    Range(Node<'a>, usize),
    /// Anything the inference does not model.
    Unknown,
}

type Bindings<'a> = HashMap<String, Vec<(Node<'a>, Binding<'a>)>>;

/// `(name, prefix)` for every name in `func_node` bound only to a modelled
/// archive entry, tar header, SSH request or web session.  Empty when the
/// file imports none of the modelled packages and the function stores into
/// no session values from a typed package store.
pub(super) fn peer_value_prefixes(func_node: Node<'_>, code: &[u8]) -> Vec<(String, &'static str)> {
    let pk = match file_packages(func_node, code) {
        Some(pk) => pk,
        None if super::imports::go_package_has_session_stores()
            && may_store_session_values(func_node, code) =>
        {
            Packages::default()
        }
        None => return Vec::new(),
    };
    let mut bindings: Bindings<'_> = HashMap::new();
    for list in func_node
        .child_by_field_name("receiver")
        .into_iter()
        .chain(func_node.child_by_field_name("parameters"))
        .chain(
            func_node
                .child_by_field_name("result")
                .filter(|r| r.fkind() == "parameter_list"),
        )
        .chain(func_node.child_by_field_name("type_parameters"))
    {
        collect_formals(list, code, &mut bindings);
    }
    if let Some(body) = func_node.child_by_field_name("body") {
        collect_bindings(body, code, &mut bindings);
    }
    if bindings.is_empty() {
        return Vec::new();
    }

    // A name that is also a package qualifier in this function cannot be
    // read as one, so the constructors below check the qualifier is unbound.
    let mut env: HashMap<&str, PeerType> = HashMap::new();
    // Resolve one dependency level per round. Reading this round's own
    // updates would make the depth bound depend on HashMap iteration order.
    // Four levels cover chans -> newChannel -> reqs -> req.
    for _ in 0..4 {
        let mut resolved = Vec::new();
        for (name, binds) in &bindings {
            if env.contains_key(name.as_str()) {
                continue;
            }
            let mut ty = None;
            let mut agree = true;
            for (_, b) in binds {
                let t = binding_type(b, &env, &bindings, &pk, code);
                match (t, ty) {
                    (None, _) => {
                        agree = false;
                        break;
                    }
                    (Some(t), None) => ty = Some(t),
                    (Some(t), Some(prev)) if t != prev => {
                        agree = false;
                        break;
                    }
                    _ => {}
                }
            }
            if agree && let Some(ty) = ty {
                resolved.push((name.as_str(), ty));
            }
        }
        if resolved.is_empty() {
            break;
        }
        env.extend(resolved);
    }

    let ambiguous_sessions = ambiguous_session_receivers(func_node, &env, &bindings, code);
    let mut out: Vec<(String, &'static str)> = env
        .iter()
        .filter(|(name, _)| !ambiguous_sessions.contains(**name))
        .filter_map(|(n, t)| t.prefix().map(|p| (n.to_string(), p)))
        .collect();
    out.sort();
    out
}

/// Cheap byte test that keeps the binding walk off functions that cannot
/// store into a gorilla session's `Values` map.
fn may_store_session_values(func_node: Node<'_>, code: &[u8]) -> bool {
    code.get(func_node.start_byte()..func_node.end_byte())
        .is_some_and(|src| src.windows(6).any(|w| w == b"Values"))
}

fn collect_formals<'a>(list: Node<'a>, code: &[u8], bindings: &mut Bindings<'a>) {
    let mut cursor = list.walk();
    for param in list.named_children(&mut cursor) {
        let kind = param.fkind();
        if !matches!(
            kind,
            "parameter_declaration"
                | "variadic_parameter_declaration"
                | "type_parameter_declaration"
        ) {
            continue;
        }
        let declared = if kind == "parameter_declaration" {
            param
                .child_by_field_name("type")
                .and_then(|t| text_of(t, code))
        } else {
            None
        };
        let mut nw = param.walk();
        for name in param.children_by_field_name("name", &mut nw) {
            if let Some(n) = text_of(name, code) {
                let b = match &declared {
                    Some(t) => Binding::Declared(t.clone()),
                    None => Binding::Unknown,
                };
                bindings.entry(n).or_default().push((name, b));
            }
        }
    }
}

/// Every name binding under `n`.  A nested function literal's formals
/// shadow inside it only, but they still count as bindings of the name here,
/// which keeps an outer name of the same spelling unproven.
fn collect_bindings<'a>(n: Node<'a>, code: &[u8], bindings: &mut Bindings<'a>) {
    match n.fkind() {
        "short_var_declaration" | "assignment_statement" => {
            let plain = n.fkind() == "short_var_declaration"
                || n.child_by_field_name("operator")
                    .is_some_and(|op| op.fkind() == "=");
            if let Some(left) = n.child_by_field_name("left") {
                bind_list(
                    left,
                    n.child_by_field_name("right").filter(|_| plain),
                    code,
                    bindings,
                );
            }
        }
        "var_spec" => {
            let declared = n.child_by_field_name("type").and_then(|t| text_of(t, code));
            let names: Vec<Node<'a>> = {
                let mut w = n.walk();
                n.children_by_field_name("name", &mut w).collect()
            };
            let values = n.child_by_field_name("value");
            let value_exprs = values.map(named_children).unwrap_or_default();
            for (i, name) in names.iter().enumerate() {
                let Some(text) = text_of(*name, code) else {
                    continue;
                };
                let b = if let Some(t) = &declared {
                    Binding::Declared(t.clone())
                } else {
                    value_binding(&value_exprs, names.len(), i)
                };
                bindings.entry(text).or_default().push((*name, b));
            }
        }
        "range_clause" => {
            if let Some(left) = n.child_by_field_name("left") {
                for (i, id) in named_children(left).into_iter().enumerate() {
                    if id.fkind() == "identifier"
                        && let Some(text) = text_of(id, code)
                    {
                        bindings
                            .entry(text)
                            .or_default()
                            .push((id, Binding::Range(n, i)));
                    }
                }
            }
        }
        "receive_statement" | "type_switch_statement" | "const_spec" => {
            let field = if n.fkind() == "type_switch_statement" {
                "alias"
            } else {
                "left"
            };
            let field = if n.fkind() == "const_spec" {
                "name"
            } else {
                field
            };
            let mut w = n.walk();
            let targets: Vec<Node<'a>> = n.children_by_field_name(field, &mut w).collect();
            for t in targets {
                for id in identifiers_of(t) {
                    if let Some(text) = text_of(id, code) {
                        bindings
                            .entry(text)
                            .or_default()
                            .push((id, Binding::Unknown));
                    }
                }
            }
        }
        "func_literal" => {
            for params in n.child_by_field_name("parameters").into_iter().chain(
                n.child_by_field_name("result")
                    .filter(|r| r.fkind() == "parameter_list"),
            ) {
                let mut shadow = HashMap::new();
                collect_formals(params, code, &mut shadow);
                for (name, formals) in shadow {
                    bindings.entry(name).or_default().extend(
                        formals
                            .into_iter()
                            .map(|(formal, _)| (formal, Binding::Unknown)),
                    );
                }
            }
        }
        _ => {}
    }
    let mut cursor = n.walk();
    for child in n.named_children(&mut cursor) {
        collect_bindings(child, code, bindings);
    }
}

fn bind_list<'a>(
    left: Node<'a>,
    right: Option<Node<'a>>,
    code: &[u8],
    bindings: &mut Bindings<'a>,
) {
    let targets = named_children(left);
    let values = right.map(named_children).unwrap_or_default();
    for (i, t) in targets.iter().enumerate() {
        // `x.f = v` and `a[i] = v` write through a name without rebinding it.
        if t.fkind() != "identifier" {
            continue;
        }
        let Some(text) = text_of(*t, code) else {
            continue;
        };
        if text == "_" {
            continue;
        }
        let b = if right.is_some() {
            value_binding(&values, targets.len(), i)
        } else {
            Binding::Unknown
        };
        bindings.entry(text).or_default().push((*t, b));
    }
}

fn value_binding<'a>(values: &[Node<'a>], targets: usize, i: usize) -> Binding<'a> {
    if values.len() == 1 && targets > 1 {
        let v = values[0];
        if v.fkind() == "call_expression" {
            return Binding::CallResult(v, i);
        }
        return Binding::Unknown;
    }
    if values.len() == targets
        && let Some(v) = values.get(i)
    {
        if v.fkind() == "call_expression" {
            return Binding::CallResult(*v, 0);
        }
        return Binding::Expr(*v);
    }
    Binding::Unknown
}

fn named_children(n: Node<'_>) -> Vec<Node<'_>> {
    let mut w = n.walk();
    if n.fkind() == "expression_list" {
        n.named_children(&mut w).collect()
    } else {
        vec![n]
    }
}

fn identifiers_of(n: Node<'_>) -> Vec<Node<'_>> {
    if n.fkind() == "identifier" {
        return vec![n];
    }
    let mut w = n.walk();
    n.named_children(&mut w)
        .filter(|c| c.fkind() == "identifier")
        .collect()
}

fn binding_type(
    b: &Binding<'_>,
    env: &HashMap<&str, PeerType>,
    bindings: &Bindings<'_>,
    pk: &Packages,
    code: &[u8],
) -> Option<PeerType> {
    match b {
        Binding::Declared(t) => declared_type(t, pk),
        Binding::CallResult(call, idx) => call_result(*call, *idx, env, bindings, pk, code),
        Binding::Expr(e) => expr_type(*e, env, bindings, code),
        Binding::Range(rc, idx) => range_type(*rc, *idx, env, code),
        Binding::Unknown => None,
    }
}

/// The modelled type a declared type text names.
fn declared_type(t: &str, pk: &Packages) -> Option<PeerType> {
    let t: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    let (chan, elem) = if let Some(rest) = t.strip_prefix("<-chan") {
        (true, rest)
    } else if t.starts_with("chan<-") {
        // Send-only: the function writes requests, it does not receive them.
        return None;
    } else if let Some(rest) = t.strip_prefix("chan") {
        (true, rest)
    } else {
        (false, t.as_str())
    };
    let elem = elem.strip_prefix('*').unwrap_or(elem);
    let (q, name) = elem.split_once('.')?;
    let ty = if pk.is_zip(q) {
        match name {
            "File" | "FileHeader" => PeerType::ZipEntry,
            "Reader" | "ReadCloser" => PeerType::ZipReader,
            _ => return None,
        }
    } else if pk.is_tar(q) {
        match name {
            "Header" => PeerType::TarHeader,
            "Reader" => PeerType::TarReader,
            _ => return None,
        }
    } else if pk.is_ssh(q) {
        match name {
            "Request" => PeerType::SshRequest,
            "NewChannel" => PeerType::SshNewChannel,
            _ => return None,
        }
    } else if Packages::is(&pk.gorilla_sessions, q) {
        match name {
            "Session" => PeerType::GorillaSession,
            "Store" | "CookieStore" | "FilesystemStore" => PeerType::GorillaStore,
            _ => return None,
        }
    } else if Packages::is(&pk.gin_sessions, q) && name == "Session" {
        PeerType::GinSession
    } else if Packages::is(&pk.scs, q) && name == "SessionManager" {
        PeerType::ScsManager
    } else {
        return None;
    };
    if !chan {
        return Some(ty);
    }
    match ty {
        PeerType::SshRequest => Some(PeerType::SshRequestChan),
        PeerType::SshNewChannel => Some(PeerType::SshNewChannelChan),
        _ => None,
    }
}

fn call_result(
    call: Node<'_>,
    idx: usize,
    env: &HashMap<&str, PeerType>,
    bindings: &Bindings<'_>,
    pk: &Packages,
    code: &[u8],
) -> Option<PeerType> {
    let func = call.child_by_field_name("function")?;
    if func.fkind() != "selector_expression" {
        return None;
    }
    let operand = func.child_by_field_name("operand")?;
    let method = text_of(func.child_by_field_name("field")?, code)?;
    if idx == 0
        && let Some(ty) = session_result(operand, &method, env, bindings, pk, code)
    {
        return Some(ty);
    }
    if operand.fkind() != "identifier" {
        return None;
    }
    let recv = text_of(operand, code)?;
    // A package qualifier: the name must not be a binding in this function.
    if !bindings.contains_key(&recv) {
        let ty = if pk.is_zip(&recv) {
            match (method.as_str(), idx) {
                ("OpenReader" | "NewReader", 0) => Some(PeerType::ZipReader),
                _ => None,
            }
        } else if pk.is_tar(&recv) {
            match (method.as_str(), idx) {
                ("NewReader", 0) => Some(PeerType::TarReader),
                _ => None,
            }
        } else if pk.is_ssh(&recv) {
            // `conn, chans, reqs, err := ssh.NewServerConn(c, config)`
            match (method.as_str(), idx) {
                ("NewServerConn", 1) => Some(PeerType::SshNewChannelChan),
                ("NewServerConn", 2) => Some(PeerType::SshRequestChan),
                _ => None,
            }
        } else {
            None
        };
        if ty.is_some() {
            return ty;
        }
    }
    match (env.get(recv.as_str())?, method.as_str(), idx) {
        (PeerType::TarReader, "Next", 0) => Some(PeerType::TarHeader),
        // `ch, reqs, err := newChannel.Accept()`
        (PeerType::SshNewChannel, "Accept", 1) => Some(PeerType::SshRequestChan),
        _ => None,
    }
}

/// The session type of the first result of `call`, a method `method` called
/// on `operand`: a gorilla store from `sessions.NewCookieStore` /
/// `NewFilesystemStore` and a session from its `Get` / `New`, a session from
/// `sessions.GetRegistry(r).Get(store, name)` or echo-contrib
/// `session.Get(name, c)`, a gin-contrib session from `sessions.Default(c)`,
/// or an scs manager from `scs.New()`.
fn session_result(
    operand: Node<'_>,
    method: &str,
    env: &HashMap<&str, PeerType>,
    bindings: &Bindings<'_>,
    pk: &Packages,
    code: &[u8],
) -> Option<PeerType> {
    let store_method = matches!(method, "Get" | "New");
    if operand.fkind() == "identifier" {
        let recv = text_of(operand, code)?;
        if store_method
            && (is_package_store(operand, &recv, code)
                || (env.get(recv.as_str()) == Some(&PeerType::GorillaStore)
                    && has_peer_declaration(operand, &recv, bindings, code)))
        {
            return Some(PeerType::GorillaSession);
        }
        let ty = if Packages::is(&pk.gorilla_sessions, &recv) {
            matches!(method, "NewCookieStore" | "NewFilesystemStore")
                .then_some(PeerType::GorillaStore)
        } else if Packages::is(&pk.echo_session, &recv) {
            (method == "Get").then_some(PeerType::GorillaSession)
        } else if Packages::is(&pk.gin_sessions, &recv) {
            matches!(method, "Default" | "DefaultMany").then_some(PeerType::GinSession)
        } else if Packages::is(&pk.scs, &recv) {
            (method == "New").then_some(PeerType::ScsManager)
        } else {
            None
        };
        if ty.is_some() && !crate::labels::go_name_bound_locally(operand, &recv, code) {
            return ty;
        }
    }
    // Syntactic GetRegistry chains qualify only when the package name
    // resolves to the import at the inner call.
    if method == "Get"
        && operand.fkind() == "call_expression"
        && let Some(inner) = operand
            .child_by_field_name("function")
            .filter(|f| f.fkind() == "selector_expression")
        && let (Some(q), Some(f)) = (
            inner.child_by_field_name("operand"),
            inner.child_by_field_name("field"),
        )
        && text_of(f, code).as_deref() == Some("GetRegistry")
        && super::go_import_at(q, code)
            .is_some_and(|import| import.path == "github.com/gorilla/sessions")
    {
        return Some(PeerType::GorillaSession);
    }
    None
}

fn has_peer_declaration(node: Node, name: &str, bindings: &Bindings<'_>, code: &[u8]) -> bool {
    crate::labels::go_local_binding(node, name, code).is_some_and(|declaration| {
        bindings
            .get(name)
            .is_some_and(|entries| entries.iter().any(|(target, _)| *target == declaration))
    })
}

/// The receiver frame has one entry per spelling. Leave a session receiver
/// unclassified when a selector uses that spelling for a different binding.
fn ambiguous_session_receivers<'a>(
    function: Node,
    env: &HashMap<&str, PeerType>,
    bindings: &Bindings<'_>,
    code: &'a [u8],
) -> HashSet<&'a str> {
    let mut ambiguous = HashSet::new();
    if !env
        .values()
        .any(|ty| ty.is_session() && ty.prefix().is_some())
    {
        return ambiguous;
    }
    let mut pending = Vec::from_iter(function.child_by_field_name("body"));
    while let Some(node) = pending.pop() {
        if node.fkind() == "selector_expression"
            && let Some(receiver) = node
                .child_by_field_name("operand")
                .filter(|operand| operand.fkind() == "identifier")
            && let Ok(name) = receiver.utf8_text(code)
            && env
                .get(name)
                .is_some_and(|ty| ty.is_session() && ty.prefix().is_some())
            && !has_peer_declaration(receiver, name, bindings, code)
        {
            ambiguous.insert(name);
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    ambiguous
}

fn is_package_store(node: Node, name: &str, code: &[u8]) -> bool {
    super::imports::go_package_session_store(name)
        && !crate::labels::go_name_bound_locally(node, name, code)
}

fn expr_type(
    e: Node<'_>,
    env: &HashMap<&str, PeerType>,
    bindings: &Bindings<'_>,
    code: &[u8],
) -> Option<PeerType> {
    match e.fkind() {
        "identifier" => {
            let name = text_of(e, code)?;
            env.get(name.as_str())
                .copied()
                .filter(|ty| !ty.is_session() || has_peer_declaration(e, &name, bindings, code))
                .or_else(|| is_package_store(e, &name, code).then_some(PeerType::GorillaStore))
        }
        "parenthesized_expression" => expr_type(e.named_child(0)?, env, bindings, code),
        // `r.File[i]`
        "index_expression" => {
            let operand = e.child_by_field_name("operand")?;
            (zip_file_list(operand, env, code)).then_some(PeerType::ZipEntry)
        }
        _ => None,
    }
}

/// True for `r.File` where `r` is a zip reader.
fn zip_file_list(n: Node<'_>, env: &HashMap<&str, PeerType>, code: &[u8]) -> bool {
    if n.fkind() != "selector_expression" {
        return false;
    }
    let (Some(operand), Some(field)) = (
        n.child_by_field_name("operand"),
        n.child_by_field_name("field"),
    ) else {
        return false;
    };
    operand.fkind() == "identifier"
        && text_of(field, code).as_deref() == Some("File")
        && text_of(operand, code).is_some_and(|r| env.get(r.as_str()) == Some(&PeerType::ZipReader))
}

fn range_type(
    rc: Node<'_>,
    idx: usize,
    env: &HashMap<&str, PeerType>,
    code: &[u8],
) -> Option<PeerType> {
    let right = rc.child_by_field_name("right")?;
    // `for i, f := range r.File`: the index is an int, the value an entry.
    if zip_file_list(right, env, code) {
        return (idx == 1).then_some(PeerType::ZipEntry);
    }
    if right.fkind() != "identifier" {
        return None;
    }
    // `for req := range reqs`: a channel range has one binder.
    match (env.get(text_of(right, code)?.as_str())?, idx) {
        (PeerType::SshRequestChan, 0) => Some(PeerType::SshRequest),
        (PeerType::SshNewChannelChan, 0) => Some(PeerType::SshNewChannel),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefixes(src: &str, func: &str) -> Vec<(String, &'static str)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        clear();
        let root = tree.root_node();
        let mut w = root.walk();
        let f = root
            .named_children(&mut w)
            .find(|n| {
                n.child_by_field_name("name")
                    .and_then(|n| text_of(n, src.as_bytes()))
                    .as_deref()
                    == Some(func)
            })
            .unwrap();
        let code = src.as_bytes();
        let imports = super::super::go_imports(root, code);
        let stores = crate::cfg::go_mongo::gorilla_stores(
            root,
            code,
            std::path::Path::new("fixture.go"),
            None,
            &imports,
        );
        let out = crate::cfg::imports::with_go_file_imports(
            imports,
            "p",
            Default::default(),
            Default::default(),
            Default::default(),
            stores,
            || peer_value_prefixes(f, code),
        );
        clear();
        out
    }

    // Archive and SSH values are typed in static builds only.
    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn alias_depth_is_independent_of_hash_order() {
        let src = r#"package p
import "archive/zip"
func a(f *zip.File) { a := f; b := a; c := b; d := c; e := d; _ = e }
"#;
        let expected: Vec<_> = ["a", "b", "c", "f"].map(|n| (n.into(), "ZipEntry")).into();
        for _ in 0..16 {
            assert_eq!(prefixes(src, "a"), expected);
        }
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn zip_range_entry_and_tar_next_header() {
        let src = r#"package p
import ("archive/zip"; "archive/tar"; "io")
func a(p string, in io.Reader) {
	r, _ := zip.OpenReader(p)
	for _, f := range r.File { _ = f.Name }
	tr := tar.NewReader(in)
	hdr, _ := tr.Next()
	_ = hdr
}
"#;
        assert_eq!(
            prefixes(src, "a"),
            vec![("f".into(), "ZipEntry"), ("hdr".into(), "TarHeader")]
        );
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn reused_name_is_not_an_entry() {
        let src = r#"package p
import ("archive/zip"; "os")
func a(p string) {
	r, _ := zip.OpenReader(p)
	for _, f := range r.File { _ = f.Name }
	f, _ := os.Open(p)
	_ = f
}
"#;
        assert!(prefixes(src, "a").is_empty());
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn local_package_named_zip_is_not_archive_zip() {
        let src = r#"package p
import zip "example.com/zip"
func a(p string) {
	r, _ := zip.OpenReader(p)
	for _, f := range r.File { _ = f.Name }
}
"#;
        assert!(prefixes(src, "a").is_empty());
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn ssh_request_chain_through_accept() {
        let src = r#"package p
import "golang.org/x/crypto/ssh"
func a(chans <-chan ssh.NewChannel) {
	for nc := range chans {
		_, reqs, _ := nc.Accept()
		for req := range reqs { _ = req.Payload }
	}
}
func b(in <-chan *ssh.Request) {
	for req := range in { _ = req.Payload }
}
"#;
        assert_eq!(prefixes(src, "a"), vec![("req".into(), "SshRequest")]);
        assert_eq!(prefixes(src, "b"), vec![("req".into(), "SshRequest")]);
    }

    #[test]
    fn gorilla_session_from_typed_store_and_declared_type() {
        let src = r#"package p
import ("net/http"; "github.com/gorilla/sessions")
var store = sessions.NewCookieStore([]byte("k"))
func h(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	session.Values["role"] = r.FormValue("role")
}
func g(s *sessions.Session, v string) { s.Values["k"] = v }
func reg(r *http.Request) {
	s, _ := sessions.GetRegistry(r).Get(store, "app")
	s.Values["k"] = 1
}
"#;
        assert_eq!(
            prefixes(src, "h"),
            vec![("session".into(), "GorillaSession")]
        );
        assert_eq!(prefixes(src, "g"), vec![("s".into(), "GorillaSession")]);
        assert_eq!(prefixes(src, "reg"), vec![("s".into(), "GorillaSession")]);
    }

    #[test]
    fn store_signature_without_type_evidence_does_not_prove_session() {
        let src = r#"package p
import "net/http"
func h(w http.ResponseWriter, r *http.Request) {
	session, err := SessionStore.Get(r, "app")
	if err != nil { return }
	session.Values["role"] = r.FormValue("role")
}
func one(r *http.Request) {
	v := Cache.Get(r, "app")
	v.Values["x"] = 1
}
func notRequest(key string) {
	s, _ := Cache.Get(key, "app")
	s.Values["x"] = 1
}
"#;
        assert!(prefixes(src, "h").is_empty());
        assert!(prefixes(src, "one").is_empty());
        assert!(prefixes(src, "notRequest").is_empty());
    }

    #[test]
    fn session_constructor_and_registry_resolve_import_at_use() {
        let src = r#"package p
import sessions "github.com/gorilla/sessions"

type document struct { Values map[string]string }
type catalog struct{}
func (catalog) Get(any, string) (*document, error) { return nil, nil }

type factory struct{}
func (factory) NewCookieStore([]byte) catalog { return catalog{} }
type registry interface { GetRegistry() catalog }

func result() (sessions factory) {
    store := sessions.NewCookieStore(nil)
    doc, _ := store.Get(nil, "sample")
    _ = doc.Values
    return
}
func generic[sessions registry](value sessions) {
    doc, _ := sessions.GetRegistry(value).Get(nil, "sample")
    _ = doc.Values
}
func beforeShadow() {
    store := sessions.NewCookieStore(nil)
    s, _ := store.Get(nil, "sample")
    _ = s.Values
    { sessions := factory{}; _ = sessions }
}
"#;
        assert!(prefixes(src, "result").is_empty());
        assert!(prefixes(src, "generic").is_empty());
        assert_eq!(
            prefixes(src, "beforeShadow"),
            vec![("s".into(), "GorillaSession")]
        );
    }

    #[test]
    fn local_store_type_does_not_apply_before_its_declaration() {
        let src = r#"package p
import "github.com/gorilla/sessions"

type document struct { Values map[string]string }
type catalog struct{}
func (catalog) Get(any, string) (*document, error) { return nil, nil }
var store catalog
var reused document

func ordered() {
    early, _ := store.Get(nil, "sample")
    earlierStore := store
    earlierAlias, _ := earlierStore.Get(nil, "sample")
    store := sessions.NewCookieStore(nil)
    current, _ := store.Get(nil, "sample")
    localStore := store
    currentAlias, _ := localStore.Get(nil, "sample")
    _, _, _, _ = early.Values, earlierAlias.Values, current.Values, currentAlias.Values
}
func ambiguousReceiver() {
    _ = reused.Values
    store := sessions.NewCookieStore(nil)
    reused, _ := store.Get(nil, "sample")
    _ = reused.Values
}
"#;
        assert_eq!(
            prefixes(src, "ordered"),
            vec![
                ("current".into(), "GorillaSession"),
                ("currentAlias".into(), "GorillaSession"),
            ]
        );
        assert!(prefixes(src, "ambiguousReceiver").is_empty());
    }

    #[test]
    fn gin_echo_and_scs_sessions() {
        let src = r#"package p
import (
	"net/http"
	"github.com/gin-gonic/gin"
	"github.com/gin-contrib/sessions"
	"github.com/labstack/echo/v4"
	session "github.com/labstack/echo-contrib/session"
	"github.com/alexedwards/scs/v2"
)
func a(c *gin.Context) { s := sessions.Default(c); s.Set("u", c.Query("u")) }
func b(c echo.Context) error {
	sess, _ := session.Get("s", c)
	sess.Values["u"] = c.QueryParam("u")
	return nil
}
func d(sm *scs.SessionManager, r *http.Request) { sm.Put(r.Context(), "u", r.FormValue("u")) }
func e() { m := scs.New(); _ = m }
"#;
        assert_eq!(prefixes(src, "a"), vec![("s".into(), "@go/GinSession")]);
        assert_eq!(prefixes(src, "b"), vec![("sess".into(), "GorillaSession")]);
        assert_eq!(
            prefixes(src, "d"),
            vec![("sm".into(), "@go/ScsSessionManager")]
        );
        assert_eq!(
            prefixes(src, "e"),
            vec![("m".into(), "@go/ScsSessionManager")]
        );
    }

    #[test]
    fn local_package_named_sessions_is_not_a_session() {
        let src = r#"package p
import sessions "example.com/sessions"
func g(s *sessions.Session, v string) { s.Values["k"] = v }
func h() { s := sessions.Default(nil); s.Set("k", 1) }
"#;
        assert!(prefixes(src, "g").is_empty());
        assert!(prefixes(src, "h").is_empty());
    }
}
