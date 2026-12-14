//! Python writes of request data into a server-side session (CWE-501).
//!
//! The session is Flask's `session`, resolved through the file's imports, or
//! the `session` attribute of a parameter annotated as a Django, Starlette or
//! FastAPI request. A plain name `session` that no import binds is not one.
//! Item stores (`session[k] = v`) and the `setdefault` / `update` methods
//! write both the key and the value. Attribute writes are not modelled: none
//! of these session classes keeps them, and `session.permanent = x` only
//! stores a boolean.
//!
//! A function that verifies a credential before the write (a password hash
//! check, `authenticate`, a constant-time token comparison) is completing a
//! login it has authorized, so its writes are not reported.

use super::helpers::first_member_label_with_node;
use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use super::*;
use std::collections::BTreeMap;

type Span = (usize, usize);

/// One item store: the assignment's span, the container text the store node
/// defines, the identifiers of a key that contains no call, the member
/// source read on the right-hand side, and whether the stored value is a
/// boolean or a length, which carries no request text.
struct Store {
    span: Span,
    container: String,
    key: Vec<String>,
    source: Option<String>,
    scalar: bool,
}

#[derive(Default)]
struct Sites {
    stores: Vec<Store>,
    calls: Vec<Span>,
}

thread_local! {
    static SITES: RefCell<Sites> = RefCell::default();
}

/// The session writes of one file, visible to the lowering while it lives.
pub(in crate::cfg) struct FileScope(Sites);

impl FileScope {
    /// Collect the writes. Reads the Python bindings, so call it inside
    /// [`super::python_bindings::with_bindings`].
    pub(in crate::cfg) fn enter(root: Node, code: &[u8]) -> Option<Self> {
        if !code.windows(7).any(|w| w == b"session") {
            return None;
        }
        let sites = BINDINGS.with_borrow(|bindings| collect(root, code, bindings.as_ref()?))?;
        Some(Self(SITES.replace(sites)))
    }

    /// Insert a `TRUST_BOUNDARY` sink after each item store. The lowering
    /// gives the store node the container text as its definition, holding
    /// the stored value. The value goes to a fresh name instead, so one store
    /// does not taint later reads of the session. The lowering also lists the
    /// key's names among the node's definitions, so the key is copied to a
    /// fresh name just before the store. The sink reads both names.
    pub(in crate::cfg) fn insert_sinks(&self, bodies: &mut [BodyCfg]) {
        SITES.with_borrow(|sites| {
            if sites.stores.is_empty() {
                return;
            }
            for body in bodies {
                let mut edits = Vec::new();
                for index in body.graph.node_indices() {
                    let info = &mut body.graph[index];
                    let Some(store) = store_at(&sites.stores, info.ast.span) else {
                        continue;
                    };
                    if info.taint.defines.as_deref() != Some(store.container.as_str()) {
                        continue;
                    }
                    let value = format!("__nyx_session_{}", index.index());
                    info.taint.defines = Some(value.clone());
                    // A source read on the right names the node after the
                    // session it writes; name the source instead.
                    if info.call.callee.as_deref() == Some(store.container.as_str())
                        && let Some(source) = &store.source
                    {
                        info.call.callee = Some(source.clone());
                    }
                    let ast = AstMeta {
                        span: store.span,
                        enclosing_func: info.ast.enclosing_func.clone(),
                    };
                    let mut args = Vec::new();
                    if !store.scalar {
                        args.push(vec![value]);
                    }
                    let key = (!store.key.is_empty()).then(|| {
                        let name = format!("__nyx_session_key_{}", index.index());
                        args.push(vec![name.clone()]);
                        NodeInfo {
                            taint: TaintMeta {
                                defines: Some(name),
                                uses: store.key.clone(),
                                ..Default::default()
                            },
                            ast: ast.clone(),
                            ..Default::default()
                        }
                    });
                    if args.is_empty() {
                        continue;
                    }
                    let uses = args.iter().flatten().cloned().collect();
                    let sink = NodeInfo {
                        kind: StmtKind::Call,
                        call: CallMeta {
                            callee: Some("__python_session_store__".into()),
                            sink_payload_args: Some((0..args.len()).collect()),
                            arg_uses: args,
                            ..Default::default()
                        },
                        taint: TaintMeta {
                            labels: smallvec::smallvec![DataLabel::Sink(Cap::TRUST_BOUNDARY)],
                            uses,
                            ..Default::default()
                        },
                        ast,
                        ..Default::default()
                    };
                    edits.push((index, key, sink));
                }
                for (store, key, sink) in edits {
                    if let Some(key) = key {
                        body.insert_before(store, key);
                    }
                    body.insert_after(store, sink);
                }
            }
        });
    }
}

impl Drop for FileScope {
    fn drop(&mut self) {
        SITES.replace(std::mem::take(&mut self.0));
    }
}

/// The assignment at `span` stores into a session. Its item write must stay
/// one node that defines the container (see [`FileScope::insert_sinks`]).
pub(in crate::cfg) fn is_item_store(span: Span) -> bool {
    SITES.with_borrow(|sites| {
        sites
            .stores
            .binary_search_by_key(&span, |store| store.span)
            .is_ok()
    })
}

/// The call at `span` is `setdefault` or `update` on a session.
pub(in crate::cfg) fn is_write_call(span: Span) -> bool {
    SITES.with_borrow(|sites| sites.calls.binary_search(&span).is_ok())
}

fn store_at(stores: &[Store], (start, end): Span) -> Option<&Store> {
    let i = stores.partition_point(|store| store.span.0 <= start);
    let store = stores.get(i.checked_sub(1)?)?;
    (end <= store.span.1).then_some(store)
}

fn collect(root: Node, code: &[u8], bindings: &PythonBindings) -> Option<Sites> {
    let mut sites = Sites::default();
    // Start byte of the first credential check in each function, by node id.
    let mut checks: BTreeMap<usize, Option<usize>> = BTreeMap::new();
    let mut work = vec![root];
    while let Some(node) = work.pop() {
        work.extend(node.named_children(&mut node.walk()));
        match node.kind() {
            "assignment" => {
                let Some(target) = node.child_by_field_name("left").map(unparen) else {
                    continue;
                };
                if target.kind() != "subscript"
                    || node.child_by_field_name("right").is_none()
                    || has_comma(target)
                {
                    continue;
                }
                let (Some(object), Some(key)) = (
                    target.child_by_field_name("value"),
                    target.child_by_field_name("subscript"),
                ) else {
                    continue;
                };
                if !is_session(object, code, bindings)
                    || authorized(node, root, code, bindings, &mut checks)
                {
                    continue;
                }
                let Some(container) = text_of(unparen(object), code) else {
                    continue;
                };
                let right = node.child_by_field_name("right");
                let source = right.and_then(|value| {
                    match first_member_label_with_node(value, "python", code, None)? {
                        (DataLabel::Source(_), member) => text_of(member, code),
                        _ => None,
                    }
                });
                let scalar = right.is_some_and(|value| scalar_value(value, code, bindings, 0));
                let mut idents = Vec::new();
                if !has_call_descendant(key, "python") {
                    collect_idents(key, code, &mut idents);
                }
                sites.stores.push(Store {
                    span: (node.start_byte(), node.end_byte()),
                    container,
                    key: idents,
                    source,
                    scalar,
                });
            }
            "call" => {
                let Some(function) = node.child_by_field_name("function").map(unparen) else {
                    continue;
                };
                if function.kind() != "attribute"
                    || !function
                        .child_by_field_name("attribute")
                        .and_then(|a| a.utf8_text(code).ok())
                        .is_some_and(|m| matches!(m, "setdefault" | "update"))
                    || !function
                        .child_by_field_name("object")
                        .is_some_and(|object| is_session(object, code, bindings))
                    || authorized(node, root, code, bindings, &mut checks)
                {
                    continue;
                }
                sites.calls.push((node.start_byte(), node.end_byte()));
            }
            _ => {}
        }
    }
    if sites.stores.is_empty() && sites.calls.is_empty() {
        return None;
    }
    sites.stores.sort_by_key(|store| store.span);
    sites.calls.sort_unstable();
    Some(sites)
}

/// The expression evaluates to a boolean (a comparison, `not`, or `and` /
/// `or` of such) or to the result of the builtin `len`, directly or through
/// the one assignment of a local that reaches it.
fn scalar_value(value: Node, code: &[u8], bindings: &PythonBindings, depth: u8) -> bool {
    let value = unparen(value);
    match value.kind() {
        "comparison_operator" | "not_operator" | "true" | "false" => true,
        "boolean_operator" => {
            depth < 8
                && ["left", "right"].iter().all(|field| {
                    value
                        .child_by_field_name(field)
                        .is_some_and(|side| scalar_value(side, code, bindings, depth + 1))
                })
        }
        "call" => value
            .child_by_field_name("function")
            .is_some_and(|function| bindings.unshadowed_builtin(function, "len", code)),
        "identifier" => {
            depth < 8
                && bindings
                    .constant_candidate(value, code)
                    .is_some_and(|right| scalar_value(right, code, bindings, depth + 1))
        }
        _ => false,
    }
}

fn has_comma(subscript: Node) -> bool {
    subscript
        .children(&mut subscript.walk())
        .any(|child| child.kind() == ",")
}

/// Flask's `session`, or `<request>.session` of a Django, Starlette or
/// FastAPI request parameter.
fn is_session(object: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let object = unparen(object);
    if matches!(
        bindings.qualify_imported_alias(object, code).as_deref(),
        Some("flask.session" | "flask.globals.session")
    ) {
        return true;
    }
    if object.kind() != "attribute"
        || object
            .child_by_field_name("attribute")
            .and_then(|a| a.utf8_text(code).ok())
            != Some("session")
    {
        return false;
    }
    let Some(annotation) = object
        .child_by_field_name("object")
        .and_then(|receiver| bindings.parameter(receiver, code))
        .and_then(|formal| formal.child_by_field_name("type"))
    else {
        return false;
    };
    let annotation = annotation.named_child(0).unwrap_or(annotation);
    matches!(
        bindings.qualify_imported_alias(annotation, code).as_deref(),
        Some(
            "django.http.HttpRequest"
                | "django.http.request.HttpRequest"
                | "starlette.requests.Request"
                | "fastapi.Request"
                | "fastapi.requests.Request"
        )
    )
}

/// A credential check in the same function starts before `write`.
fn authorized(
    write: Node,
    root: Node,
    code: &[u8],
    bindings: &PythonBindings,
    checks: &mut BTreeMap<usize, Option<usize>>,
) -> bool {
    let scope = std::iter::successors(write.parent(), |n| n.parent())
        .find(|n| n.kind() == "function_definition")
        .unwrap_or(root);
    let first = *checks
        .entry(scope.id())
        .or_insert_with(|| first_check(scope, code, bindings));
    first.is_some_and(|start| start < write.start_byte())
}

fn first_check(scope: Node, code: &[u8], bindings: &PythonBindings) -> Option<usize> {
    let mut first: Option<usize> = None;
    let mut work = vec![scope];
    while let Some(node) = work.pop() {
        if node != scope && matches!(node.kind(), "function_definition" | "class_definition") {
            continue;
        }
        if node.kind() == "call" && verifies_credential(node, code, bindings) {
            let start = node.start_byte();
            first = Some(first.map_or(start, |f| f.min(start)));
        }
        work.extend(node.named_children(&mut node.walk()));
    }
    first
}

/// Password hash checks, Django's `authenticate`, and constant-time
/// comparison of a secret. A model method named `check_password` or
/// `verify_password` follows the Django and Flask user model convention.
fn verifies_credential(call: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let Some(function) = call.child_by_field_name("function").map(unparen) else {
        return false;
    };
    if function.kind() == "attribute"
        && function
            .child_by_field_name("attribute")
            .and_then(|a| a.utf8_text(code).ok())
            .is_some_and(|m| matches!(m, "check_password" | "verify_password"))
    {
        return true;
    }
    let Some(path) = bindings.qualify_imported_alias(function, code) else {
        return false;
    };
    matches!(
        path.as_str(),
        "werkzeug.security.check_password_hash"
            | "werkzeug.check_password_hash"
            | "bcrypt.checkpw"
            | "hmac.compare_digest"
            | "secrets.compare_digest"
            | "django.contrib.auth.authenticate"
            | "django.contrib.auth.hashers.check_password"
    ) || (path.starts_with("passlib.") && path.ends_with(".verify"))
}
