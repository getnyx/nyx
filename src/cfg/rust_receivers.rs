//! Declared receiver types for Rust method calls.
//!
//! Rust receivers are typed by their constructor (`Connection::open(..)`) or
//! by a formal of exactly `Connection`.  A connection that arrives any other
//! way, held in a struct field (`self.conn.execute(..)`), behind a lock
//! (`Arc<Mutex<Connection>>`, bound by `let conn = self.pool.lock().unwrap()`)
//! or in a `let` with a type annotation, has its type only in the
//! declaration.  This module reads that declaration, the Rust counterpart of
//! `java_call_receiver_decl_type`, and records the result on
//! [`super::CallMeta::receiver_decl_type`] so type-qualified resolution can
//! reach `DatabaseConnection.execute` and the other SQL verbs.
//!
//! The type comes from the declaration, never from a name: only a leaf of
//! `Connection` (with `rusqlite` in scope) or `rusqlite::Connection`, under
//! reference, `Arc`, `Rc`, `Mutex`, `RwLock`, `RefCell`, `Box` or `Option`
//! wrappers, qualifies.  Pools, `PooledConnection` and other `*Connection`
//! types stay untyped.  A struct defined in another file is not seen.
//!
//! A UDP socket receiver is typed the same way, from a `UdpSocket::bind(..)`
//! initialiser or a declared `UdpSocket` type, so its `connect` and `send_to`
//! calls can be gated on their destination argument.

use super::params::rust_peel_wrappers;
use super::text_of;
use crate::cfg::fast_kind::FastKind;
use crate::ssa::type_facts::TypeKind;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Tree};

#[derive(Default)]
struct FileInfo {
    /// The file can type a connection at all: it names `Connection`.
    enabled: bool,
    /// The file mentions `rusqlite`, so a bare `Connection` leaf is its type.
    rusqlite: bool,
    /// Struct name to the names of its fields that hold a connection.
    conn_fields: HashMap<String, HashSet<String>>,
}

thread_local! {
    static FILE_INFO: RefCell<FileInfo> = RefCell::new(FileInfo::default());
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Read the per-file facts: whether connections can be typed here, and which
/// struct fields hold one.  Clears the previous file's facts.
pub(super) fn populate(tree: &Tree, code: &[u8]) {
    let mut info = FileInfo {
        enabled: contains_bytes(code, b"Connection"),
        rusqlite: contains_bytes(code, b"rusqlite"),
        conn_fields: HashMap::new(),
    };
    if info.enabled {
        collect_structs(tree.root_node(), code, &mut info);
    }
    FILE_INFO.with(|c| *c.borrow_mut() = info);
}

pub(super) fn clear() {
    FILE_INFO.with(|c| *c.borrow_mut() = FileInfo::default());
}

fn collect_structs(scope: Node, code: &[u8], info: &mut FileInfo) {
    let mut cursor = scope.walk();
    for item in scope.named_children(&mut cursor) {
        match item.fkind() {
            "struct_item" => {
                let (Some(name), Some(body)) = (
                    item.child_by_field_name("name")
                        .and_then(|n| text_of(n, code)),
                    item.child_by_field_name("body"),
                ) else {
                    continue;
                };
                let mut fields = HashSet::new();
                let mut c = body.walk();
                for field in body.named_children(&mut c) {
                    if field.fkind() != "field_declaration" {
                        continue;
                    }
                    if let (Some(fname), Some(fty)) = (
                        field
                            .child_by_field_name("name")
                            .and_then(|n| text_of(n, code)),
                        field
                            .child_by_field_name("type")
                            .and_then(|n| text_of(n, code)),
                    ) && type_is_db_connection(&fty, info.rusqlite)
                    {
                        fields.insert(fname);
                    }
                }
                // The same struct name in two modules is ambiguous: keep the
                // fields both declare as connections.
                match info.conn_fields.get_mut(&name) {
                    Some(existing) => existing.retain(|f| fields.contains(f)),
                    None => {
                        info.conn_fields.insert(name, fields);
                    }
                }
            }
            "mod_item" => {
                if let Some(body) = item.child_by_field_name("body") {
                    collect_structs(body, code, info);
                }
            }
            _ => {}
        }
    }
}

/// Whether a declared type, once its reference and wrapper layers are peeled,
/// is a `rusqlite` connection.
fn type_is_db_connection(type_text: &str, rusqlite_in_scope: bool) -> bool {
    match rust_peel_wrappers(type_text) {
        "rusqlite::Connection" => true,
        "Connection" => rusqlite_in_scope,
        _ => false,
    }
}

/// Methods that return the receiver's inner value (a lock guard, a borrowed
/// handle, the unwrapped `Result`), so the guard has the connection's type.
fn is_guard_adapter(method: &str) -> bool {
    matches!(
        method,
        "lock"
            | "try_lock"
            | "read"
            | "write"
            | "borrow"
            | "borrow_mut"
            | "get_mut"
            | "as_ref"
            | "as_mut"
            | "deref"
            | "deref_mut"
            | "clone"
            | "unwrap"
            | "expect"
            | "map_err"
            | "ok"
    )
}

/// Methods on the result of the call that carry no new receiver: the call
/// chain `conn.execute(..).unwrap()` is typed by `conn`.
fn is_result_adapter(method: &str) -> bool {
    matches!(
        method,
        "unwrap"
            | "expect"
            | "map_err"
            | "ok"
            | "unwrap_or"
            | "unwrap_or_default"
            | "unwrap_or_else"
            | "ok_or"
            | "ok_or_else"
    )
}

/// The declared type of the receiver of the call chain `call`: the
/// `DatabaseConnection` type when its receiver is a connection by declaration.
pub(super) fn call_receiver_decl_type(call: Node, code: &[u8]) -> Option<TypeKind> {
    FILE_INFO.with(|info| {
        let info = info.borrow();
        if !info.enabled {
            return None;
        }
        let mut cur = call;
        for _ in 0..8 {
            cur = peel_wrappers(cur);
            if cur.fkind() != "call_expression" {
                return None;
            }
            let func = cur.child_by_field_name("function")?;
            if func.fkind() != "field_expression" {
                return None;
            }
            let recv = func.child_by_field_name("value")?;
            if is_db_connection(recv, code, &info, 0) {
                return Some(TypeKind::DatabaseConnection);
            }
            let method = text_of(func.child_by_field_name("field")?, code)?;
            if !is_result_adapter(&method) {
                return None;
            }
            cur = recv;
        }
        None
    })
}

/// `expr?`, `expr.await` and `(expr)` evaluate to the inner expression.
fn peel_wrappers(mut n: Node) -> Node {
    while matches!(
        n.fkind(),
        "try_expression" | "await_expression" | "parenthesized_expression"
    ) {
        match n.named_child(0) {
            Some(c) => n = c,
            None => break,
        }
    }
    n
}

/// Whether the value of `expr` is a connection by declaration.
fn is_db_connection(expr: Node, code: &[u8], info: &FileInfo, depth: u32) -> bool {
    if depth > 6 {
        return false;
    }
    match expr.fkind() {
        "parenthesized_expression" | "try_expression" | "await_expression" => expr
            .named_child(0)
            .is_some_and(|c| is_db_connection(c, code, info, depth)),
        // `&conn`, `&mut conn`, `*guard`
        "reference_expression" | "unary_expression" => {
            let inner = expr
                .child_by_field_name("value")
                .or_else(|| expr.child_by_field_name("argument"))
                .or_else(|| expr.named_child(expr.named_child_count().saturating_sub(1) as u32));
            inner.is_some_and(|c| is_db_connection(c, code, info, depth))
        }
        "call_expression" => {
            let Some(func) = expr.child_by_field_name("function") else {
                return false;
            };
            if func.fkind() != "field_expression" {
                return false;
            }
            let adapter = func
                .child_by_field_name("field")
                .and_then(|f| text_of(f, code))
                .is_some_and(|m| is_guard_adapter(&m));
            adapter
                && func
                    .child_by_field_name("value")
                    .is_some_and(|v| is_db_connection(v, code, info, depth + 1))
        }
        "field_expression" => self_field_is_connection(expr, code, info),
        "identifier" => match text_of(expr, code) {
            Some(name) => ident_is_connection(expr, &name, code, info, depth),
            None => false,
        },
        _ => false,
    }
}

/// `self.<field>` where the field of the enclosing `impl` type is declared as
/// a connection.
fn self_field_is_connection(expr: Node, code: &[u8], info: &FileInfo) -> bool {
    let (Some(value), Some(field)) = (
        expr.child_by_field_name("value"),
        expr.child_by_field_name("field")
            .and_then(|f| text_of(f, code)),
    ) else {
        return false;
    };
    if value.fkind() != "self" {
        return false;
    }
    // The nearest function must take `self`; the impl is the next one out.
    let mut cur = expr.parent();
    let mut has_self = false;
    let mut seen_fn = false;
    while let Some(p) = cur {
        match p.fkind() {
            "function_item" if !seen_fn => {
                seen_fn = true;
                has_self = p.child_by_field_name("parameters").is_some_and(|ps| {
                    let mut c = ps.walk();
                    ps.named_children(&mut c)
                        .any(|x| x.fkind() == "self_parameter")
                });
            }
            "impl_item" => {
                if !has_self {
                    return false;
                }
                let Some(ty) = p.child_by_field_name("type").and_then(|t| text_of(t, code)) else {
                    return false;
                };
                let head = ty.split('<').next().unwrap_or(&ty).trim();
                let leaf = head.rsplit("::").next().unwrap_or(head);
                return info
                    .conn_fields
                    .get(leaf)
                    .is_some_and(|fields| fields.contains(&field));
            }
            _ => {}
        }
        cur = p.parent();
    }
    false
}

/// Whether the pattern binds `name`.
fn pattern_binds(pattern: Node, name: &str, code: &[u8]) -> bool {
    if matches!(pattern.fkind(), "identifier" | "shorthand_field_identifier")
        && pattern
            .utf8_text(code)
            .is_ok_and(|token| token.trim_start_matches("r#") == name.trim_start_matches("r#"))
    {
        return true;
    }
    let mut c = pattern.walk();
    pattern
        .children(&mut c)
        .any(|ch| pattern_binds(ch, name, code))
}

/// The declaration of a name visible at a use: a `let` with its annotation
/// and initialiser, or a function formal with its type.
pub(super) enum Declared<'t> {
    Let {
        ty: Option<Node<'t>>,
        value: Option<Node<'t>>,
    },
    Formal(Option<Node<'t>>),
    Pattern {
        binding: Node<'t>,
        pattern: Node<'t>,
    },
    Opaque,
}

/// Resolve a visible name to a declaration, including destructuring in a
/// local or an `if let`. Closure formals and other patterns stop the lookup.
pub(super) fn declaration<'t>(from: Node<'t>, name: &str, code: &[u8]) -> Option<Declared<'t>> {
    let mut child = from;
    let mut cur = from.parent();
    while let Some(p) = cur {
        match p.fkind() {
            "block" => {
                let mut c = p.walk();
                let earlier: Vec<Node> = p
                    .named_children(&mut c)
                    .take_while(|s| s.start_byte() < child.start_byte())
                    .collect();
                for decl in earlier.into_iter().rev() {
                    if decl.fkind() != "let_declaration" {
                        continue;
                    }
                    let Some(pattern) = decl.child_by_field_name("pattern") else {
                        continue;
                    };
                    if !pattern_binds(pattern, name, code) {
                        continue;
                    }
                    if pattern.fkind() != "identifier" {
                        return Some(Declared::Pattern {
                            binding: decl,
                            pattern,
                        });
                    }
                    return Some(Declared::Let {
                        ty: decl.child_by_field_name("type"),
                        value: decl.child_by_field_name("value"),
                    });
                }
            }
            "closure_expression" => {
                if p.child_by_field_name("parameters")
                    .is_some_and(|ps| pattern_binds(ps, name, code))
                {
                    return Some(Declared::Opaque);
                }
            }
            "for_expression" | "match_arm" | "let_condition" => {
                if p.child_by_field_name("pattern")
                    .is_some_and(|pat| pattern_binds(pat, name, code))
                {
                    return Some(Declared::Opaque);
                }
            }
            "let_chain"
                if p.named_children(&mut p.walk())
                    .take_while(|part| part.end_byte() <= child.start_byte())
                    .any(|part| {
                        part.fkind() == "let_condition"
                            && part
                                .child_by_field_name("pattern")
                                .is_some_and(|pattern| pattern_binds(pattern, name, code))
                    }) =>
            {
                return Some(Declared::Opaque);
            }
            "if_expression" | "while_expression" => {
                if p.child_by_field_name("consequence")
                    .or_else(|| p.child_by_field_name("body"))
                    == Some(child)
                    && let Some((binding, pattern)) = p
                        .child_by_field_name("condition")
                        .and_then(|condition| conditional_binding(condition, name, code))
                {
                    return Some(Declared::Pattern { binding, pattern });
                }
            }
            "function_item" => {
                let params = p.child_by_field_name("parameters")?;
                let mut c = params.walk();
                for param in params.named_children(&mut c) {
                    if param.fkind() != "parameter" {
                        continue;
                    }
                    let Some(pattern) = param.child_by_field_name("pattern") else {
                        continue;
                    };
                    if pattern_binds(pattern, name, code) {
                        return Some(if pattern.fkind() == "identifier" {
                            Declared::Formal(param.child_by_field_name("type"))
                        } else {
                            Declared::Opaque
                        });
                    }
                }
                return None;
            }
            _ => {}
        }
        child = p;
        cur = p.parent();
    }
    None
}

fn conditional_binding<'t>(
    condition: Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<(Node<'t>, Node<'t>)> {
    let mut cursor = condition.walk();
    condition
        .named_children(&mut cursor)
        .filter(|_| condition.fkind() == "let_chain")
        .chain((condition.fkind() == "let_condition").then_some(condition))
        .filter(|part| part.fkind() == "let_condition")
        .filter_map(|part| {
            let pattern = part.child_by_field_name("pattern")?;
            pattern_binds(pattern, name, code).then_some((part, pattern))
        })
        .last()
}

/// Resolve the local, formal or binding `name` visible at `from`: its
/// annotation, else the initialiser it was bound to.
fn ident_is_connection(from: Node, name: &str, code: &[u8], info: &FileInfo, depth: u32) -> bool {
    match declaration(from, name, code) {
        Some(Declared::Let { ty, value }) => match ty.and_then(|t| text_of(t, code)) {
            Some(ty) => type_is_db_connection(&ty, info.rusqlite),
            None => value.is_some_and(|v| is_db_connection(v, code, info, depth + 1)),
        },
        Some(Declared::Formal(ty)) => ty
            .and_then(|t| text_of(t, code))
            .is_some_and(|ty| type_is_db_connection(&ty, info.rusqlite)),
        Some(Declared::Pattern { binding, pattern }) => sqlite_result(binding, pattern, name, code),
        Some(Declared::Opaque) | None => false,
    }
}

fn sqlite_result(binding: Node, pattern: Node, name: &str, code: &[u8]) -> bool {
    let prove = || {
        if binding.fkind() != "let_condition" || pattern.fkind() != "tuple_struct_pattern" {
            return None;
        }
        let variant = pattern.child_by_field_name("type")?;
        let path = crate::rust_resolve::lexical_module_path(variant, code)?;
        if !matches!(
            path.trim_start_matches("::"),
            "Ok" | "std::result::Result::Ok" | "core::result::Result::Ok"
        ) {
            return None;
        }
        let mut cursor = pattern.walk();
        let mut fields = pattern
            .named_children(&mut cursor)
            .filter(|field| *field != variant && !field.is_extra());
        let identifier = fields.next()?;
        if identifier.fkind() != "identifier"
            || fields.next().is_some()
            || !pattern_binds(identifier, name, code)
        {
            return None;
        }
        binding.child_by_field_name("value")
    };
    prove().is_some_and(super::rust_native_calls::opens_sqlite)
}

/// A query in a let condition still parses its SQL operand before the
/// statement's success or failure decides which branch runs.
pub(super) fn sqlite_query_condition<'t>(condition: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    if condition.fkind() != "let_condition" {
        return None;
    }
    let call = peel_wrappers(condition.child_by_field_name("value")?);
    let function = call.child_by_field_name("function")?;
    let method = function.child_by_field_name("field")?;
    if !matches!(
        super::helpers::node_str(method, code)?,
        "prepare" | "prepare_cached" | "execute" | "execute_batch" | "query_row"
    ) {
        return None;
    }
    let receiver = function.child_by_field_name("value")?;
    if receiver.fkind() != "identifier" {
        return None;
    }
    let name = super::helpers::node_str(receiver, code)?;
    let Declared::Pattern { binding, pattern } = declaration(receiver, name, code)? else {
        return None;
    };
    sqlite_result(binding, pattern, name, code).then_some(call)
}

/// A `std`, `tokio` or `async-std` UDP socket type, under the wrappers
/// [`rust_peel_wrappers`] removes.
fn type_is_udp_socket(type_text: &str) -> bool {
    matches!(
        rust_peel_wrappers(type_text),
        "UdpSocket" | "std::net::UdpSocket" | "tokio::net::UdpSocket" | "async_std::net::UdpSocket"
    )
}

/// Whether the receiver of the method call `call` is a UDP socket: bound by
/// `UdpSocket::bind(..)`, or declared with a UDP socket type.
pub(super) fn udp_socket_receiver(call: Node, code: &[u8]) -> bool {
    call.fkind() == "call_expression"
        && call
            .child_by_field_name("function")
            .filter(|f| f.fkind() == "field_expression")
            .and_then(|f| f.child_by_field_name("value"))
            .is_some_and(|recv| is_udp_socket(recv, code, 0))
}

fn is_udp_socket(expr: Node, code: &[u8], depth: u32) -> bool {
    if depth > 6 {
        return false;
    }
    let expr = peel_wrappers(expr);
    match expr.fkind() {
        "reference_expression" | "unary_expression" => expr
            .child_by_field_name("value")
            .or_else(|| expr.child_by_field_name("argument"))
            .or_else(|| expr.named_child(expr.named_child_count().saturating_sub(1) as u32))
            .is_some_and(|c| is_udp_socket(c, code, depth)),
        "call_expression" => {
            let Some(func) = expr.child_by_field_name("function") else {
                return false;
            };
            match func.fkind() {
                "field_expression" => {
                    func.child_by_field_name("field")
                        .and_then(|f| text_of(f, code))
                        .is_some_and(|m| is_guard_adapter(&m))
                        && func
                            .child_by_field_name("value")
                            .is_some_and(|v| is_udp_socket(v, code, depth + 1))
                }
                "scoped_identifier" => text_of(func, code).is_some_and(|path| {
                    path.strip_suffix("::bind")
                        .is_some_and(|ty| type_is_udp_socket(ty.trim_start_matches("::")))
                }),
                _ => false,
            }
        }
        "identifier" => {
            let Some(name) = text_of(expr, code) else {
                return false;
            };
            match declaration(expr, &name, code) {
                Some(Declared::Let { ty: Some(ty), .. }) | Some(Declared::Formal(Some(ty))) => {
                    text_of(ty, code).is_some_and(|t| type_is_udp_socket(&t))
                }
                Some(Declared::Let { ty: None, value }) => {
                    value.is_some_and(|v| is_udp_socket(v, code, depth + 1))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::{fast_kind, rust_native_calls};
    use std::collections::BTreeMap;

    #[test]
    fn earlier_let_conditions_shadow_imports_in_the_same_chain() {
        let src = br#"
            use remote::normalize;
            fn check(value: &str) {
                if let Some(normalize) = local_callback() && normalize(value) {}
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let _kinds = fast_kind::install(&tree.language(), "rust");
        let mut nodes = vec![tree.root_node()];
        while let Some(node) = nodes.pop() {
            if node.fkind() == "call_expression"
                && let Some(callee) = node.child_by_field_name("function")
                && callee.utf8_text(src) == Ok("normalize")
            {
                assert!(matches!(
                    declaration(callee, "normalize", src),
                    Some(Declared::Opaque)
                ));
                return;
            }
            nodes.extend(node.named_children(&mut node.walk()));
        }
        panic!("missing call in let chain");
    }

    #[test]
    fn sqlite_connection_is_in_scope_after_matching_ok() {
        let src = br#"
            use sql::Connection as Sqlite;
            fn check() {
                let conn = Other::new();
                if let Ok(conn) = Sqlite::open_in_memory() {
                    if let Ok(statement) = conn.prepare("SELECT 1") {}
                    if let Some(Wrapper { conn }) = other() {
                        conn.prepare("shorthand");
                    }
                    let r#conn = Other::new();
                    conn.prepare("raw shadow");
                } else {
                    conn.prepare("alternate");
                }
                if let Ok(conn) = Other::open() {
                    conn.prepare("lookalike");
                }
                conn.prepare("outside");
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let _kinds = fast_kind::install(&tree.language(), "rust");
        let packages = BTreeMap::from([("sql".to_owned(), Some("rusqlite".to_owned()))]);
        let _calls = rust_native_calls::Scope::enter(tree.root_node(), src, Some(&packages));
        populate(&tree, src);
        let mut nodes = vec![tree.root_node()];
        let mut typed = Vec::new();
        let mut conditions = Vec::new();
        while let Some(node) = nodes.pop() {
            if node.fkind() == "call_expression"
                && call_receiver_decl_type(node, src) == Some(TypeKind::DatabaseConnection)
            {
                typed.push(node.utf8_text(src).unwrap());
            }
            if let Some(call) = sqlite_query_condition(node, src) {
                conditions.push(call.utf8_text(src).unwrap());
            }
            nodes.extend(node.named_children(&mut node.walk()));
        }
        clear();
        assert_eq!(typed, [r#"conn.prepare("SELECT 1")"#]);
        assert_eq!(conditions, typed);
    }
}
