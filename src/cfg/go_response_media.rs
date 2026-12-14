//! Go `net/http` writes whose response carries a literal non-HTML media type.
//!
//! net/http takes the header snapshot when the response is committed (the
//! first `WriteHeader` or body write) and sniffs the body only when no
//! `Content-Type` was set.  A handler that sets `Content-Type` to a literal
//! type a browser does not render as a document (`text/plain`,
//! `application/json`, ...) before it commits, and changes it on no path
//! after that, sends every later body write with that type, so the write is
//! not an HTML sink.
//!
//! [`mark`] proves this once per function body with a forward must analysis
//! over the body CFG and sets [`super::NodeInfo::non_html_response_write`]
//! on each proven write.  It only tries when every mention of the
//! `http.ResponseWriter` formal in the function is one of the operations
//! [`operation`] knows, outside closures, `defer` and `go`.  A header map
//! handle `h := w.Header()` is followed when every later mention of `h` in
//! its scope calls a header method; the same name outside that scope is
//! another variable.  A copy, a helper call, any other use of
//! a handle or a capture can change the header unseen, so any other mention
//! withdraws the proof for the whole body.
//! The proof assumes the writer arrives uncommitted, which holds for a
//! function with the `http.HandlerFunc` shape that net/http calls.  A
//! function the same file calls directly gets no proof, and summaries and
//! inline analysis keep the label (see the taint emission gate).

use super::fast_kind::FastKind;
use super::go_http::{is_writer_type, only_child, selector_call, string_literal};
use super::helpers::non_html_media_type;
use super::imports::GoImport;
use super::{BodyCfg, Cap, DataLabel, go_import_at, go_imports};
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tree_sitter::Node;

/// Effect of one writer operation on the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    /// `Header().Get` / `Values`, or a header other than `Content-Type`.
    Keep,
    /// `Content-Type` set to a literal non-HTML media type.
    NonHtmlType,
    /// Any other change that may reach `Content-Type`.
    OtherType,
    /// `WriteHeader`, `io.Copy(w, ..)`: commits without an HTML sink.
    Commit,
    /// A body write that carries the HTML sink label, then commits.
    Write,
    /// `http.Error`: sets `text/plain` unless committed, then commits.
    Error,
}

/// Forward state at a program point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Media {
    /// Every path set a non-HTML type that the response kept.
    non_html: bool,
    /// Some path may have committed the response.
    committed: bool,
}

impl Media {
    fn join(self, other: Media) -> Media {
        Media {
            non_html: self.non_html && other.non_html,
            committed: self.committed || other.committed,
        }
    }

    fn apply(self, op: Op) -> Media {
        match op {
            Op::Keep => self,
            // A header change after the commit is ignored; before it, it holds.
            Op::NonHtmlType => Media {
                non_html: self.non_html || !self.committed,
                ..self
            },
            Op::OtherType => Media {
                non_html: false,
                ..self
            },
            Op::Commit | Op::Write => Media {
                committed: true,
                ..self
            },
            Op::Error => Media {
                non_html: self.non_html || !self.committed,
                committed: true,
            },
        }
    }
}

fn text<'c>(node: Node, code: &'c [u8]) -> Option<&'c str> {
    node.utf8_text(code).ok()
}

/// Effect of a `w.Header().<method>(..)` call.
fn header_op(method: &str, call: Node, code: &[u8]) -> Option<Op> {
    let args = call.child_by_field_name("arguments")?;
    let key = || {
        args.named_child(0)
            .and_then(|k| string_literal(k, code))
            .map(|k| k.eq_ignore_ascii_case("content-type"))
    };
    Some(match (method, args.named_child_count()) {
        ("Get" | "Values", 1) => Op::Keep,
        ("Set", 2) => match key() {
            Some(false) => Op::Keep,
            Some(true)
                if args
                    .named_child(1)
                    .and_then(|v| string_literal(v, code))
                    .is_some_and(non_html_media_type) =>
            {
                Op::NonHtmlType
            }
            _ => Op::OtherType,
        },
        ("Add", 2) | ("Del", 1) => match key() {
            Some(false) => Op::Keep,
            _ => Op::OtherType,
        },
        _ => return None,
    })
}

/// The call and effect of one mention of the writer, or `None` when the
/// mention can change or expose the response in a way the analysis does not
/// follow.
fn operation<'t>(id: Node<'t>, imports: &[GoImport], code: &[u8]) -> Option<(Node<'t>, Op)> {
    let parent = id.parent()?;
    match parent.fkind() {
        "selector_expression" if parent.child_by_field_name("operand") == Some(id) => {
            let call = parent.parent()?;
            if call.fkind() != "call_expression"
                || call.child_by_field_name("function") != Some(parent)
            {
                return None;
            }
            match text(parent.child_by_field_name("field")?, code)? {
                "Write" | "WriteString" => Some((call, Op::Write)),
                "WriteHeader" => Some((call, Op::Commit)),
                "Header" => {
                    if call.child_by_field_name("arguments")?.named_child_count() != 0 {
                        return None;
                    }
                    let outer = call.parent()?;
                    let header_call = outer.parent()?;
                    if outer.fkind() != "selector_expression"
                        || header_call.fkind() != "call_expression"
                        || header_call.child_by_field_name("function") != Some(outer)
                    {
                        return None;
                    }
                    let method = text(outer.child_by_field_name("field")?, code)?;
                    Some((header_call, header_op(method, header_call, code)?))
                }
                _ => None,
            }
        }
        "argument_list" if parent.named_child(0) == Some(id) => {
            let call = parent.parent()?;
            let (pkg, func) = selector_call(call, code)?;
            let name = text(pkg, code)?;
            if pkg.fkind() != "identifier" || crate::labels::go_name_bound_locally(pkg, name, code)
            {
                return None;
            }
            let path = imports.iter().find(|i| i.name == name)?.path.as_str();
            let op = match (path, func) {
                ("fmt", "Fprint" | "Fprintf" | "Fprintln") | ("io", "WriteString") => Op::Write,
                ("io", "Copy" | "CopyN" | "CopyBuffer") => Op::Commit,
                ("net/http", "Error") => Op::Error,
                _ => return None,
            };
            Some((call, op))
        }
        _ => None,
    }
}

/// The one `http.ResponseWriter` formal of a function that also takes a
/// `*http.Request`.
fn writer_formal<'c>(function: Node, code: &'c [u8]) -> Option<&'c str> {
    let parameters = function.child_by_field_name("parameters")?;
    let mut writer = None;
    let mut request = false;
    for decl in parameters.named_children(&mut parameters.walk()) {
        if decl.fkind() != "parameter_declaration" {
            continue;
        }
        let Some(ty) = decl.child_by_field_name("type") else {
            continue;
        };
        let names: Vec<_> = decl
            .children_by_field_name("name", &mut decl.walk())
            .collect();
        if is_writer_type(ty, code).is_some() {
            for name in names {
                if writer.replace(text(name, code)?).is_some() {
                    return None;
                }
            }
        } else if ty.fkind() == "pointer_type"
            && let Some(inner) = only_child(ty)
            && inner.fkind() == "qualified_type"
            && inner
                .child_by_field_name("name")
                .and_then(|n| text(n, code))
                == Some("Request")
            && inner
                .child_by_field_name("package")
                .and_then(|p| go_import_at(p, code))
                .is_some_and(|i| i.path == "net/http")
        {
            request = true;
        }
    }
    writer.filter(|w| request && *w != "_")
}

/// Facts about the whole file, gathered once when a body first needs them.
struct FileFacts<'c> {
    /// Functions called by name (`serve(w, r)`).
    called: BTreeSet<&'c str>,
    /// Methods called with a named argument (`h.serve(w, r)`).
    called_methods: BTreeSet<&'c str>,
    /// Call names of the file's functions that take an `http.ResponseWriter`.
    writer_takers: BTreeSet<&'c str>,
}

impl<'c> FileFacts<'c> {
    fn new(root: Node, code: &'c [u8]) -> Self {
        let mut facts = FileFacts {
            called: BTreeSet::new(),
            called_methods: BTreeSet::new(),
            writer_takers: BTreeSet::new(),
        };
        for node in crate::patterns::go_jwt::descendants(root) {
            match node.fkind() {
                "call_expression" => {
                    let Some(name) = callee_name(node, code) else {
                        continue;
                    };
                    match node.child_by_field_name("function").map(|f| f.fkind()) {
                        Some("identifier") => {
                            facts.called.insert(name);
                        }
                        _ if passes_a_value(node) => {
                            facts.called_methods.insert(name);
                        }
                        _ => {}
                    }
                }
                "function_declaration" | "method_declaration" | "func_literal"
                    if takes_writer(node, code) =>
                {
                    if let Some(name) = call_name(node, code) {
                        facts.writer_takers.insert(name);
                    }
                }
                _ => {}
            }
        }
        facts
    }
}

/// The identifier or selector field a call names its callee by.
fn callee_name<'c>(call: Node, code: &'c [u8]) -> Option<&'c str> {
    let callee = call.child_by_field_name("function")?;
    match callee.fkind() {
        "identifier" => text(callee, code),
        "selector_expression" => text(callee.child_by_field_name("field")?, code),
        _ => None,
    }
}

fn takes_writer(function: Node, code: &[u8]) -> bool {
    function
        .child_by_field_name("parameters")
        .is_some_and(|parameters| {
            parameters
                .named_children(&mut parameters.walk())
                .filter_map(|decl| decl.child_by_field_name("type"))
                .any(|ty| is_writer_type(ty, code).is_some())
        })
}

/// Whether a call nested in the arguments of `write` may write a response
/// of its own.  The taint engine reports such a statement at the outer
/// write, so a proof for the outer write would hide the inner one.
fn nests_another_write(write: Node, facts: &FileFacts, code: &[u8]) -> bool {
    let Some(args) = write.child_by_field_name("arguments") else {
        return true;
    };
    crate::patterns::go_jwt::descendants(args)
        .filter(|n| n.fkind() == "call_expression")
        .any(|call| {
            let Some(callee) = call.child_by_field_name("function") else {
                return true;
            };
            match callee.fkind() {
                // Conversions such as `[]byte(s)`.
                "slice_type" | "array_type" => false,
                "identifier" | "selector_expression" => {
                    callee_name(call, code).is_none_or(|name| {
                        WRITE_CALLS.contains(&name)
                            || (facts.writer_takers.contains(name) && passes_a_value(call))
                    })
                }
                _ => true,
            }
        })
}

/// Whether a call passes a named value, which could be a writer.
fn passes_a_value(call: Node) -> bool {
    call.child_by_field_name("arguments").is_some_and(|args| {
        args.named_children(&mut args.walk())
            .any(|a| matches!(a.fkind(), "identifier" | "selector_expression"))
    })
}

/// Methods and package functions that write to a writer they are given.
const WRITE_CALLS: &[&str] = &[
    "Write",
    "WriteString",
    "WriteHeader",
    "WriteTo",
    "ReadFrom",
    "Fprint",
    "Fprintf",
    "Fprintln",
    "Copy",
    "CopyN",
    "CopyBuffer",
    "Execute",
    "ExecuteTemplate",
    "Encode",
];

/// The name a direct call to `function` would use: the declared name, or
/// the variable a function literal is bound to (`serve := func(..) {..}`).
fn call_name<'c>(function: Node, code: &'c [u8]) -> Option<&'c str> {
    if function.fkind() != "func_literal" {
        return text(function.child_by_field_name("name")?, code);
    }
    let values = function
        .parent()
        .filter(|p| p.fkind() == "expression_list")?;
    let index = values
        .named_children(&mut values.walk())
        .position(|v| v == function)?;
    let binding = values.parent()?;
    let names: Vec<Node> = match binding.fkind() {
        "short_var_declaration" | "assignment_statement"
            if binding.child_by_field_name("right") == Some(values) =>
        {
            let left = binding.child_by_field_name("left")?;
            left.named_children(&mut left.walk()).collect()
        }
        "var_spec" if binding.child_by_field_name("value") == Some(values) => binding
            .children_by_field_name("name", &mut binding.walk())
            .collect(),
        _ => return None,
    };
    names
        .get(index)
        .filter(|n| n.fkind() == "identifier")
        .and_then(|n| text(*n, code))
}

/// Every operation on the writer in `function`, or `None` when one mention
/// is not a known operation or the body has jumps the CFG may not follow.
fn operations<'t>(
    function: Node<'t>,
    writer: &str,
    imports: &[GoImport],
    code: &[u8],
) -> Option<Vec<(Node<'t>, Op)>> {
    let body = function.child_by_field_name("body")?;
    let mut ops = Vec::new();
    for node in crate::patterns::go_jwt::descendants(body) {
        match node.fkind() {
            "goto_statement" | "labeled_statement" => return None,
            "identifier" if text(node, code) == Some(writer) => {}
            _ => continue,
        }
        let nested = std::iter::successors(node.parent(), |n| n.parent())
            .take_while(|n| *n != function)
            .any(|n| {
                matches!(
                    n.fkind(),
                    "func_literal" | "defer_statement" | "go_statement"
                )
            });
        if nested {
            return None;
        }
        if let Some(handle) = header_handle(node, code) {
            ops.extend(handle_operations(function, handle, code)?);
            continue;
        }
        ops.push(operation(node, imports, code)?);
    }
    Some(ops)
}

/// The name `h` of a header map handle `h := w.Header()` taken from the
/// writer mention `id`.
fn header_handle<'t>(id: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let selector = id.parent().filter(|p| p.fkind() == "selector_expression")?;
    if selector.child_by_field_name("operand") != Some(id)
        || text(selector.child_by_field_name("field")?, code) != Some("Header")
    {
        return None;
    }
    let call = selector.parent().filter(|c| {
        c.fkind() == "call_expression" && c.child_by_field_name("function") == Some(selector)
    })?;
    if call.child_by_field_name("arguments")?.named_child_count() != 0 {
        return None;
    }
    let values = call.parent().filter(|v| v.fkind() == "expression_list")?;
    let declaration = values
        .parent()
        .filter(|d| d.fkind() == "short_var_declaration")?;
    if declaration.child_by_field_name("right") != Some(values) || only_child(values) != Some(call)
    {
        return None;
    }
    only_child(declaration.child_by_field_name("left")?)
        .filter(|n| n.fkind() == "identifier" && text(*n, code) != Some("_"))
}

/// The header operations through the handle `name`.  Every mention of the
/// name inside the declaring scope must be a header method call on it, after
/// its declaration, or no proof is possible.  A mention outside that scope
/// names another variable, such as a handle of the same name in a sibling
/// branch, and is left to its own proof.
fn handle_operations<'t>(
    function: Node<'t>,
    name: Node<'t>,
    code: &[u8],
) -> Option<Vec<(Node<'t>, Op)>> {
    let declaration = name.parent()?.parent()?;
    let mut scope = declaration.parent()?;
    // A `for` initializer is also visible in the loop body, a sibling of its clause.
    if scope.fkind() == "for_clause" {
        scope = scope.parent()?;
    }
    let spelling = text(name, code)?;
    let mut ops = Vec::new();
    for node in crate::patterns::go_jwt::descendants(function) {
        if node == name || node.fkind() != "identifier" || text(node, code) != Some(spelling) {
            continue;
        }
        if !std::iter::successors(node.parent(), |n| n.parent()).any(|n| n == scope) {
            continue;
        }
        if node.start_byte() < declaration.end_byte()
            || std::iter::successors(node.parent(), |n| n.parent())
                .take_while(|n| *n != function)
                .any(|n| {
                    matches!(
                        n.fkind(),
                        "func_literal" | "defer_statement" | "go_statement"
                    )
                })
        {
            return None;
        }
        let selector = node
            .parent()
            .filter(|p| p.fkind() == "selector_expression")?;
        let call = selector.parent().filter(|c| {
            c.fkind() == "call_expression" && c.child_by_field_name("function") == Some(selector)
        })?;
        if selector.child_by_field_name("operand") != Some(node) {
            return None;
        }
        let method = text(selector.child_by_field_name("field")?, code)?;
        ops.push((call, header_op(method, call, code)?));
    }
    Some(ops)
}

/// Spans a CFG node for `call` may carry: the call itself, its expression
/// statement, or an assignment whose only right-hand value it is.
fn statement_spans(call: Node) -> [Option<(usize, usize)>; 2] {
    let span = |n: Node| Some((n.start_byte(), n.end_byte()));
    let statement = call.parent().and_then(|p| match p.fkind() {
        "expression_statement" => span(p),
        "expression_list" if p.named_child_count() == 1 => p
            .parent()
            .filter(|s| {
                matches!(s.fkind(), "assignment_statement" | "short_var_declaration")
                    && s.child_by_field_name("right") == Some(p)
            })
            .and_then(span),
        _ => None,
    });
    [span(call), statement]
}

/// The proven writes of one body.
fn proven_writes(body: &BodyCfg, ops: &[(Node, Op)], code: &[u8]) -> Option<Vec<NodeIndex>> {
    let graph = &body.graph;
    let mut by_span: BTreeMap<(usize, usize), Vec<NodeIndex>> = BTreeMap::new();
    for idx in graph.node_indices() {
        if graph[idx].call.callee.is_some() {
            by_span.entry(graph[idx].ast.span).or_default().push(idx);
        }
    }
    // Every operation must have exactly one node of its own.
    let mut node_ops: BTreeMap<NodeIndex, Op> = BTreeMap::new();
    for &(call, op) in ops {
        let callee = text(call.child_by_field_name("function")?, code)?;
        let found: BTreeSet<NodeIndex> = statement_spans(call)
            .into_iter()
            .flatten()
            .filter_map(|span| by_span.get(&span))
            .flatten()
            .copied()
            .filter(|&idx| {
                let meta = &graph[idx].call;
                meta.callee.as_deref() == Some(callee)
                    || meta.outer_callee.as_deref() == Some(callee)
            })
            .collect();
        let mut found = found.into_iter();
        let (Some(idx), None) = (found.next(), found.next()) else {
            return None;
        };
        if node_ops.insert(idx, op).is_some() {
            return None;
        }
    }

    // Forward must analysis; unreached nodes have no state.
    let mut states: Vec<Option<Media>> = vec![None; graph.node_count()];
    let mut queued = vec![false; graph.node_count()];
    let mut work = VecDeque::from([body.entry]);
    states[body.entry.index()] = Some(Media {
        non_html: false,
        committed: false,
    });
    queued[body.entry.index()] = true;
    while let Some(idx) = work.pop_front() {
        queued[idx.index()] = false;
        let Some(state) = states[idx.index()] else {
            continue;
        };
        let out = node_ops.get(&idx).map_or(state, |&op| state.apply(op));
        for next in graph.neighbors_directed(idx, Direction::Outgoing) {
            let slot = &mut states[next.index()];
            let joined = slot.map_or(out, |s| s.join(out));
            if *slot != Some(joined) {
                *slot = Some(joined);
                if !queued[next.index()] {
                    queued[next.index()] = true;
                    work.push_back(next);
                }
            }
        }
    }
    Some(
        node_ops
            .into_iter()
            .filter(|&(idx, op)| op == Op::Write && states[idx.index()].is_some_and(|s| s.non_html))
            .map(|(idx, _)| idx)
            .collect(),
    )
}

pub(super) fn mark(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let imports = go_imports(root, code);
    let mut facts: Option<FileFacts> = None;
    for body in bodies {
        let graph = &body.graph;
        // Only bodies that set a header or call `http.Error` and hold an
        // HTML sink can gain a proof.
        let candidate = graph.node_weights().any(|n| {
            n.call
                .callee
                .as_deref()
                .is_some_and(|c| c.ends_with(".Set") || c.ends_with(".Error"))
        }) && graph.node_weights().any(|n| {
            n.taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE)))
        });
        if !candidate {
            continue;
        }
        let (start, end) = body.meta.span;
        let Some(function) = root.descendant_for_byte_range(start, end).filter(|f| {
            matches!(
                f.fkind(),
                "function_declaration" | "method_declaration" | "func_literal"
            )
        }) else {
            continue;
        };
        let Some(writer) = writer_formal(function, code) else {
            continue;
        };
        let facts = facts.get_or_insert_with(|| FileFacts::new(root, code));
        // A function the file calls directly may get a writer its caller
        // already committed.
        let called = if function.fkind() == "method_declaration" {
            &facts.called_methods
        } else {
            &facts.called
        };
        if call_name(function, code).is_some_and(|name| called.contains(name)) {
            continue;
        }
        let Some(mut ops) = operations(function, writer, &imports, code) else {
            continue;
        };
        // Such a write still commits the response but is not proven.
        for (call, op) in &mut ops {
            if *op == Op::Write && nests_another_write(*call, facts, code) {
                *op = Op::Commit;
            }
        }
        let Some(writes) = proven_writes(body, &ops, code) else {
            continue;
        };
        for idx in writes {
            body.graph[idx].non_html_response_write = true;
        }
    }
}
