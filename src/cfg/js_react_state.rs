//! React effects can update the text a component reads on its next render.
use super::helpers::{node_str, single_binding_name_value, unwrap_ts_expression_wrappers};
use super::js_host_guard::{arguments, descendants, member, sole_argument, string_literal};
use super::js_http_route_proof::h3::value_binding_region;
use super::{BodyCfg, NodeInfo, StmtKind};
use crate::cfg_analysis::dominators::{compute_post_dominators, dominates};
use crate::labels::DataLabel;
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use std::collections::{BTreeMap, HashMap, HashSet};
use tree_sitter::{Node, Tree};

struct Hooks<'a> {
    code: &'a [u8],
    bindings: HashMap<&'a str, Vec<(Node<'a>, Node<'a>)>>,
    namespaces: HashSet<(usize, usize)>,
}

impl<'a> Hooks<'a> {
    fn binding(&self, site: Node<'a>) -> Option<Node<'a>> {
        let declarations = self.bindings.get(node_str(site, self.code)?)?;
        declarations
            .iter()
            .filter(|(region, _)| {
                region.start_byte() <= site.start_byte() && site.end_byte() <= region.end_byte()
            })
            .min_by_key(|(region, _)| region.end_byte() - region.start_byte())
            .map(|&(_, binding)| binding)
    }

    fn calls(&self, call: Node<'a>, name: &str) -> bool {
        if call.kind() != "call_expression" {
            return false;
        }
        let Some(callee) = call.child_by_field_name("function") else {
            return false;
        };
        let (local, qualified) = if let Some((object, method)) = member(callee, self.code) {
            if method != name {
                return false;
            }
            if self
                .namespaces
                .contains(&(call.start_byte(), call.end_byte()))
            {
                return true;
            }
            (object, true)
        } else {
            (callee, false)
        };
        if local.kind() != "identifier" {
            return false;
        }
        let Some(binding) = self.binding(local) else {
            return false;
        };
        let Some(import) = binding.parent() else {
            return false;
        };
        let export = if qualified {
            import.kind() == "namespace_import"
                || (import.kind() == "import_clause"
                    && super::js_host_guard::namespace_uses_are_calls(
                        binding,
                        node_str(local, self.code).unwrap_or_default(),
                        self.code,
                    ))
        } else {
            import.kind() == "import_specifier"
                && import
                    .child_by_field_name("name")
                    .and_then(|n| node_str(n, self.code))
                    == Some(name)
        };
        export
            && std::iter::successors(Some(import), |n| n.parent())
                .find(|n| n.kind() == "import_statement")
                .and_then(|n| n.child_by_field_name("source"))
                .and_then(|n| string_literal(n, self.code))
                == Some("react")
    }

    fn state(&self, decl: Node<'a>) -> Option<(Node<'a>, Node<'a>)> {
        let (pattern, call) = single_binding_name_value(decl)?;
        if pattern.kind() != "array_pattern"
            || !self.calls(call, "useState")
            || pattern
                .parent()?
                .parent()?
                .child_by_field_name("kind")?
                .kind()
                != "const"
            || sole_argument(call)?.kind() != "string"
        {
            return None;
        }
        let parts: smallvec::SmallVec<[_; 6]> = pattern
            .children(&mut pattern.walk())
            .filter(|n| !n.is_extra())
            .collect();
        let ([_, state, _, setter, _] | [_, state, _, setter, _, _]) = parts.as_slice() else {
            return None;
        };
        if state.kind() != "identifier" || setter.kind() != "identifier" {
            return None;
        }
        Some((*state, *setter))
    }

    fn callback(&self, call: Node<'a>) -> Option<Node<'a>> {
        if !self.calls(call, "useEffect")
            || !super::js_template_compilers::can_evaluate(call, self.code)
        {
            return None;
        }
        let value = unwrap_ts_expression_wrappers(*arguments(call)?.first()?);
        let callback = if value.kind() == "identifier" {
            let binding = self.binding(value)?;
            let decl = binding.parent()?;
            match decl.kind() {
                "function_declaration"
                    if !descendants(decl.parent()?).any(|n| {
                        n.kind() == "identifier"
                            && self.binding(n) == Some(binding)
                            && super::js_http_route_proof::h3::write_target(n)
                    }) =>
                {
                    decl
                }
                "variable_declarator"
                    if decl.child_by_field_name("name") == Some(binding)
                        && decl.parent()?.child_by_field_name("kind")?.kind() == "const"
                        && decl.end_byte() <= call.start_byte() =>
                {
                    decl.child_by_field_name("value")?
                }
                _ => return None,
            }
        } else {
            value
        };
        matches!(
            callback.kind(),
            "function_declaration" | "arrow_function" | "function_expression"
        )
        .then_some(callback)
    }

    fn location(&self, read: Node<'a>) -> bool {
        let Some((receiver, "hash" | "search" | "href")) = member(read, self.code) else {
            return false;
        };
        let global = if let Some((obj, "location")) = member(receiver, self.code) {
            if node_str(obj, self.code) != Some("window") {
                return false;
            }
            obj
        } else {
            if node_str(receiver, self.code) != Some("location") {
                return false;
            }
            receiver
        };
        global.kind() == "identifier" && self.binding(global).is_none()
    }
}

struct Cell<'a> {
    body: usize,
    node: NodeIndex,
    read: Node<'a>,
    inputs: Vec<String>,
}

fn call_at(node: Node) -> Option<Node> {
    let call = if node.kind() == "expression_statement" {
        node.named_child(0)?
    } else {
        node
    };
    (call.kind() == "call_expression").then_some(call)
}

pub(super) fn mark<'a>(bodies: &mut [BodyCfg], tree: &'a Tree, code: &'a [u8]) {
    if std::str::from_utf8(code)
        .is_ok_and(|source| !source.contains("useState") || !source.contains("useEffect"))
    {
        return;
    }
    let root = tree.root_node();
    let mut hooks = Hooks {
        code,
        bindings: HashMap::new(),
        namespaces: super::js_package_calls::namespace_calls(
            tree,
            code,
            "react",
            &["useState", "useEffect"],
            false,
        )
        .unwrap_or_default(),
    };
    for n in descendants(root) {
        if matches!(
            n.kind(),
            "identifier" | "type_identifier" | "shorthand_property_identifier_pattern"
        ) && let Some(scope) = value_binding_region(n, code)
            && let Some(name) = node_str(n, code)
        {
            hooks.bindings.entry(name).or_default().push((scope, n));
        }
    }
    let mut cells = BTreeMap::new();
    for (index, body) in bodies.iter().enumerate().skip(1) {
        for node in body.graph.node_indices() {
            let info = &body.graph[node];
            if info.taint.extra_defines.is_empty() {
                continue;
            }
            let (start, end) = info.ast.span;
            if let Some((read, setter)) = root
                .descendant_for_byte_range(start, end)
                .and_then(|n| hooks.state(n))
                && info.taint.defines.as_deref() == node_str(read, code)
            {
                cells.insert(
                    setter.start_byte(),
                    Cell {
                        body: index,
                        node,
                        read,
                        inputs: Vec::new(),
                    },
                );
            }
        }
    }
    if cells.is_empty() {
        return;
    }
    let mut registrations = Vec::new();
    let mut postdom = HashMap::new();
    let body_by_span: HashMap<_, _> = bodies
        .iter()
        .enumerate()
        .map(|(i, b)| (b.meta.span, i))
        .collect();
    for (owner, body) in bodies.iter().enumerate().skip(1) {
        let dead = dead_branch_edges(body, root, hooks.code);
        let graph =
            petgraph::visit::EdgeFiltered::from_fn(&body.graph, |e| !dead.contains(&e.id()));
        let mut visit = petgraph::visit::Dfs::new(&graph, body.entry);
        while let Some(at) = visit.next(&graph) {
            let info = &body.graph[at];
            if info.kind != StmtKind::Call {
                continue;
            }
            let (start, end) = info.ast.span;
            if let Some(call) = root.descendant_for_byte_range(start, end).and_then(call_at)
                && let Some(callback) = hooks.callback(call)
                && let Some(&target) =
                    body_by_span.get(&(callback.start_byte(), callback.end_byte()))
            {
                postdom
                    .entry(owner)
                    .or_insert_with(|| compute_post_dominators(&body.graph));
                registrations.push((call, owner, target, at));
            }
        }
    }
    // Effects registered in one render flush in registration order. Only a later
    // replacement that runs after every activation can erase an earlier value.
    registrations.sort_by_key(|(call, _, _, _)| std::cmp::Reverse(call.start_byte()));
    let mut replacements: HashMap<usize, Vec<(NodeIndex, Schedule)>> = HashMap::new();
    for (call, owner, target, at) in registrations {
        let schedule = schedule(call, &hooks);
        let writes = last_writes(&bodies[target], root, &hooks, &cells, owner);
        for (setter, (stores, always_replaces)) in writes {
            let cell = cells.get_mut(&setter).unwrap();
            let erased = replacements.get(&setter).is_some_and(|later| {
                later.iter().any(|(next, active)| {
                    postdom[&owner]
                        .as_ref()
                        .is_some_and(|d| dominates(d, *next, at))
                        && (schedule == Schedule::Mount
                            || *active == Schedule::Always
                            || (schedule != Schedule::Unknown && schedule == *active))
                })
            });
            if !erased {
                for (at, mut value) in stores {
                    let key = format!("@react-state-{setter}-{}-{}", call.start_byte(), at.index());
                    value.taint.defines = Some(key.clone());
                    value.cross_body_operand = super::CrossBodyOperand::Export;
                    bodies[target].insert_after(at, value);
                    cell.inputs.push(key);
                }
            }
            if always_replaces {
                replacements
                    .entry(setter)
                    .or_default()
                    .push((at, schedule.clone()));
            }
        }
    }
    for cell in cells.into_values().filter(|cell| !cell.inputs.is_empty()) {
        let body = &mut bodies[cell.body];
        let mut read = NodeInfo {
            ast: body.graph[cell.node].ast.clone(),
            cross_body_operand: super::CrossBodyOperand::StateRead,
            ..Default::default()
        };
        let name = node_str(cell.read, code).unwrap();
        read.taint.defines = Some(
            if hooks.bindings[name].iter().any(|(scope, binding)| {
                *binding != cell.read
                    && body.meta.span.0 <= scope.start_byte()
                    && scope.end_byte() <= body.meta.span.1
            }) {
                // The ordinary SSA name can be overwritten by a block-local declaration.
                // Read the captured state through its lexical identity on this render.
                let alias = format!("@react-read-{}", cell.read.start_byte());
                for info in body.graph.node_weights_mut().filter(|n| {
                    n.taint.uses.iter().any(|u| u == name)
                        || n.call.arg_uses.iter().flatten().any(|u| u == name)
                }) {
                    let (start, end) = info.ast.span;
                    let Some(ast) = root.descendant_for_byte_range(start, end) else {
                        continue;
                    };
                    let mut references = descendants(ast)
                        .filter(|n| n.kind() == "identifier" && node_str(*n, code) == Some(name));
                    if references
                        .next()
                        .is_some_and(|n| hooks.binding(n) == Some(cell.read))
                        && references.all(|n| hooks.binding(n) == Some(cell.read))
                    {
                        for operand in info
                            .taint
                            .uses
                            .iter_mut()
                            .chain(info.call.arg_uses.iter_mut().flatten())
                            .chain(info.call.sink_reaching_uses.iter_mut().flatten())
                            .chain(info.call.receiver.iter_mut())
                        {
                            if operand == name {
                                operand.clone_from(&alias);
                            }
                        }
                    }
                }
                alias
            } else {
                name.to_owned()
            },
        );
        read.taint.uses = vec![name.to_owned()];
        read.taint.uses.extend(cell.inputs);
        body.insert_after(cell.node, read);
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Schedule {
    Always,
    Mount,
    Bindings(Vec<usize>),
    Unknown,
}

fn schedule(call: Node, hooks: &Hooks) -> Schedule {
    let Some(args) = arguments(call) else {
        return Schedule::Unknown;
    };
    let [_, deps] = args.as_slice() else {
        return Schedule::Always;
    };
    if deps.kind() != "array" {
        return Schedule::Unknown;
    }
    let mut bindings = Vec::new();
    for dep in deps
        .named_children(&mut deps.walk())
        .filter(|n| !n.is_extra())
    {
        if matches!(dep.kind(), "string" | "number" | "null" | "true" | "false") {
            continue;
        }
        let Some(binding) = hooks.binding(dep).filter(|_| dep.kind() == "identifier") else {
            return Schedule::Unknown;
        };
        let Some(scope) = value_binding_region(binding, hooks.code) else {
            return Schedule::Unknown;
        };
        if descendants(scope).any(|n| {
            n.kind() == "identifier"
                && hooks.binding(n) == Some(binding)
                && super::js_http_route_proof::h3::write_target(n)
        }) {
            return Schedule::Unknown;
        }
        bindings.push(binding.start_byte());
    }
    if bindings.is_empty() {
        Schedule::Mount
    } else {
        Schedule::Bindings(bindings)
    }
}

// Constant branch edges left in the CFG cannot carry a state update.
fn dead_branch_edges<'a>(
    body: &BodyCfg,
    root: Node<'a>,
    code: &'a [u8],
) -> HashSet<petgraph::graph::EdgeIndex> {
    let mut dead = HashSet::new();
    for node in body
        .graph
        .node_indices()
        .filter(|&n| body.graph[n].kind == StmtKind::If)
    {
        let (start, end) = body.graph[node].ast.span;
        if let Some(test) = root
            .descendant_for_byte_range(start, end)
            .and_then(|n| n.child_by_field_name("condition"))
            && let Some(truth) = super::js_template_compilers::literal_truth(test, code)
        {
            let excluded = if truth {
                super::EdgeKind::False
            } else {
                super::EdgeKind::True
            };
            dead.extend(
                body.graph
                    .edges(node)
                    .filter(|e| *e.weight() == excluded)
                    .map(|e| e.id()),
            );
        }
    }
    dead
}

struct Write {
    value: Option<NodeInfo>,
    replacement: bool,
}

type LastWrites = BTreeMap<usize, (Vec<(NodeIndex, NodeInfo)>, bool)>;

fn last_writes<'a>(
    body: &BodyCfg,
    root: Node<'a>,
    hooks: &Hooks<'a>,
    cells: &BTreeMap<usize, Cell>,
    owner: usize,
) -> LastWrites {
    let mut sources = HashMap::new();
    for info in body.graph.node_weights() {
        if let Some(label) = info
            .taint
            .labels
            .iter()
            .find(|l| matches!(l, DataLabel::Source(_)))
        {
            let (start, end) = info.ast.span;
            if let Some(ast) = root.descendant_for_byte_range(start, end) {
                let read = single_binding_name_value(ast).map_or(ast, |(_, value)| value);
                let read = unwrap_ts_expression_wrappers(read);
                sources.insert((read.start_byte(), read.end_byte()), *label);
                if let Some(arg) = call_at(ast)
                    .and_then(sole_argument)
                    .map(unwrap_ts_expression_wrappers)
                    && hooks.location(arg)
                {
                    sources.insert((arg.start_byte(), arg.end_byte()), *label);
                }
            }
        }
    }
    let mut writes = BTreeMap::<_, HashMap<_, _>>::new();
    let dead = dead_branch_edges(body, root, hooks.code);
    let graph = petgraph::visit::EdgeFiltered::from_fn(&body.graph, |e| !dead.contains(&e.id()));
    let mut reach = petgraph::visit::Dfs::new(&graph, body.entry);
    while let Some(at) = reach.next(&graph) {
        let info = &body.graph[at];
        let (start, end) = info.ast.span;
        let Some(call) = root.descendant_for_byte_range(start, end).and_then(call_at) else {
            continue;
        };
        if info.kind != StmtKind::Call
            || !super::js_template_compilers::can_evaluate(call, hooks.code)
        {
            continue;
        }
        let Some(setter) = call
            .child_by_field_name("function")
            .filter(|n| n.kind() == "identifier")
            .and_then(|n| hooks.binding(n))
        else {
            continue;
        };
        if !cells
            .get(&setter.start_byte())
            .is_some_and(|c| c.body == owner)
        {
            continue;
        }
        let Some(arg) = sole_argument(call) else {
            continue;
        };
        let arg = unwrap_ts_expression_wrappers(arg);
        let value = if arg.kind() == "identifier" {
            hooks
                .binding(arg)
                .and_then(|binding| {
                    let decl = binding.parent()?;
                    (decl.kind() == "variable_declarator"
                        && decl.child_by_field_name("name") == Some(binding)
                        && decl.parent()?.child_by_field_name("kind")?.kind() == "const"
                        && decl.end_byte() <= arg.start_byte())
                    .then(|| decl.child_by_field_name("value"))
                    .flatten()
                })
                .map(unwrap_ts_expression_wrappers)
        } else {
            Some(arg)
        };
        let mut store = None;
        if let Some(read) = value {
            let span = (read.start_byte(), read.end_byte());
            if (hooks.location(read) || super::literals::js_known_string_receiver(read, hooks.code))
                && let Some(&label) = sources.get(&span)
            {
                let mut origin = NodeInfo {
                    ast: info.ast.clone(),
                    ..Default::default()
                };
                origin.ast.span = span;
                origin.taint.labels.push(label);
                store = Some(origin);
            } else if arg.kind() == "identifier"
                && !matches!(read.kind(), "string" | "template_string")
                && super::literals::js_known_string_receiver(arg, hooks.code)
            {
                let mut operand = NodeInfo {
                    ast: info.ast.clone(),
                    ..Default::default()
                };
                operand.ast.span = span;
                operand
                    .taint
                    .uses
                    .push(node_str(arg, hooks.code).unwrap_or_default().to_owned());
                store = Some(operand);
            }
        }
        writes.entry(setter.start_byte()).or_default().insert(
            at,
            Write {
                value: store,
                replacement: value.is_some_and(|v| {
                    matches!(
                        v.kind(),
                        "string"
                            | "number"
                            | "true"
                            | "false"
                            | "null"
                            | "object"
                            | "array"
                            | "template_string"
                    ) || hooks.location(v)
                }),
            },
        );
    }
    let mut result = LastWrites::new();
    for (setter, writes) in writes {
        let mut pending: Vec<_> = body
            .graph
            .node_indices()
            .filter(|&n| body.graph[n].kind == StmtKind::Exit)
            .collect();
        let mut seen = HashSet::new();
        let mut values = Vec::new();
        let mut always_replaces = true;
        while let Some(node) = pending.pop() {
            if !seen.insert(node) {
                continue;
            }
            if let Some(write) = writes.get(&node) {
                if let Some(ref value) = write.value {
                    values.push((node, value.clone()));
                }
                if write.replacement {
                    continue;
                }
                // An updater may return its previous state unchanged.
                if write.value.is_some() {
                    continue;
                }
            }
            if node == body.entry {
                always_replaces = false;
            }
            pending.extend(
                body.graph
                    .edges_directed(node, petgraph::Direction::Incoming)
                    .filter(|e| !dead.contains(&e.id()))
                    .map(|e| e.source()),
            );
        }
        result.insert(setter, (values, always_replaces));
    }
    result
}
