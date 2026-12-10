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

type Declarations<'a> = HashMap<std::borrow::Cow<'a, str>, Vec<(Node<'a>, Node<'a>)>>;

struct Hooks<'a, 'r> {
    code: &'a [u8],
    lang: &'r str,
    extra: Option<&'r [crate::labels::RuntimeLabelRule]>,
    bindings: Declarations<'a>,
    namespaces: HashSet<(usize, usize)>,
}

impl<'a> Hooks<'a, '_> {
    fn binding(&self, site: Node<'a>) -> Option<Node<'a>> {
        let declarations = self
            .bindings
            .get(super::js_package_calls::js_spelling(node_str(site, self.code)?)?.as_ref())?;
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
            if let Some(decl) = self.declared_function(value) {
                return Some(decl);
            }
            let binding = self.binding(value)?;
            let decl = binding.parent()?;
            match decl.kind() {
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

    // A `function` declaration that `read` names and nothing reassigns.
    fn declared_function(&self, read: Node<'a>) -> Option<Node<'a>> {
        let binding = self.binding(read)?;
        let decl = binding.parent()?;
        (decl.kind() == "function_declaration"
            && !descendants(decl.parent()?).any(|n| {
                n.kind() == "identifier"
                    && self.binding(n) == Some(binding)
                    && super::js_http_route_proof::h3::write_target(n)
            }))
        .then_some(decl)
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

    fn initializer(&self, read: Node<'a>) -> Option<Node<'a>> {
        let binding = self.binding(read)?;
        let decl = binding.parent()?;
        (decl.kind() == "variable_declarator"
            && decl.child_by_field_name("name") == Some(binding)
            && decl.parent()?.child_by_field_name("kind")?.kind() == "const"
            && decl.end_byte() <= read.start_byte())
        .then(|| decl.child_by_field_name("value"))
        .flatten()
    }

    // Every source read among the operands that contribute characters to the
    // setter value, in source order. A source mentioned elsewhere in the same
    // expression need not supply its result.
    fn text_origins(&self, value: Node<'a>) -> Vec<(Node<'a>, DataLabel)> {
        let mut found = Vec::new();
        self.collect_origins(value, 16, &mut HashMap::new(), &mut found);
        let mut unique = HashSet::new();
        found.retain(|(origin, _)| unique.insert((origin.start_byte(), origin.end_byte())));
        found
    }

    fn collect_origins(
        &self,
        value: Node<'a>,
        depth: u8,
        memo: &mut HashMap<usize, Vec<(Node<'a>, DataLabel)>>,
        found: &mut Vec<(Node<'a>, DataLabel)>,
    ) {
        let Some(depth) = depth.checked_sub(1) else {
            return;
        };
        let read = unwrap_ts_expression_wrappers(value);
        let field = |name| read.child_by_field_name(name);
        match read.kind() {
            "identifier" => {
                let Some(init) = self.initializer(read) else {
                    return;
                };
                // A const initializer yields the same origins wherever it is read.
                if !memo.contains_key(&init.start_byte()) {
                    memo.insert(init.start_byte(), Vec::new());
                    let mut origins = Vec::new();
                    self.collect_origins(init, depth, memo, &mut origins);
                    memo.insert(init.start_byte(), origins);
                }
                found.extend(memo[&init.start_byte()].iter().cloned());
            }
            "member_expression" | "subscript_expression"
                if self.location(read)
                    || super::literals::js_known_string_receiver(read, self.code) =>
            {
                if let Some((label, node)) = super::helpers::first_member_label_with_node(
                    read, self.lang, self.code, self.extra,
                ) && node == read
                    && matches!(label, DataLabel::Source(_))
                {
                    found.push((read, label));
                }
            }
            "call_expression"
                if field("function").is_some_and(|callee| {
                    node_str(callee, self.code) == Some("String")
                        && self.binding(callee).is_none()
                        && super::literals::is_unshadowed_string(callee, self.code)
                }) =>
            {
                if let Some(argument) = sole_argument(read) {
                    self.collect_origins(argument, depth, memo, found);
                }
            }
            "template_string" => {
                for n in read
                    .named_children(&mut read.walk())
                    .filter(|n| n.kind() == "template_substitution")
                {
                    if let Some(v) = n.named_children(&mut n.walk()).find(|v| !v.is_extra()) {
                        self.collect_origins(v, depth, memo, found);
                    }
                }
            }
            "binary_expression" if field("operator").is_some_and(|op| op.kind() == "+") => {
                for side in [field("left"), field("right")].into_iter().flatten() {
                    self.collect_origins(side, depth, memo, found);
                }
            }
            "ternary_expression" => {
                let (Some(test), Some(yes), Some(no)) = (
                    field("condition"),
                    field("consequence"),
                    field("alternative"),
                ) else {
                    return;
                };
                let arms = match super::js_template_compilers::literal_truth(test, self.code) {
                    Some(true) => vec![(yes, None)],
                    Some(false) => vec![(no, None)],
                    None => vec![
                        (yes, Some(super::EdgeKind::True)),
                        (no, Some(super::EdgeKind::False)),
                    ],
                };
                for (arm, edge) in arms {
                    let mut origins = Vec::new();
                    self.collect_origins(arm, depth, memo, &mut origins);
                    // An arm chosen only when an allowlist or validation call
                    // accepts its own value cannot carry the raw text.
                    found.extend(origins.into_iter().filter(|&(origin, _)| {
                        edge.is_none()
                            || accepting_edge(test, self, &carriers(arm, origin, self)) != edge
                    }));
                }
            }
            _ => {}
        }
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

pub(super) fn mark<'a>(
    bodies: &mut [BodyCfg],
    tree: &'a Tree,
    code: &'a [u8],
    lang: &str,
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) {
    if std::str::from_utf8(code)
        .is_ok_and(|source| !source.contains("useState") || !source.contains("useEffect"))
    {
        return;
    }
    let root = tree.root_node();
    let mut hooks = Hooks {
        code,
        lang,
        extra,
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
            && let Some(name) = node_str(n, code).and_then(super::js_package_calls::js_spelling)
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
        let Some(spelling) = super::js_package_calls::js_spelling(name) else {
            continue;
        };
        read.taint.defines = Some(
            if hooks.bindings[spelling.as_ref()]
                .iter()
                .any(|(scope, binding)| {
                    *binding != cell.read
                        && body.meta.span.0 <= scope.start_byte()
                        && scope.end_byte() <= body.meta.span.1
                })
            {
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
        // The initial state is a string literal, so only the effect writes carry
        // text into the read. Naming the state here would let a flow start at the
        // `useState` callee instead of at the write that supplied the value.
        read.taint.uses = cell.inputs;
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
    hooks: &Hooks<'a, '_>,
    cells: &BTreeMap<usize, Cell>,
    owner: usize,
) -> LastWrites {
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
        if cells
            .get(&setter.start_byte())
            .is_none_or(|c| c.body != owner)
        {
            continue;
        }
        let Some(arg) = sole_argument(call) else {
            continue;
        };
        let arg = unwrap_ts_expression_wrappers(arg);
        let value = if arg.kind() == "identifier" {
            hooks
                .initializer(arg)
                .or_else(|| hooks.declared_function(arg))
                .map(unwrap_ts_expression_wrappers)
        } else {
            Some(arg)
        };
        // Each source in the value needs its own accepting check; the first
        // source that reaches the write unchecked is published.
        let store = hooks
            .text_origins(arg)
            .into_iter()
            .find(|&(origin, _)| {
                !guarded(body, at, root, hooks, &carriers(arg, origin, hooks), &dead)
            })
            .map(|(origin, label)| {
                let mut store = NodeInfo {
                    ast: info.ast.clone(),
                    ..Default::default()
                };
                store.ast.span = (origin.start_byte(), origin.end_byte());
                store.taint.labels.push(label);
                store
            });
        writes.entry(setter.start_byte()).or_default().insert(
            at,
            Write {
                value: store,
                // Any value other than an updater becomes the next state. An
                // updater whose result carries the text of its argument keeps
                // the earlier value; any other updater is a replacement.
                replacement: !value.is_some_and(|v| keeps_previous_text(v, hooks)),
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

// Declarations and the browser read that carry the source text into a setter value.
#[derive(Default)]
struct Carriers<'a> {
    bindings: HashSet<usize>,
    read: Option<&'a str>,
}

fn carriers<'a>(value: Node<'a>, origin: Node<'a>, hooks: &Hooks<'a, '_>) -> Carriers<'a> {
    // Whether `node` contains the origin directly or through const bindings,
    // recording every binding on the way.
    fn carries<'a>(
        node: Node<'a>,
        origin: Node<'a>,
        hooks: &Hooks<'a, '_>,
        depth: u8,
        seen: &mut HashMap<usize, bool>,
        found: &mut HashSet<usize>,
    ) -> bool {
        let mut hit =
            node.start_byte() <= origin.start_byte() && origin.end_byte() <= node.end_byte();
        for n in descendants(node).filter(|n| n.kind() == "identifier") {
            let Some(binding) = hooks.binding(n) else {
                continue;
            };
            let key = binding.start_byte();
            let carried = match seen.get(&key) {
                Some(&carried) => carried,
                None => {
                    seen.insert(key, false);
                    let carried = depth.checked_sub(1).is_some_and(|depth| {
                        hooks
                            .initializer(n)
                            .is_some_and(|init| carries(init, origin, hooks, depth, seen, found))
                    });
                    seen.insert(key, carried);
                    if carried {
                        found.insert(key);
                    }
                    carried
                }
            };
            hit |= carried;
        }
        hit
    }
    let mut found = Carriers {
        read: node_str(origin, hooks.code),
        ..Default::default()
    };
    carries(
        value,
        origin,
        hooks,
        16,
        &mut HashMap::new(),
        &mut found.bindings,
    );
    found
}

// The direct flow drops a value that an allowlist or validation call accepted;
// the state handoff cannot keep that branch fact. A write reached only through
// the accepting edge of such a check is not published.
fn guarded<'a>(
    body: &BodyCfg,
    at: NodeIndex,
    root: Node<'a>,
    hooks: &Hooks<'a, '_>,
    value: &Carriers,
    dead: &HashSet<petgraph::graph::EdgeIndex>,
) -> bool {
    body.graph
        .node_indices()
        .filter(|&n| n != at && body.graph[n].kind == StmtKind::If)
        .any(|check| {
            let (start, end) = body.graph[check].ast.span;
            let Some(accepted) = root
                .descendant_for_byte_range(start, end)
                .map(|n| n.child_by_field_name("condition").unwrap_or(n))
                .and_then(|test| accepting_edge(test, hooks, value))
            else {
                return false;
            };
            // Only the rejecting branch leaves the check without acceptance;
            // the builder can add a fall-through edge beside the accepting one.
            let rejected = if accepted == super::EdgeKind::True {
                super::EdgeKind::False
            } else {
                super::EdgeKind::True
            };
            let has = |kind| body.graph.edges(check).any(|e| *e.weight() == kind);
            let bypass = petgraph::visit::EdgeFiltered::from_fn(&body.graph, |e| {
                !dead.contains(&e.id()) && (e.source() != check || *e.weight() == rejected)
            });
            has(accepted)
                && has(rejected)
                && !petgraph::algo::has_path_connecting(&bypass, body.entry, at, None)
        })
}

// The edge on which an allowlist or validation call accepts one of the values
// that carry the source text, for conditions `[!]*call(...)`.
fn accepting_edge(test: Node, hooks: &Hooks, value: &Carriers) -> Option<super::EdgeKind> {
    let mut inner = unwrap_ts_expression_wrappers(test);
    let mut negated = false;
    while inner.kind() == "unary_expression"
        && inner
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "!")
        && let Some(argument) = inner.child_by_field_name("argument")
    {
        negated = !negated;
        inner = unwrap_ts_expression_wrappers(argument);
    }
    if inner.kind() != "call_expression" {
        return None;
    }
    // The call checks its first argument (`ALLOWED.has(v)`, `isValid(v, rules)`,
    // `PATTERN.test(v)`). That argument must be a carrier or a value read from
    // one through members, subscripts and method calls; a carrier passed in a
    // later position or inside a callback is not what the call accepts.
    let mut subject = unwrap_ts_expression_wrappers(*arguments(inner)?.first()?);
    let checked = loop {
        subject = match subject.kind() {
            "identifier" => {
                break hooks
                    .binding(subject)
                    .is_some_and(|b| value.bindings.contains(&b.start_byte()));
            }
            "member_expression"
                if value.read.is_some() && node_str(subject, hooks.code) == value.read =>
            {
                break true;
            }
            "member_expression" | "subscript_expression" => {
                match subject.child_by_field_name("object") {
                    Some(object) => unwrap_ts_expression_wrappers(object),
                    None => break false,
                }
            }
            "call_expression" => match subject
                .child_by_field_name("function")
                .filter(|f| f.kind() == "member_expression")
                .and_then(|f| f.child_by_field_name("object"))
            {
                Some(receiver) => unwrap_ts_expression_wrappers(receiver),
                None => break false,
            },
            _ => break false,
        };
    };
    let text = node_str(inner, hooks.code)?;
    use crate::taint::path_state::{PredicateKind, classify_condition};
    if !checked
        || !matches!(
            classify_condition(text),
            PredicateKind::AllowlistCheck | PredicateKind::ValidationCall
        )
    {
        return None;
    }
    if crate::taint::path_state::is_negative_polarity_validation_callee(text) {
        negated = !negated;
    }
    Some(if negated {
        super::EdgeKind::False
    } else {
        super::EdgeKind::True
    })
}

// `previous => previous`, `previous => previous + suffix`,
// `previous => previous || fallback`, `previous => previous.trim()` and the same
// as a function: the result still holds the characters of the earlier state.
fn keeps_previous_text(value: Node, hooks: &Hooks) -> bool {
    fn sole_named(node: Node) -> Option<Node> {
        let mut named = node
            .named_children(&mut node.walk())
            .filter(|n| !n.is_extra())
            .collect::<Vec<_>>()
            .into_iter();
        let first = named.next()?;
        named.next().is_none().then_some(first)
    }
    fn carries(result: Node, name: &str, hooks: &Hooks, depth: u8) -> bool {
        let Some(depth) = depth.checked_sub(1) else {
            return false;
        };
        let result = unwrap_ts_expression_wrappers(result);
        let field = |f| result.child_by_field_name(f);
        let carried = |n: Option<Node>| n.is_some_and(|n| carries(n, name, hooks, depth));
        match result.kind() {
            "identifier" => node_str(result, hooks.code) == Some(name),
            "binary_expression" => match field("operator").map(|op| op.kind()) {
                Some("+" | "||" | "??") => carried(field("left")) || carried(field("right")),
                // `a && b` is `a` only when `a` is falsy, which an empty or
                // absent text is.
                Some("&&") => carried(field("right")),
                _ => false,
            },
            "template_string" => result
                .named_children(&mut result.walk())
                .filter(|n| n.kind() == "template_substitution")
                .any(|n| carried(n.named_children(&mut n.walk()).find(|v| !v.is_extra()))),
            "ternary_expression" => carried(field("consequence")) || carried(field("alternative")),
            "call_expression" => {
                let callee = field("function");
                if callee.is_some_and(|callee| {
                    node_str(callee, hooks.code) == Some("String")
                        && hooks.binding(callee).is_none()
                        && super::literals::is_unshadowed_string(callee, hooks.code)
                }) {
                    return carried(sole_argument(result));
                }
                // String methods that keep the characters they do not cut off.
                callee
                    .and_then(|callee| member(callee, hooks.code))
                    .is_some_and(|(receiver, method)| {
                        matches!(
                            method,
                            "trim"
                                | "trimStart"
                                | "trimEnd"
                                | "slice"
                                | "substring"
                                | "toLowerCase"
                                | "toUpperCase"
                                | "concat"
                                | "padStart"
                                | "padEnd"
                        ) && carries(receiver, name, hooks, depth)
                    })
            }
            _ => false,
        }
    }
    let parameter = || {
        if let Some(parameter) = value.child_by_field_name("parameter") {
            return Some(parameter);
        }
        let parameter = sole_named(value.child_by_field_name("parameters")?)?;
        match parameter.kind() {
            "identifier" => Some(parameter),
            "required_parameter" if parameter.child_by_field_name("value").is_none() => {
                parameter.child_by_field_name("pattern")
            }
            _ => None,
        }
    };
    let result = || {
        let body = value.child_by_field_name("body")?;
        if body.kind() != "statement_block" {
            return Some(body);
        }
        let statement = sole_named(body)?;
        (statement.kind() == "return_statement").then(|| sole_named(statement))?
    };
    if matches!(
        value.kind(),
        "arrow_function" | "function_expression" | "function" | "function_declaration"
    ) && let Some(parameter) = parameter()
        && parameter.kind() == "identifier"
        && let Some(name) = node_str(parameter, hooks.code)
        && let Some(result) = result()
    {
        carries(result, name, hooks, 16)
    } else {
        false
    }
}
