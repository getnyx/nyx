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

fn is_value_identifier(node: Node) -> bool {
    matches!(node.kind(), "identifier" | "undefined")
}

struct Hooks<'a, 'r> {
    code: &'a [u8],
    lang: &'r str,
    extra: Option<&'r [crate::labels::RuntimeLabelRule]>,
    bindings: Declarations<'a>,
    namespaces: HashSet<(usize, usize)>,
    sanitizer_calls: HashSet<(usize, usize)>,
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
        if !is_value_identifier(local) {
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
        if !is_value_identifier(*state) || !is_value_identifier(*setter) {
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
        let callback = if is_value_identifier(value) {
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
                is_value_identifier(n)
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
        is_value_identifier(global) && self.binding(global).is_none()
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

    fn unbound_undefined(&self, node: Node<'a>) -> bool {
        node_str(node, self.code)
            .and_then(super::js_package_calls::js_spelling)
            .as_deref()
            == Some("undefined")
            && self.binding(node).is_none()
    }

    fn setter_argument(&self, mut arg: Node<'a>) -> Option<Node<'a>> {
        for _ in 0..16 {
            arg = unwrap_ts_expression_wrappers(arg);
            if !is_value_identifier(arg) {
                return Some(arg);
            }
            if let Some(function) = self.declared_function(arg) {
                return Some(function);
            }
            if self.unbound_undefined(arg) {
                return Some(arg);
            }
            arg = self.initializer(arg)?;
        }
        None
    }

    fn string_conversion(&self, callee: Node<'a>) -> bool {
        node_str(callee, self.code) == Some("String")
            && self.binding(callee).is_none()
            && super::literals::is_unshadowed_string(callee, self.code)
    }

    fn direct_replacement(&self, value: Node<'a>) -> bool {
        match value.kind() {
            "member_expression" | "subscript_expression" | "array" | "object" => true,
            _ => self.independent_result(value, 16),
        }
    }

    // A known result replaces the previous text only when it is independent of
    // the previous value or passes through the modeled HTML sanitizer.
    fn independent_result(&self, value: Node<'a>, depth: u8) -> bool {
        let Some(depth) = depth.checked_sub(1) else {
            return false;
        };
        let value = unwrap_ts_expression_wrappers(value);
        let field = |name| value.child_by_field_name(name);
        let independent = |node| self.independent_result(node, depth);
        match value.kind() {
            "string" | "number" | "true" | "false" | "null" => true,
            "identifier" | "undefined" => {
                self.unbound_undefined(value) || self.initializer(value).is_some_and(independent)
            }
            "member_expression" | "subscript_expression" => self.location(value),
            "template_string" => value
                .named_children(&mut value.walk())
                .filter(|node| node.kind() == "template_substitution")
                .all(|node| {
                    node.named_children(&mut node.walk())
                        .find(|node| !node.is_extra())
                        .is_some_and(independent)
                }),
            "binary_expression" => {
                field("operator").is_some_and(|op| matches!(op.kind(), "+" | "||" | "??" | "&&"))
                    && field("left").is_some_and(independent)
                    && field("right").is_some_and(independent)
            }
            "ternary_expression" => match field("condition")
                .and_then(|test| super::js_template_compilers::literal_truth(test, self.code))
            {
                Some(true) => field("consequence").is_some_and(independent),
                Some(false) => field("alternative").is_some_and(independent),
                None => {
                    field("consequence").is_some_and(independent)
                        && field("alternative").is_some_and(independent)
                }
            },
            "call_expression" => field("function").is_some_and(|callee| {
                self.sanitizer_calls
                    .contains(&(value.start_byte(), value.end_byte()))
                    || self.string_conversion(callee)
                        && sole_argument(value).is_some_and(independent)
            }),
            _ => false,
        }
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
            "identifier" | "undefined" => {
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
                if field("function").is_some_and(|callee| self.string_conversion(callee)) =>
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
        sanitizer_calls: super::js_package_calls::namespace_calls(
            tree,
            code,
            "dompurify",
            &["sanitize"],
            true,
        )
        .unwrap_or_default(),
    };
    for n in descendants(root) {
        if matches!(
            n.kind(),
            "identifier"
                | "undefined"
                | "type_identifier"
                | "shorthand_property_identifier_pattern"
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
        let writes = last_writes(&bodies[target], root, &hooks, &cells, owner, |updater| {
            body_by_span
                .get(&(updater.start_byte(), updater.end_byte()))
                .map(|&index| &bodies[index])
        });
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
                        .filter(|n| is_value_identifier(*n) && node_str(*n, code) == Some(name));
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
        let Some(binding) = hooks.binding(dep).filter(|_| is_value_identifier(dep)) else {
            return Schedule::Unknown;
        };
        let Some(scope) = value_binding_region(binding, hooks.code) else {
            return Schedule::Unknown;
        };
        if descendants(scope).any(|n| {
            is_value_identifier(n)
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
            // Lowering can also leave a Seq edge from the test to the
            // first instruction of an arm.
            dead.extend(
                body.graph
                    .edges(node)
                    .filter(|edge| {
                        let parallel = || body.graph.edges_connecting(node, edge.target());
                        *edge.weight() == excluded
                            || *edge.weight() == super::EdgeKind::Seq
                                && parallel().any(|e| *e.weight() == excluded)
                                && !parallel().any(|e| {
                                    matches!(
                                        *e.weight(),
                                        super::EdgeKind::True | super::EdgeKind::False
                                    ) && *e.weight() != excluded
                                })
                    })
                    .map(|edge| edge.id()),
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

fn last_writes<'a, 'b>(
    body: &BodyCfg,
    root: Node<'a>,
    hooks: &Hooks<'a, '_>,
    cells: &BTreeMap<usize, Cell>,
    owner: usize,
    body_for_updater: impl Fn(Node<'a>) -> Option<&'b BodyCfg>,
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
            .filter(|n| is_value_identifier(*n))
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
        let value = hooks.setter_argument(arg);
        let updater = value.filter(|value| is_updater(*value));
        let updater_body = updater.and_then(&body_for_updater);
        let updater_dead = updater_body.map(|body| dead_branch_edges(body, root, hooks.code));
        let updater_cfg = updater_body.zip(updater_dead.as_ref());
        let (results, replacement) = match updater {
            Some(updater) => updater_results(updater, root, hooks, updater_cfg),
            None => (
                smallvec::smallvec![(arg, None)],
                value.is_some_and(|value| hooks.direct_replacement(value)),
            ),
        };
        // Publish the first source that reaches the setter without an accepting
        // check on its captured value or on the path to the updater return.
        let store = results
            .into_iter()
            .find_map(|(result, return_at)| {
                hooks.text_origins(result).into_iter().find(|&(origin, _)| {
                    let carriers = carriers(result, origin, hooks);
                    !guarded(body, at, root, hooks, &carriers, &dead)
                        && !updater_cfg.zip(return_at).is_some_and(
                            |((updater_body, dead), return_at)| {
                                guarded(updater_body, return_at, root, hooks, &carriers, dead)
                            },
                        )
                })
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
                replacement,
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

// A guard can check the full value being written or an immutable alias of
// the exact source read. A value that only sometimes contains that read does
// not guard a separate occurrence of it in the write.
fn carriers<'a>(mut value: Node<'a>, origin: Node<'a>, hooks: &Hooks<'a, '_>) -> HashSet<usize> {
    fn exact_aliases<'a>(
        node: Node<'a>,
        origin: Node<'a>,
        hooks: &Hooks<'a, '_>,
        depth: u8,
        seen: &mut HashMap<usize, bool>,
        found: &mut HashSet<usize>,
    ) -> bool {
        let node = unwrap_ts_expression_wrappers(node);
        if node == origin {
            return true;
        }
        let Some(depth) = depth.checked_sub(1) else {
            return false;
        };
        if !is_value_identifier(node) {
            for read in descendants(node).filter(|n| is_value_identifier(*n)) {
                exact_aliases(read, origin, hooks, depth, seen, found);
            }
            return false;
        }
        let Some(binding) = hooks.binding(node) else {
            return false;
        };
        let key = binding.start_byte();
        if let Some(&exact) = seen.get(&key) {
            return exact;
        }
        let Some(init) = hooks.initializer(node) else {
            return false;
        };
        seen.insert(key, false);
        let exact = exact_aliases(init, origin, hooks, depth, seen, found);
        seen.insert(key, exact);
        if exact {
            found.insert(key);
        }
        exact
    }
    let mut found = HashSet::new();
    exact_aliases(value, origin, hooks, 16, &mut HashMap::new(), &mut found);

    // The whole setter expression can itself be a captured snapshot, even
    // when the initializer is more than an alias of the origin.
    for _ in 0..16 {
        value = unwrap_ts_expression_wrappers(value);
        if !is_value_identifier(value) {
            break;
        }
        let Some((binding, init)) = hooks.binding(value).zip(hooks.initializer(value)) else {
            break;
        };
        found.insert(binding.start_byte());
        value = init;
    }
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
    value: &HashSet<usize>,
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
fn accepting_edge(test: Node, hooks: &Hooks, value: &HashSet<usize>) -> Option<super::EdgeKind> {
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
            "identifier" | "undefined" => {
                break hooks
                    .binding(subject)
                    .is_some_and(|b| value.contains(&b.start_byte()));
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

fn is_updater(value: Node) -> bool {
    matches!(
        value.kind(),
        "arrow_function" | "function_expression" | "function" | "function_declaration"
    )
}

type UpdaterResults<'a> = smallvec::SmallVec<[(Node<'a>, Option<NodeIndex>); 4]>;
type DeadEdges = HashSet<petgraph::graph::EdgeIndex>;

fn resumes_after_finally(
    body: &BodyCfg,
    at: NodeIndex,
    statement: Node,
    updater: Node,
    dead: &DeadEdges,
) -> bool {
    // A clause can resume this return only if it encloses the statement and
    // the statement is outside its cleanup. An explicit return during cleanup
    // supersedes the pending value.
    let cleanup_ends: smallvec::SmallVec<[usize; 4]> =
        std::iter::successors(statement.parent(), |node| node.parent())
            .take_while(|node| *node != updater)
            .filter_map(|node| node.child_by_field_name("finalizer"))
            .filter(|clause| statement.end_byte() <= clause.start_byte())
            .map(|clause| clause.end_byte())
            .collect();
    let graph = petgraph::visit::EdgeFiltered::from_fn(&body.graph, |edge| {
        !dead.contains(&edge.id())
            && (edge.source() == at || body.graph[edge.source()].kind != StmtKind::Return)
    });
    let mut pending = petgraph::visit::Dfs::new(&graph, at);
    while let Some(node) = pending.next(&graph) {
        let info = &body.graph[node];
        if info.finally_tail && cleanup_ends.contains(&info.ast.span.0) {
            return true;
        }
    }
    false
}

fn updater_results<'a>(
    updater: Node<'a>,
    root: Node<'a>,
    hooks: &Hooks<'a, '_>,
    cfg: Option<(&BodyCfg, &DeadEdges)>,
) -> (UpdaterResults<'a>, bool) {
    let mut results = UpdaterResults::new();
    if updater
        .children(&mut updater.walk())
        .any(|child| child.kind() == "async")
    {
        return (results, false);
    }
    let Some(expression) = updater.child_by_field_name("body") else {
        return (results, false);
    };
    if expression.kind() != "statement_block" {
        results.push((expression, None));
        return (results, hooks.independent_result(expression, 16));
    }
    let Some((body, dead)) = cfg.filter(|(body, _)| body.graph.node_count() <= 128) else {
        return (results, false);
    };

    let graph = petgraph::visit::EdgeFiltered::from_fn(&body.graph, |e| !dead.contains(&e.id()));
    let mut reachable = petgraph::visit::Dfs::new(&graph, body.entry);
    let mut all_replace = true;
    let mut saw_return = false;
    while let Some(at) = reachable.next(&graph) {
        let info = &body.graph[at];
        if info.kind != StmtKind::Return {
            all_replace &= !body.graph.edges(at).any(|edge| {
                !dead.contains(&edge.id()) && body.graph[edge.target()].kind == StmtKind::Exit
            });
            continue;
        }
        if info.finally_tail {
            // A synthetic tail resumes a pending return. It has no expression.
            all_replace = false;
            continue;
        }
        let (start, end) = info.ast.span;
        let Some(statement) = root
            .descendant_for_byte_range(start, end)
            .filter(|node| node.kind() == "return_statement")
        else {
            all_replace = false;
            continue;
        };
        if info.finally_return {
            if !resumes_after_finally(body, at, statement, updater, dead) {
                continue;
            }
            all_replace = false;
        }
        saw_return = true;
        if let Some(result) = statement
            .named_children(&mut statement.walk())
            .find(|n| !n.is_extra())
        {
            all_replace &= hooks.independent_result(result, 16);
            results.push((result, Some(at)));
        }
    }
    // Use source order when several return values contribute an origin.
    results.sort_by_key(|(result, _)| result.start_byte());
    (results, saw_return && all_replace)
}

#[cfg(test)]
mod tests {
    use crate::cfg::CrossBodyOperand;

    fn assert_exports(update: &str, expected: &[&str]) {
        assert_exports_with_imports("", update, expected);
    }

    fn assert_exports_with_imports(imports: &str, update: &str, expected: &[&str]) {
        let code = format!(
            "import {{ useState, useEffect }} from 'react';
             import {{ externalUpdate }} from './updates';
             {imports}
             export function Preview(flag) {{
                 const [value, write] = useState('');
                 useEffect(() => {{ {update} }}, []);
                 return value;
             }}"
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&code, None).unwrap();
        assert!(!tree.root_node().has_error(), "{update}");
        let cfg = crate::cfg::build_cfg(&tree, code.as_bytes(), "javascript", "preview.js", None);
        let mut exported: Vec<_> = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter(|info| info.cross_body_operand == CrossBodyOperand::Export)
            .map(|info| &code[info.ast.span.0..info.ast.span.1])
            .collect();
        exported.sort_unstable();
        assert_eq!(exported, expected, "{update}");
    }

    #[test]
    fn a_guard_checks_the_captured_value() {
        assert_exports(
            "const value = window.location.hash; if (isValidAnchor(value)) write(value);",
            &[],
        );
        assert_exports(
            "const value = window.location.hash;
             { const window = flag; if (isValidAnchor(window.location.hash)) write(value); }",
            &["window.location.hash"],
        );
        assert_exports(
            "const value = window.location.hash;
             if (isValidAnchor(window.location.hash)) write(value);",
            &["window.location.hash"],
        );
    }

    #[test]
    fn a_guard_on_a_conditional_alias_only_covers_that_value() {
        assert_exports(
            "const raw = window.location.hash;
             const optional = flag ? raw : 'fixed';
             if (isValidAnchor(optional)) write(optional + raw);",
            &["window.location.hash"],
        );
        assert_exports(
            "const raw = window.location.hash;
             const optional = flag ? raw : 'fixed';
             if (isValidAnchor(optional)) write(optional);",
            &[],
        );
        assert_exports(
            "const raw = window.location.hash;
             const alias = raw;
             if (isValidAnchor(alias)) write(alias + raw);",
            &[],
        );
    }

    #[test]
    fn synchronous_updaters_publish_their_reachable_results() {
        assert_exports(
            "write(previous => previous + window.location.search);",
            &["window.location.search"],
        );
        assert_exports(
            "const updater = previous => {
                 if (false) return window.location.hash;
                 const text = window.location.search;
                 return previous + text;
             };
             write(updater);",
            &["window.location.search"],
        );
        assert_exports(
            "write(window.location.hash);
             const updater = previous => {
                 const text = window.location.search;
                 if (true) return previous + text;
                 else return window.location.href;
             };
             write(updater);",
            &["window.location.hash", "window.location.search"],
        );
        assert_exports(
            "write(() => {
                 const text = window.location.search;
                 if (isValidAnchor(text)) return text;
                 return 'fixed';
             });",
            &[],
        );
    }

    #[test]
    fn a_return_routed_through_finally_can_publish_its_source() {
        assert_exports(
            "write(window.location.hash);
             write(() => {
                 try { return window.location.search; }
                 finally { observe('cleanup'); }
             });",
            &["window.location.hash", "window.location.search"],
        );
    }

    #[test]
    fn cleanup_that_does_not_complete_discards_the_pending_value() {
        assert_exports(
            "write(window.location.hash);
             write(() => {
                 try { return window.location.search; }
                 finally { return 'fixed'; }
             });",
            &[],
        );
        assert_exports(
            "write(window.location.hash);
             write(() => {
                 try { return window.location.search; }
                 finally { throw new Error('cleanup stopped'); }
             });",
            &["window.location.hash"],
        );
        assert_exports(
            "write(() => {
                 try { return window.location.search; }
                 finally { if (flag) return 'fixed'; }
             });",
            &["window.location.search"],
        );
    }

    #[test]
    fn default_imported_dompurify_is_a_proven_replacement() {
        assert_exports_with_imports(
            "import Clean from 'dompurify';",
            "write(window.location.hash); write(previous => Clean.sanitize(previous));",
            &[],
        );
        assert_exports_with_imports(
            "import Clean from 'dompurify';",
            "const Clean = flag;
             write(window.location.hash); write(previous => Clean.sanitize(previous));",
            &["window.location.hash"],
        );
        assert_exports_with_imports(
            "import Clean from './unrelated';",
            "write(window.location.hash); write(previous => Clean.sanitize(previous));",
            &["window.location.hash"],
        );
        assert_exports_with_imports(
            "import Clean from 'dompurify';",
            "write(window.location.hash); write(previous => Clean.sanitize(previous, flag));",
            &["window.location.hash"],
        );
        assert_exports(
            "write(window.location.hash); write(previous => DOMPurify.sanitize(previous));",
            &["window.location.hash"],
        );
    }

    #[test]
    fn only_unbound_undefined_resets_the_previous_value() {
        assert_exports(
            "write(window.location.hash); write((undefined) => undefined);",
            &["window.location.hash"],
        );
        assert_exports(
            "write(window.location.hash);
             write(previous => { const undefined = previous; return undefined; });",
            &["window.location.hash"],
        );
        assert_exports(
            "const undefined = window.location.search; write(undefined);",
            &["window.location.search"],
        );
        assert_exports("write(window.location.hash); write(undefined);", &[]);
        assert_exports("write(window.location.hash); write(() => undefined);", &[]);
    }

    #[test]
    fn only_proven_replacements_erase_the_previous_write() {
        assert_exports(
            "write(window.location.hash);
             write(previous => { const text = previous; return text; });",
            &["window.location.hash"],
        );
        assert_exports(
            "write(window.location.hash); write(externalUpdate);",
            &["window.location.hash"],
        );
        assert_exports(
            "write(window.location.hash); write(previous => externalUpdate(previous));",
            &["window.location.hash"],
        );
        assert_exports(
            "write(window.location.hash);
             write(() => { const text = 'fixed'; return text; });",
            &[],
        );
    }
}
