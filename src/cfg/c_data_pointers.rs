//! Resolve local C and C++ data-pointer dereferences to the storage used by SSA.
//!
//! Facts describe addresses, so an alias observes the current value of its
//! target even if the target is assigned after the alias was created. A join
//! retains an address only when every incoming path agrees.

use super::fast_kind::FastKind;
use super::helpers::{collect_idents, collect_idents_with_paths, text_of};
use super::{Cfg, NodeInfo, StmtKind, is_c_unevaluated_operand, unwrap_parens};
use petgraph::graph::NodeIndex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tree_sitter::Node;

const MAX_DEPTH: usize = 24;
const MAX_FACTS: usize = 64;

type Addresses = BTreeMap<String, String>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AliasAccesses {
    loads: Vec<(std::ops::Range<usize>, String)>,
    store: Option<(std::ops::Range<usize>, String)>,
}

impl AliasAccesses {
    pub(super) fn load(&self, expr: Node<'_>) -> Option<&str> {
        self.loads
            .iter()
            .find(|(span, _)| *span == unwrap_parens(expr).byte_range())
            .map(|(_, name)| name.as_str())
    }

    pub(super) fn store(&self, expr: Node<'_>) -> Option<&str> {
        self.store
            .as_ref()
            .filter(|(span, _)| *span == unwrap_parens(expr).byte_range())
            .map(|(_, name)| name.as_str())
    }
}

#[derive(Clone, Default)]
struct State {
    addresses: Addresses,
    escaped: BTreeSet<String>,
}

impl State {
    fn merge(&mut self, other: &Self) -> bool {
        let previous = (self.addresses.len(), self.escaped.len());
        self.addresses
            .retain(|name, place| other.addresses.get(name) == Some(place));
        self.escaped.extend(other.escaped.iter().cloned());
        previous != (self.addresses.len(), self.escaped.len())
    }

    fn invalidate(&mut self, places: &BTreeSet<String>) {
        self.addresses
            .retain(|name, _| !places.iter().any(|place| in_storage(name, place)));
    }

    fn escape(&mut self, places: impl IntoIterator<Item = String>) {
        let mut pending: Vec<_> = places.into_iter().collect();
        while let Some(place) = pending.pop() {
            if !self.escaped.insert(place.clone()) {
                continue;
            }
            pending.extend(
                self.addresses
                    .iter()
                    .filter(|(name, _)| in_storage(name, &place))
                    .map(|(_, target)| target.clone()),
            );
        }
    }
}

fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32).filter(|n| !n.is_extra()))
}

fn operand(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("argument")
}

fn operator(node: Node<'_>) -> Option<&'static str> {
    node.child_by_field_name("operator").map(|n| n.kind())
}

fn root(name: &str) -> &str {
    name.split(['.', '[']).next().unwrap_or(name)
}

fn in_storage(name: &str, storage: &str) -> bool {
    name == storage
        || name
            .strip_prefix(storage)
            .is_some_and(|suffix| suffix.starts_with(['.', '[']))
}

pub(super) fn declarator(mut node: Node<'_>) -> Option<(Node<'_>, &'static str)> {
    let mut shape = "";
    for _ in 0..MAX_DEPTH {
        match node.fkind() {
            "identifier" => return Some((node, shape)),
            "init_declarator" | "attributed_declarator" => {
                node = node.child_by_field_name("declarator")?;
            }
            "pointer_declarator" | "array_declarator" | "function_declarator" => {
                shape = node.fkind();
                node = node.child_by_field_name("declarator")?;
            }
            "parenthesized_declarator" => node = named(node).next()?,
            "reference_declarator" => {
                shape = node.fkind();
                node = named(node).next()?;
            }
            _ => return None,
        }
    }
    None
}

#[derive(Default)]
struct Locals {
    names: BTreeMap<String, bool>,
    arrays: BTreeSet<String>,
}

impl Locals {
    fn collect(function: Node<'_>, code: &[u8], cpp: bool) -> Self {
        let mut locals = Self::default();
        let mut reference_referents = Vec::new();
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            if node != function && node.fkind() == "lambda_expression" {
                if let Some(captures) = node.child_by_field_name("captures")
                    && text_of(captures, code).is_some_and(|text| text.contains('&'))
                {
                    // A captured lvalue can be written by a later call.
                    collect_idents(node, code, &mut reference_referents);
                }
                continue;
            }
            if node != function
                && matches!(
                    node.fkind(),
                    "function_definition" | "field_declaration_list"
                )
            {
                continue;
            }
            if matches!(
                node.fkind(),
                "declaration"
                    | "parameter_declaration"
                    | "optional_parameter_declaration"
                    | "for_range_loop"
            ) {
                let local = !named(node).any(|c| c.fkind() == "storage_class_specifier");
                let mut cursor = node.walk();
                for decl in node.children_by_field_name("declarator", &mut cursor) {
                    let Some((name, shape)) = declarator(decl) else {
                        continue;
                    };
                    let Some(name) = text_of(name, code) else {
                        continue;
                    };
                    if shape == "reference_declarator"
                        && let Some(value) = decl.child_by_field_name("value")
                    {
                        collect_idents(value, code, &mut reference_referents);
                    }
                    let local =
                        local && !matches!(shape, "function_declarator" | "reference_declarator");
                    if local
                        && node.fkind() == "declaration"
                        && shape == "array_declarator"
                        && (!cpp || builtin_array_element(node, decl))
                    {
                        locals.arrays.insert(name.clone());
                    }
                    locals
                        .names
                        .entry(name)
                        .and_modify(|found| *found = false)
                        .or_insert(local);
                }
            }
            stack.extend(named(node));
        }
        for name in reference_referents {
            locals.names.remove(&name);
        }
        locals
    }

    fn contains(&self, name: &str) -> bool {
        self.names.get(root(name)) == Some(&true)
    }
}

pub(super) fn automatic_array_names(
    function: Node<'_>,
    code: &[u8],
    cpp: bool,
) -> std::collections::HashSet<String> {
    let locals = Locals::collect(function, code, cpp);
    locals
        .arrays
        .iter()
        .filter(|name| locals.contains(name))
        .cloned()
        .collect()
}

fn builtin_array_element(declaration: Node<'_>, declarator: Node<'_>) -> bool {
    let declarator = if declarator.fkind() == "init_declarator" {
        declarator
            .child_by_field_name("declarator")
            .unwrap_or(declarator)
    } else {
        declarator
    };
    declarator.fkind() == "pointer_declarator"
        || declaration
            .child_by_field_name("type")
            .is_some_and(|ty| matches!(ty.fkind(), "primitive_type" | "sized_type_specifier"))
}

struct Resolver<'a> {
    code: &'a [u8],
    locals: &'a Locals,
    addresses: &'a Addresses,
}

impl Resolver<'_> {
    fn storage(&self, node: Node<'_>, depth: usize) -> Option<String> {
        if depth == MAX_DEPTH {
            return None;
        }
        let node = unwrap_parens(node);
        let depth = depth + 1;
        match node.fkind() {
            "identifier" => text_of(node, self.code).filter(|name| self.locals.contains(name)),
            "pointer_expression" if operator(node) == Some("*") => {
                self.address(operand(node)?, depth)
            }
            "field_expression" => {
                let base = if operator(node) == Some("->") {
                    self.address(operand(node)?, depth)?
                } else {
                    self.storage(operand(node)?, depth)?
                };
                let field = text_of(node.child_by_field_name("field")?, self.code)?;
                Some(format!("{base}.{field}"))
            }
            "subscript_expression" => {
                let index = node.child_by_field_name("index").or_else(|| {
                    let indices = node.child_by_field_name("indices")?;
                    let mut children = named(indices);
                    let first = children.next()?;
                    children.next().is_none().then_some(first)
                })?;
                let offset = integer_offset(index, self.code)?;
                offset_address(self.address(operand(node)?, depth)?, offset)
            }
            _ => None,
        }
    }

    fn address(&self, node: Node<'_>, depth: usize) -> Option<String> {
        if depth == MAX_DEPTH {
            return None;
        }
        let node = unwrap_parens(node);
        let depth = depth + 1;
        match node.fkind() {
            "pointer_expression" if operator(node) == Some("&") => {
                self.storage(operand(node)?, depth)
            }
            "cast_expression" => {
                // Representation-changing casts can change element offsets.
                // A cast that changes pointee type is outside the local model.
                None
            }
            "binary_expression" if matches!(operator(node), Some("+" | "-")) => {
                let left = node.child_by_field_name("left")?;
                let right = node.child_by_field_name("right")?;
                let address = self.address(left, depth);
                if let Some(address) = address {
                    let offset = integer_offset(right, self.code)?;
                    let offset = if operator(node) == Some("-") {
                        offset.checked_neg()?
                    } else {
                        offset
                    };
                    offset_address(address, offset)
                } else if operator(node) == Some("+") {
                    offset_address(
                        self.address(right, depth)?,
                        integer_offset(left, self.code)?,
                    )
                } else {
                    None
                }
            }
            _ => {
                let name = self.storage(node, depth)?;
                if self.locals.arrays.contains(&name) {
                    Some(format!("{name}[0]"))
                } else {
                    self.addresses.get(&name).cloned()
                }
            }
        }
    }
}

fn integer_offset(node: Node<'_>, code: &[u8]) -> Option<i64> {
    let node = unwrap_parens(node);
    if node.fkind() == "unary_expression"
        && operator(node) == Some("-")
        && operand(node)?.fkind() == "number_literal"
    {
        return integer_offset(operand(node)?, code)?.checked_neg();
    }
    if node.fkind() != "number_literal" {
        return None;
    }
    if let Some(index) = super::c_array_elements::c_index_literal(node, code) {
        return i64::try_from(index).ok();
    }
    let signed = text_of(node, code)?;
    signed
        .starts_with('-')
        .then(|| signed.parse().ok())
        .flatten()
}

fn offset_address(address: String, offset: i64) -> Option<String> {
    if offset == 0 {
        return Some(address);
    }
    let (base, index) = address.strip_suffix(']')?.rsplit_once('[')?;
    let index = index.parse::<i64>().ok()?.checked_add(offset)?;
    (index >= 0).then(|| format!("{base}[{index}]"))
}

fn is_indirect(node: Node<'_>, depth: usize) -> bool {
    if depth == MAX_DEPTH {
        return false;
    }
    let node = unwrap_parens(node);
    match node.fkind() {
        "pointer_expression" => operator(node) == Some("*"),
        "field_expression" => {
            operator(node) == Some("->")
                || operand(node).is_some_and(|base| is_indirect(base, depth + 1))
        }
        // Direct subscripts keep their existing array lowering. The
        // storage resolver still reads them in address expressions.
        "subscript_expression" => false,
        _ => false,
    }
}

struct Assignment<'a> {
    target: Node<'a>,
    value: Option<Node<'a>>,
    op: &'static str,
}

fn assignment<'a>(mut node: Node<'a>, define: Option<&str>, code: &[u8]) -> Option<Assignment<'a>> {
    if node.fkind() == "expression_statement" {
        node = named(node).next()?;
    }
    node = unwrap_parens(node);
    if node.fkind() == "declaration" {
        let mut cursor = node.walk();
        node = node
            .children_by_field_name("declarator", &mut cursor)
            .find(|&decl| {
                declarator(decl)
                    .map(|(name, _)| name)
                    .and_then(|n| text_of(n, code))
                    .as_deref()
                    == define
            })?;
    }
    match node.fkind() {
        "init_declarator" => Some(Assignment {
            target: declarator(node)?.0,
            value: node.child_by_field_name("value"),
            op: "=",
        }),
        "assignment_expression" => Some(Assignment {
            target: node.child_by_field_name("left")?,
            value: node.child_by_field_name("right"),
            op: operator(node)?,
        }),
        "update_expression" => Some(Assignment {
            target: operand(node)?,
            value: None,
            op: operator(node)?,
        }),
        _ => None,
    }
}

fn exact_node(node: Node<'_>, (start, end): (usize, usize)) -> Option<Node<'_>> {
    let candidate = node.named_descendant_for_byte_range(start, end)?;
    (candidate.byte_range() == (start..end)).then_some(candidate)
}

fn call_node<'a>(node: Node<'a>, info: &NodeInfo) -> Option<Node<'a>> {
    if let Some(span) = info.call.callee_span {
        let mut candidate = node.named_descendant_for_byte_range(span.0, span.1);
        for _ in 0..MAX_DEPTH {
            let n = candidate?;
            if n.fkind() == "call_expression" {
                return Some(n);
            }
            if n == node {
                break;
            }
            candidate = n.parent();
        }
    }
    let node = if node.fkind() == "expression_statement" {
        named(node).next()?
    } else {
        node
    };
    (node.fkind() == "call_expression").then_some(node)
}

fn call_arguments<'a>(node: Node<'a>, info: &NodeInfo) -> Option<Node<'a>> {
    call_node(node, info)?.child_by_field_name("arguments")
}

fn invalidate_call(args: Node<'_>, resolver: &Resolver<'_>, state: &mut State, cpp: bool) {
    state.escape(named(args).filter_map(|arg| resolver.address(arg, 0)));
    if cpp {
        // An unresolved call may take an lvalue argument by mutable reference.
        state.escape(named(args).filter_map(|arg| resolver.storage(arg, 0)));
    }
    state
        .addresses
        .retain(|name, _| !state.escaped.iter().any(|place| in_storage(name, place)));
}

fn transfer(
    info: &NodeInfo,
    node: Node<'_>,
    locals: &Locals,
    input: &State,
    code: &[u8],
    cpp: bool,
) -> State {
    let resolver = Resolver {
        code,
        locals,
        addresses: &input.addresses,
    };
    let mut result = input.clone();
    if let Some(args) = call_arguments(node, info) {
        invalidate_call(args, &resolver, &mut result, cpp);
    }
    let assign = assignment(node, info.taint.defines.as_deref(), code);
    if let Some(assign) = &assign {
        let resolver = Resolver {
            addresses: &result.addresses,
            ..resolver
        };
        if let Some(target) = resolver.storage(assign.target, 0) {
            let address = match (assign.op, assign.value) {
                ("=", Some(value)) => resolver.address(value, 0),
                ("+=" | "-=", Some(value)) => resolver.address(assign.target, 0).and_then(|base| {
                    let offset = integer_offset(value, code)?;
                    let offset = if assign.op == "-=" {
                        offset.checked_neg()?
                    } else {
                        offset
                    };
                    offset_address(base, offset)
                }),
                ("++" | "--", _) => resolver
                    .address(assign.target, 0)
                    .and_then(|base| offset_address(base, if assign.op == "++" { 1 } else { -1 })),
                _ => None,
            };
            result
                .addresses
                .retain(|name, _| !in_storage(name, &target));
            if let Some(address) = address {
                if result
                    .escaped
                    .iter()
                    .any(|place| in_storage(&target, place))
                {
                    result.escape([address.clone()]);
                }
                result.addresses.insert(target, address);
            }
        } else {
            let address = assign.value.and_then(|value| resolver.address(value, 0));
            // This storage may outlive the function or be observed by an opaque call.
            result.escape(address);
            if is_indirect(assign.target, 0) {
                let mut addressed = result.escaped.clone();
                addressed.extend(result.addresses.values().cloned());
                result.invalidate(&addressed);
            }
        }
    } else if let Some(name) = &info.taint.defines {
        // Injected or wrapped definitions without a syntax-level assignment
        // do not establish a local address.
        result.addresses.retain(|key, _| !in_storage(key, name));
    }
    if !result.addresses.is_empty() {
        let primary_target = assign.map(|assign| assign.target);
        invalidate_nested_writes(node, primary_target, &resolver, &mut result, cpp);
    }
    if result.addresses.len() > MAX_FACTS {
        result.addresses.clear();
    }
    result
}

fn invalidate_nested_writes(
    node: Node<'_>,
    primary_target: Option<Node<'_>>,
    resolver: &Resolver<'_>,
    state: &mut State,
    cpp: bool,
) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if matches!(node.fkind(), "lambda_expression" | "compound_statement")
            || is_c_unevaluated_operand(node, resolver.code)
        {
            continue;
        }
        if node.fkind() == "call_expression"
            && let Some(args) = node.child_by_field_name("arguments")
        {
            invalidate_call(args, resolver, state, cpp);
        }
        let target = match node.fkind() {
            "assignment_expression" => node.child_by_field_name("left"),
            "update_expression" => operand(node),
            _ => None,
        };
        if let Some(target) = target.filter(|target| Some(*target) != primary_target) {
            if let Some(place) = resolver.storage(target, 0) {
                state.addresses.retain(|name, _| !in_storage(name, &place));
            } else if is_indirect(target, 0) {
                let mut addressed = state.escaped.clone();
                addressed.extend(state.addresses.values().cloned());
                state.invalidate(&addressed);
            }
        }
        pending.extend(named(node));
    }
}

#[derive(Default)]
struct Reads {
    replaced: BTreeMap<String, BTreeSet<String>>,
    kept: BTreeSet<String>,
    accesses: Vec<(std::ops::Range<usize>, String)>,
}

impl Reads {
    fn collect(&mut self, node: Node<'_>, resolver: &Resolver<'_>, depth: usize) {
        if depth == MAX_DEPTH || is_c_unevaluated_operand(node, resolver.code) {
            return;
        }
        let node = unwrap_parens(node);
        if matches!(node.fkind(), "lambda_expression" | "compound_statement") {
            return;
        }
        if is_indirect(node, 0)
            && let Some(place) = resolver.storage(node, 0)
        {
            let mut ids = Vec::new();
            let mut paths = Vec::new();
            collect_idents_with_paths(node, resolver.code, &mut ids, &mut paths);
            for name in ids.into_iter().chain(paths) {
                self.replaced.entry(name).or_default().insert(place.clone());
            }
            self.accesses.push((node.byte_range(), place));
            return;
        }
        if matches!(node.fkind(), "identifier" | "field_identifier")
            && let Some(name) = text_of(node, resolver.code)
        {
            self.kept.insert(name);
        }
        // Taking a field's address evaluates the pointer but does not load the field.
        if node.fkind() == "pointer_expression" && operator(node) == Some("&") {
            let mut ids = Vec::new();
            let mut paths = Vec::new();
            collect_idents_with_paths(node, resolver.code, &mut ids, &mut paths);
            self.kept.extend(ids);
            self.kept.extend(paths);
            return;
        }
        for child in named(node) {
            self.collect(child, resolver, depth + 1);
        }
    }

    fn apply(&self, uses: &mut Vec<String>) {
        let resolved: BTreeSet<_> = uses
            .iter()
            .filter_map(|name| self.replaced.get(name))
            .flatten()
            .collect();
        if resolved.is_empty() {
            return;
        }
        uses.retain(|name| !self.replaced.contains_key(name) || self.kept.contains(name));
        for place in resolved {
            if !uses.contains(place) {
                uses.push(place.clone());
            }
        }
    }
}

fn store_target(
    assign: &Assignment<'_>,
    resolver: &Resolver<'_>,
    state: &State,
    cpp: bool,
) -> Option<String> {
    let target = resolver.storage(assign.target, 0)?;
    if let Some(value) = assign.value {
        // The right-hand side may rebind the pointer before the store.
        // Require the same destination on both sides of its evaluation.
        let mut afterward = state.clone();
        invalidate_nested_writes(value, None, resolver, &mut afterward, cpp);
        let afterward = Resolver {
            addresses: &afterward.addresses,
            ..*resolver
        };
        if afterward.storage(assign.target, 0).as_deref() != Some(&target) {
            return None;
        }
    }
    Some(target)
}

fn rewrite(info: &mut NodeInfo, node: Node<'_>, resolver: &Resolver<'_>, state: &State, cpp: bool) {
    if matches!(info.kind, StmtKind::Entry | StmtKind::Exit) {
        return;
    }
    let mut reads = Reads::default();
    let mut accesses = AliasAccesses::default();
    if let Some(assign) = assignment(node, info.taint.defines.as_deref(), resolver.code) {
        if is_indirect(assign.target, 0)
            && let Some(target) = store_target(&assign, resolver, state, cpp)
        {
            if info.rmw_assign {
                let mut target_reads = Reads::default();
                target_reads.collect(assign.target, resolver, 0);
                target_reads.apply(&mut info.taint.uses);
                if let Some(pos) = info.taint.uses.iter().position(|name| name == &target) {
                    info.taint.uses.swap(0, pos);
                }
            }
            accesses.store = Some((unwrap_parens(assign.target).byte_range(), target.clone()));
            info.taint.defines = Some(target);
        }
        if let Some(value) = assign.value {
            reads.collect(value, resolver, 0);
        }
    } else {
        reads.collect(node, resolver, 0);
    }
    if info.call.callee.as_deref() == Some("__index_set__") {
        if let Some(value_uses) = info.call.arg_uses.get_mut(1) {
            reads.apply(value_uses);
        }
        return;
    }
    reads.apply(&mut info.taint.uses);
    if let Some(call) = call_node(node, info)
        && let Some(args) = call.child_by_field_name("arguments")
    {
        for (arg, uses) in named(args).zip(&mut info.call.arg_uses) {
            let mut arg_reads = Reads::default();
            arg_reads.collect(arg, resolver, 0);
            arg_reads.apply(uses);
        }
    }
    if let Some(uses) = &mut info.call.sink_reaching_uses {
        reads.apply(uses);
    }
    reads.apply(&mut info.call.whole_command_names);
    if let Some(cond) = &mut info.cond_call {
        for uses in &mut cond.arg_uses {
            reads.apply(uses);
        }
    }
    if info.kind == StmtKind::Return {
        reads.apply(&mut info.returned_idents);
    }
    accesses.loads = reads.accesses;
    if accesses.store.is_some() || !accesses.loads.is_empty() {
        info.c_data_pointer_accesses = Some(Box::new(accesses));
    }
}

pub(super) fn resolve(
    graph: &mut Cfg,
    entry: NodeIndex,
    function: Node<'_>,
    lang: &str,
    code: &[u8],
) {
    let body = function.child_by_field_name("body").unwrap_or(function);
    let Some(text) = code.get(body.byte_range()) else {
        return;
    };
    if (!text.contains(&b'&') && !text.contains(&b'['))
        || (!text.contains(&b'*') && !text.windows(2).any(|pair| pair == b"->"))
        || !crate::pointer::is_enabled()
    {
        return;
    }
    let locals = Locals::collect(function, code, lang == "cpp");
    let nodes: Vec<_> = graph
        .node_weights()
        .map(|info| exact_node(body, info.ast.span))
        .collect();
    let mut inputs: Vec<Option<State>> = vec![None; graph.node_count()];
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; graph.node_count()];
    inputs[entry.index()] = Some(State::default());
    let mut budget = graph.node_count().saturating_mul(16);
    while let Some(index) = pending.pop_front() {
        queued[index.index()] = false;
        let Some(input) = &inputs[index.index()] else {
            continue;
        };
        let output = nodes[index.index()].map_or_else(
            || input.clone(),
            |node| transfer(&graph[index], node, &locals, input, code, lang == "cpp"),
        );
        if budget == 0 || output.escaped.len() > MAX_FACTS {
            return;
        }
        budget -= 1;
        for next in graph.neighbors(index) {
            let changed = match &mut inputs[next.index()] {
                Some(existing) => existing.merge(&output),
                slot @ None => {
                    *slot = Some(output.clone());
                    true
                }
            };
            if changed && !queued[next.index()] {
                pending.push_back(next);
                queued[next.index()] = true;
            }
        }
    }
    for i in graph.node_indices().collect::<Vec<_>>() {
        if let (Some(node), Some(state)) = (nodes[i.index()], &inputs[i.index()]) {
            rewrite(
                &mut graph[i],
                node,
                &Resolver {
                    code,
                    locals: &locals,
                    addresses: &state.addresses,
                },
                state,
                lang == "cpp",
            );
        }
    }
}
