//! Bounded source traversal layered over existing SSA and alias evidence.
mod iterators;

use super::flow::Flow;
use super::model::*;
use super::syntax::*;
use crate::cfg::BodyCfg;
use crate::ssa::const_prop::ConstLattice;
use crate::summary::{FuncSummary, points_to::AliasPosition, ssa_summary::SsaFuncSummary};
use crate::taint::ssa_transfer::CalleeSsaBody;
use std::collections::HashMap;
use tree_sitter::Node;

pub(super) const MAX_OPERATIONS: usize = 256;
pub(super) const MAX_LOOPS: usize = 64;
pub(super) const MAX_DEPTH: usize = 48;
pub(super) const MAX_NODES: usize = 16_384;
pub(super) const MAX_ARGUMENTS: usize = 32;
// Bound the dominator walk and the per-body indexes before building Flow.
// These are analysis budgets, independent of the callee export policy.
pub(super) const MAX_BLOCKS: usize = 2_048;
pub(super) const MAX_VALUES: usize = 32_768;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Binding {
    id: Value,
    kind: Collection,
    size: Bound,
    int: Option<i64>,
    // A full slice of a tuple can return the same tuple. Require a list
    // before charging for a copy of a sequence.
    list: bool,
}

impl Binding {
    fn param(index: usize, kind: Collection) -> Self {
        let id = Value::Param(index as u32);
        Self {
            id,
            kind,
            size: if kind == Collection::Unknown || kind == Collection::Iterator {
                Bound::Unknown
            } else {
                Bound::Length(id)
            },
            int: None,
            list: false,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Context {
    parent: Option<u16>,
    conditional: bool,
    // A closure may have a separate CFG. Its body cannot be ruled dead
    // by the enclosing function's SSA.
    in_callback: bool,
    depth: usize,
}

struct Extractor<'a> {
    bytes: &'a [u8],
    python: bool,
    flow: Flow<'a>,
    imports: &'a Imports<'a>,
    vars: HashMap<&'a str, Binding>,
    ordinals: HashMap<(u32, u32), Vec<(&'a str, u32)>>,
    facts: FunctionFacts,
    budget: usize,
    // Charge a terminating branch at most once per loop entry. Distinct
    // branches which terminate the same loop are mutually exclusive.
    exits: Vec<Cost>,
}

pub(super) fn analyze<'a>(
    function: Node<'_>,
    bytes: &'a [u8],
    body: &'a BodyCfg,
    lowered: &'a CalleeSsaBody,
    ssa: Option<&SsaFuncSummary>,
    summary: &'a FuncSummary,
    imports: &'a Imports<'a>,
) -> Option<FunctionFacts> {
    if lowered.ssa.blocks.len() > MAX_BLOCKS
        || lowered.ssa.num_values() > MAX_VALUES
        || body.graph.node_count() > MAX_NODES
        || body.meta.params.len() > MAX_OPERATIONS
        || summary.callees.len() > MAX_NODES
    {
        return Some(FunctionFacts {
            span: function.into(),
            incomplete: true,
            cost: Cost::unknown(),
            ..Default::default()
        });
    }
    let root = function.child_by_field_name("body").unwrap_or(function);
    let flow = Flow::new(body, lowered, bytes);
    let mut facts = FunctionFacts {
        span: function.into(),
        natural_loops: flow.natural_loop_count().min(u16::MAX as usize) as u16,
        ..Default::default()
    };
    if let Some(ssa) = ssa {
        facts.returns_fresh = ssa.points_to.returns_fresh_alloc;
        facts.incomplete |= ssa.points_to.overflow || ssa.field_points_to.overflow;
        for edge in &ssa.points_to.edges {
            if let AliasPosition::Param(i) = edge.source
                && edge.target == AliasPosition::Return
            {
                facts.returned_aliases.push(i);
            }
        }
        facts.returned_aliases.sort_unstable();
        facts.returned_aliases.dedup();
        for (index, _) in &ssa.field_points_to.param_field_writes {
            if (*index as usize) < summary.param_count {
                facts.mutated.push(Value::Param(*index))
            }
        }
    }
    if summary.lang == "cpp" {
        return super::cpp::analyze(function, bytes, imports, summary, flow, facts);
    }
    if summary.lang == "c" {
        return super::c::analyze(function, bytes, imports, summary, flow, facts);
    }
    if summary.lang == "ruby" {
        return super::ruby::analyze(function, bytes, imports, summary, flow, facts);
    }
    if summary.lang == "php" {
        return super::php::analyze(function, bytes, imports, summary, flow, facts);
    }
    if summary.lang == "java" {
        return super::java::analyze(function, bytes, imports, summary, flow, facts);
    }
    if summary.lang == "go" {
        return super::go::analyze(function, bytes, imports, summary, flow, facts);
    }
    if super::ecma::supports(&summary.lang) {
        return super::ecma::analyze(function, bytes, imports, summary, flow, facts);
    }
    let mut scan = Extractor {
        bytes,
        python: summary.lang == "python",
        flow,
        imports,
        vars: HashMap::new(),
        ordinals: HashMap::new(),
        facts,
        budget: MAX_NODES,
        exits: Vec::new(),
    };
    for site in &summary.callees {
        if let Some(point) = site.span {
            scan.ordinals
                .entry(point)
                .or_default()
                .push((&site.name, site.ordinal));
        }
    }
    let mut annotations = HashMap::new();
    if let Some(params) = function.child_by_field_name("parameters") {
        for parameter in children(params) {
            let Some(ty) = parameter.child_by_field_name("type") else {
                continue;
            };
            let ident = parameter
                .child_by_field_name("pattern")
                .or_else(|| parameter.child_by_field_name("name"))
                .or_else(|| parameter.named_child(0));
            if let Some(ident) = ident {
                annotations.insert(text(ident, bytes), text(ty, bytes));
            }
        }
    }
    for (i, name) in body.meta.params.iter().enumerate() {
        let ty = annotations.get(name.as_str()).copied().unwrap_or_default();
        let base = if scan.python {
            python_base(ty).unwrap_or("")
        } else {
            ty
        };
        let mut binding = Binding::param(i, collection(base));
        binding.list = scan.python && base == "list";
        scan.vars.insert(name, binding);
    }
    let cost = scan.visit(root, Context::default());
    let mut facts = scan.facts;
    if facts.loops.is_empty()
        && facts.operations.is_empty()
        && facts.mutated.is_empty()
        && !facts.incomplete
        && facts.returned_aliases.is_empty()
        && !facts.returns_fresh
    {
        return None;
    }
    facts.incomplete |= !cost.fits_summary();
    facts.cost = if facts.incomplete {
        Cost::unknown()
    } else {
        cost
    };
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    Some(facts)
}

impl<'a> Extractor<'a> {
    fn name(&self, n: Node<'_>) -> &'a str {
        text(n, self.bytes)
    }

    fn builtin(&self, name: &str) -> bool {
        self.python && self.imports.unbound(name) && !self.vars.contains_key(name)
    }

    fn integer(&self, node: Node<'_>) -> Option<i64> {
        let node = peel(node);
        match node.kind() {
            "integer" | "integer_literal" | "unary_operator" | "unary_expression"
                if node.end_byte() - node.start_byte() < 32 =>
            {
                let raw = self.name(node);
                // Rust integral suffixes (e.g. 1_usize) are not digits.
                let raw = if self.python {
                    raw
                } else {
                    raw.split(['i', 'u']).next()?
                };
                let n = raw.replace('_', "");
                let magnitude = n.strip_prefix('-').unwrap_or(&n);
                for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
                    if let Some(digits) = magnitude.strip_prefix(prefix) {
                        let value = i64::from_str_radix(digits, radix).ok()?;
                        return Some(if n.starts_with('-') { -value } else { value });
                    }
                }
                n.parse().ok()
            }
            "identifier" => {
                let name = self.name(node);
                if let Some(value) = self.vars.get(name) {
                    return value.int;
                }
                match self.flow.constant(name, node.start_byte()) {
                    Some(ConstLattice::Int(n)) => Some(*n),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn truth(&self, node: Node<'_>) -> Option<bool> {
        let node = peel(node);
        match node.kind() {
            "true" => Some(true),
            "false" => Some(false),
            "boolean_literal" => Some(self.name(node) == "true"),
            "integer" => self.integer(node).map(|v| v != 0),
            "identifier" => match self.flow.constant(self.name(node), node.start_byte()) {
                Some(ConstLattice::Bool(v)) => Some(*v),
                _ => None,
            },
            _ => None,
        }
    }

    fn binding(&self, node: Node<'_>) -> Binding {
        let node = peel(node);
        let mut local = Binding {
            id: Value::Local(node.start_byte() as u32),
            ..Default::default()
        };
        match node.kind() {
            "identifier" => {
                let name = self.name(node);
                self.vars
                    .get(name)
                    .copied()
                    .or_else(|| {
                        self.flow
                            .parameter(name, node.start_byte())
                            .map(|i| Binding::param(i, Collection::Unknown))
                    })
                    .unwrap_or_default()
            }
            "string" if self.python => {
                local.kind = Collection::Text;
                local
            }
            "subscript" if self.python => {
                let Some(source) = full_slice(node, self.bytes) else {
                    return Binding::default();
                };
                let source = self.binding(source);
                if !source.list {
                    return Binding::default();
                }
                local.kind = source.kind;
                local.list = true;
                local.size = source.size;
                local
            }
            "binary_operator" | "macro_invocation" => {
                let Some(size) = filled_size(node, self.bytes) else {
                    return Binding::default();
                };
                local.kind = Collection::Sequence;
                local.list = self.python;
                local.size = self.scalar(size);
                local
            }
            "list" | "tuple" | "array_expression" | "dictionary" | "set" => {
                local.list = node.kind() == "list";
                local.kind = match node.kind() {
                    "dictionary" => Collection::Map,
                    "set" => Collection::Set,
                    _ => Collection::Sequence,
                };
                local.size = if let Some(n) = node.child_by_field_name("length") {
                    self.scalar(n)
                } else if children(node).any(|c| {
                    self.python && self.name(c).trim_start().starts_with('*')
                        || matches!(
                            c.kind(),
                            "list_splat" | "dictionary_splat" | "spread_element"
                        )
                }) {
                    Bound::Unknown
                } else {
                    Bound::Fixed(children(node).count() as u64)
                };
                local
            }
            "call" | "call_expression" => {
                if let Some(c) = call(node, self.bytes) {
                    let func = self.name(c.function);
                    if self.builtin(func) {
                        // Python len() returns an integer, independent of the
                        // collection. Updating a local cursor cannot mutate it.
                        if func == "len" && c.args.named_child_count() == 1 {
                            return local;
                        }
                        local.list = func == "list";
                        local.kind = collection(func);
                        if local.kind != Collection::Unknown && c.args.named_child_count() == 0 {
                            local.size = Bound::Fixed(0);
                            return local;
                        }
                    } else if !self.python
                        && rust_constructor(func)
                        && let Some((name, _)) = func.rsplit_once("::")
                    {
                        local.kind = collection(name);
                        // Reserving capacity creates an empty collection.
                        local.size = Bound::Fixed(0);
                        return local;
                    }
                    if !self.python
                        && c.leaf == "len"
                        && let Some(receiver) = c.receiver
                        && receiver.kind() == "identifier"
                        && matches!(
                            self.binding(receiver).kind,
                            Collection::Sequence | Collection::Text
                        )
                    {
                        return local;
                    }
                    if local.kind != Collection::Unknown {
                        local.size = Bound::Length(local.id);
                        return local;
                    }
                    if let Some(receiver) = c.receiver
                        && matches!(c.leaf, "copy" | "clone" | "to_vec" | "to_owned")
                        && peel(receiver).kind() == "identifier"
                    {
                        let source = self.binding(receiver);
                        if source.kind != Collection::Unknown {
                            local.kind = source.kind;
                            local.list = source.list;
                            local.size = source.size;
                            return local;
                        }
                    }
                }
                Binding::default()
            }
            "integer" | "integer_literal" => {
                local.int = self.integer(node);
                local
            }
            _ => Binding::default(),
        }
    }

    fn scalar(&self, node: Node<'_>) -> Bound {
        if let Some(i) = self.integer(node) {
            return Bound::Fixed(i.max(0) as u64);
        }
        if let Some(c) = call(peel(node), self.bytes)
            && c.leaf == "len"
            && let Some(value) = c
                .receiver
                .filter(|_| !self.python)
                .or_else(|| self.builtin("len").then(|| c.args.named_child(0)).flatten())
        {
            return self.binding(value).size;
        }
        match self.binding(node).id {
            Value::Param(i) => Bound::Scalar(Value::Param(i)),
            _ => Bound::Unknown,
        }
    }

    fn dependencies(&mut self, node: Node<'_>) -> Vec<Value> {
        let Some(params) = self.flow.dependencies(span(node)) else {
            self.facts.incomplete = true;
            return vec![Value::Unknown];
        };
        let mut values: Vec<_> = params.into_iter().map(|i| Value::Param(i as u32)).collect();
        let mut stack = vec![node];
        let mut visited = 0;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > 128 {
                self.facts.incomplete = true;
                values.push(Value::Unknown);
                break;
            }
            if n.kind() == "identifier" {
                let id = self.binding(n).id;
                if id != Value::Unknown {
                    values.push(id)
                }
            } else if !matches!(
                n.kind(),
                "closure_expression" | "lambda" | "function_item" | "function_definition"
            ) {
                for child in children(n).take(129 - stack.len().min(129)) {
                    if !matches!(child.kind(), "attribute_identifier" | "field_identifier")
                        && n.child_by_field_name("attribute") != Some(child)
                    {
                        stack.push(child)
                    }
                }
            }
        }
        values.sort_unstable();
        values.dedup();
        if values.len() > MAX_ARGUMENTS {
            self.facts.incomplete = true;
            values.truncate(MAX_ARGUMENTS - 1);
            values.push(Value::Unknown);
        }
        values
    }

    fn record(
        &mut self,
        node: Node<'_>,
        ctx: Context,
        kind: OperationKind,
        subject: Binding,
        units: Bound,
    ) -> Cost {
        if self.facts.operations.len() >= MAX_OPERATIONS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        if kind == OperationKind::Mutation {
            self.facts.mutated.push(subject.id);
            if subject.id == Value::Unknown {
                self.facts.incomplete = true
            }
            for v in self.vars.values_mut().filter(|v| v.id == subject.id) {
                v.size = Bound::Unknown;
                v.int = None;
            }
        }
        let point: Span = node.into();
        let mut ordinal = None;
        let mut arguments = vec![];
        if let Some(call) = call(node, self.bytes) {
            // Some graph nodes represent a whole binding or return. Only
            // accept that node for its direct RHS, never an unrelated
            // nested call with the same name.
            let anchor = statement_anchor(node).map(Span::from);
            for at in std::iter::once(point).chain(anchor) {
                let Some(candidates) = self.ordinals.get(&(at.line, at.col)) else {
                    continue;
                };
                let mut matched = candidates.iter().filter(|(name, _)| {
                    *name == self.name(call.function)
                        || name.rsplit(['.', ':']).next() == Some(call.leaf)
                });
                if let Some((_, n)) = matched.next()
                    && matched.next().is_none()
                {
                    ordinal = Some(*n);
                    break;
                }
            }
            for arg in children(call.args) {
                if arguments.len() >= MAX_ARGUMENTS {
                    self.facts.incomplete = true;
                    break;
                }
                arguments.push(self.binding(arg).id);
            }
        }
        let mut repeated_by = ctx.parent;
        while let Some(index) = repeated_by {
            let region = &self.facts.loops[index as usize];
            let loc = (region.span.start as usize, region.span.end as usize);
            if region.bound.may_repeat()
                && (region.natural.is_none() || self.flow.repeats(loc, span(node)) != Some(false))
            {
                break;
            }
            repeated_by = region.parent;
        }
        let dependencies = self.dependencies(node);
        self.facts.operations.push(Operation {
            span: point,
            kind,
            subject: subject.id,
            collection: subject.kind,
            units,
            enclosing_loop: ctx.parent,
            repeated_by,
            conditional: ctx.conditional,
            ordinal,
            arguments,
            dependencies,
        });
        match kind {
            OperationKind::Allocate => Cost::allocate(units),
            OperationKind::Copy | OperationKind::Rebuild => {
                Cost::allocate(units).then(Cost::work(units))
            }
            OperationKind::Io => Cost::io(),
            OperationKind::Call | OperationKind::Callback => Cost::unknown(),
            _ => Cost::work(units),
        }
    }

    fn visit(&mut self, node: Node<'_>, mut ctx: Context) -> Cost {
        if ctx.depth >= MAX_DEPTH || self.budget == 0 || self.vars.len() > 512 {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        self.budget -= 1;
        ctx.depth += 1;
        match node.kind() {
            "function_item"
            | "function_definition"
            | "lambda"
            | "closure_expression"
            | "async_block"
            | "class_definition"
            | "macro_definition"
            | "type_item" => Cost::default(),
            "generator_expression" => self.generator_setup(node, ctx),
            "block" => self.block(node, ctx),
            "return_statement" | "return_expression" | "break_statement" | "break_expression"
            | "raise_statement" => {
                if let Some(index) = ctx.parent {
                    self.facts.loops[index as usize].early_exit = true;
                }
                self.all(node, ctx)
            }
            "if_statement" | "if_expression" | "elif_clause" | "conditional_expression" => {
                self.branch(node, ctx)
            }
            "match_expression" | "match_statement" => {
                let mut cost = Cost::default();
                let mut alternatives = Cost::default();
                for child in children(node) {
                    if matches!(child.kind(), "match_block" | "block") {
                        let before = self.vars.clone();
                        // Include a possible unmatched path. Discard identities
                        // that differ between arms, even if sizes are equal.
                        let mut merged = before.clone();
                        for arm in children(child) {
                            if self.budget == 0 {
                                self.facts.incomplete = true;
                                break;
                            }
                            self.vars.clone_from(&before);
                            alternatives = alternatives.alternative(self.visit(
                                arm,
                                Context {
                                    conditional: true,
                                    ..ctx
                                },
                            ));
                            self.join_vars(&merged);
                            std::mem::swap(&mut self.vars, &mut merged);
                        }
                        self.vars = merged;
                        self.invalidate_mutated();
                    } else {
                        cost = cost.then(self.visit(child, ctx))
                    }
                }
                cost.then(alternatives)
            }
            "boolean_operator" | "binary_expression" => {
                let Some(op) = node
                    .child_by_field_name("operator")
                    .filter(|op| matches!(self.name(*op), "and" | "or" | "&&" | "||"))
                else {
                    return self.all(node, ctx);
                };
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return self.all(node, ctx);
                };
                let cost = self.visit(left, ctx);
                let cond = self.truth(left);
                if cond == Some(matches!(self.name(op), "or" | "||")) {
                    cost
                } else {
                    cost.then(self.visit(
                        right,
                        Context {
                            conditional: ctx.conditional || cond.is_none(),
                            ..ctx
                        },
                    ))
                }
            }
            "for_statement" | "for_expression" | "while_statement" | "while_expression"
            | "loop_expression" => self.explicit_loop(node, ctx),
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" => {
                self.comprehension(node, ctx, true)
            }
            "assignment"
            | "named_expression"
            | "let_declaration"
            | "assignment_expression"
            | "augmented_assignment"
            | "compound_assignment_expr" => self.assign(node, ctx),
            "call" | "call_expression" => self.invocation(node, ctx),
            "subscript" if self.python => {
                let cost = self.all(node, ctx);
                let Some(source) = full_slice(node, self.bytes) else {
                    return cost;
                };
                let input = self.binding(source);
                if !input.list {
                    return cost;
                }
                cost.then(self.record(node, ctx, OperationKind::Copy, input, input.size))
            }
            "binary_operator" | "macro_invocation" => {
                let Some(size) = filled_size(node, self.bytes) else {
                    return self.all(node, ctx);
                };
                let input = self.binding(node);
                let mut cost = self.visit(size, ctx);
                if self.python {
                    // Count the one-element seed once, without treating it
                    // as a second independent scratch allocation.
                    cost = cost.then(Cost::allocate(Bound::Fixed(1)));
                }
                cost.then(self.record(node, ctx, OperationKind::Allocate, input, input.size))
                    .then(Cost::work(input.size))
            }
            "list" | "array_expression" | "dictionary" | "set" => {
                let input = self.binding(node);
                self.all(node, ctx).then(self.record(
                    node,
                    ctx,
                    OperationKind::Allocate,
                    input,
                    input.size,
                ))
            }
            "comparison_operator" if node.named_child_count() == 2 => {
                let mut cost = self.all(node, ctx);
                if let (Some(left), Some(right)) = (node.named_child(0), node.named_child(1))
                    && matches!(
                        self.bytes
                            .get(left.end_byte()..right.start_byte())
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .map(str::trim),
                        Some("in" | "not in")
                    )
                {
                    let value = self.binding(right);
                    let kind = match value.kind {
                        Collection::Sequence => OperationKind::LinearScan,
                        Collection::Map | Collection::Set => OperationKind::KeyLookup,
                        _ => return cost,
                    };
                    cost = cost.then(self.record(
                        node,
                        ctx,
                        kind,
                        value,
                        if kind == OperationKind::LinearScan {
                            value.size
                        } else {
                            Bound::Fixed(1)
                        },
                    ));
                }
                cost
            }
            _ => self.all(node, ctx),
        }
    }

    fn all(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        let mut cost = Cost::default();
        for child in children(node) {
            if self.budget == 0 {
                self.facts.incomplete = true;
                break;
            }
            cost = cost.then(self.visit(child, ctx));
        }
        cost
    }

    fn assign(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        let Some(target) = node
            .child_by_field_name("left")
            .or_else(|| node.child_by_field_name("pattern"))
            .or_else(|| node.child_by_field_name("name"))
        else {
            return self.all(node, ctx);
        };
        let Some(rhs) = node
            .child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value"))
        else {
            return Cost::default();
        };
        let mut cost = self.visit(rhs, ctx);
        let target = peel(target);
        // Rust's discard pattern evaluates the expression but never writes
        // through a reference. Treating it as an unknown mutation invalidates
        // every other operation in this function.
        if !self.python && target.kind() == "_" {
            return cost;
        }
        let augmented = matches!(
            node.kind(),
            "augmented_assignment" | "compound_assignment_expr"
        );
        if ctx.parent.is_some() && target.kind() == "identifier" {
            let prior = self.binding(target);
            if rebuild(node, target, rhs, self.bytes, prior.kind) {
                // A loop-carried prefix has no invariant per-visit width.
                // Keep the total unknown until the seed and all uses are proven.
                cost = cost.then(self.record(
                    node,
                    ctx,
                    OperationKind::Rebuild,
                    prior,
                    Bound::Unknown,
                ));
            }
        }
        if augmented || target.kind() != "identifier" {
            let owner = target
                .child_by_field_name("value")
                .or_else(|| target.named_child(0))
                .unwrap_or(target);
            let binding = self.binding(owner);
            cost = cost.then(self.visit(target, ctx)).then(self.record(
                node,
                ctx,
                OperationKind::Mutation,
                binding,
                Bound::Fixed(1),
            ));
        }
        if target.kind() == "identifier" {
            let mut value = if augmented {
                Binding::default()
            } else {
                self.binding(rhs)
            };
            // An unresolved assignment may alias an input. Only syntax
            // proving a new value (a literal or constructor) gets a local ID.
            if let Some(ty) = node.child_by_field_name("type") {
                let kind = collection(self.name(ty));
                if kind != Collection::Unknown {
                    value.kind = kind;
                    if value.size == Bound::Unknown && value.id != Value::Unknown {
                        value.size = Bound::Length(value.id)
                    }
                }
            }
            self.vars.insert(self.name(target), value);
        }
        cost
    }

    fn branch(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        let ternary = node.kind() == "conditional_expression";
        let (Some(test), Some(yes)) = (
            if ternary {
                node.named_child(1)
            } else {
                node.child_by_field_name("condition")
            },
            if ternary {
                node.named_child(0)
            } else {
                node.child_by_field_name("consequence")
            },
        ) else {
            return self.all(node, ctx);
        };
        let no = node
            .child_by_field_name("alternative")
            .or_else(|| node.named_child(2));
        let predicate = self.visit(test, ctx);
        let known = self.truth(test);
        let arm = Context {
            conditional: ctx.conditional || known.is_none(),
            ..ctx
        };
        if known == Some(true) {
            return predicate.then(self.visit(yes, arm));
        }
        let before = self.vars.clone();
        let left = if known.is_none() {
            self.visit(yes, arm)
        } else {
            Cost::default()
        };
        let left_vars = std::mem::replace(&mut self.vars, before);
        let right = if self.python && !ternary {
            let mut cost = Cost::default();
            // Python flattens elif and else clauses into siblings.
            for alt in children(node).skip(2) {
                let alternative = self.visit(alt, arm);
                cost = cost.alternative(alternative);
                if alt
                    .child_by_field_name("condition")
                    .and_then(|n| self.truth(n))
                    == Some(true)
                {
                    break;
                }
            }
            cost
        } else {
            no.map(|n| self.visit(n, arm)).unwrap_or_default()
        };
        if known.is_none() {
            self.join_vars(&left_vars)
        }
        predicate.then(left.alternative(right))
    }

    fn join_vars(&mut self, other: &HashMap<&'a str, Binding>) {
        for (name, value) in other {
            if self.vars.get(name) != Some(value) {
                self.vars.insert(*name, Binding::default());
            }
        }
        for (name, value) in &mut self.vars {
            if !other.contains_key(name) {
                *value = Binding::default()
            }
        }
    }

    fn begin_loop(
        &mut self,
        node: Node<'_>,
        ctx: Context,
        kind: LoopKind,
        input: Binding,
    ) -> Option<Context> {
        if self.facts.loops.len() >= MAX_LOOPS {
            self.facts.incomplete = true;
            return None;
        }
        let index = self.facts.loops.len() as u16;
        self.exits.push(Cost::default());
        self.facts.loops.push(LoopFact {
            span: node.into(),
            kind,
            input: input.id,
            bound: input.size,
            parent: ctx.parent,
            conditional: ctx.conditional,
            early_exit: false,
            natural: self.flow.repeats(span(node), span(node)),
        });
        Some(Context {
            parent: Some(index),
            ..ctx
        })
    }

    fn bind_item(&mut self, pattern: Node<'_>, ctx: Context) {
        let pattern = peel(pattern);
        if pattern.kind() == "identifier" {
            if let Some(index) = ctx.parent {
                self.vars.insert(
                    self.name(pattern),
                    Binding {
                        id: Value::Item(index),
                        ..Default::default()
                    },
                );
            }
        } else if matches!(
            pattern.kind(),
            "tuple_pattern" | "pattern_list" | "tuple" | "lambda_parameters" | "closure_parameters"
        ) {
            for name in children(pattern)
                .map(peel)
                .filter(|n| n.kind() == "identifier")
            {
                self.bind_item(name, ctx)
            }
        }
    }

    fn explicit_loop(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        let Some(body) = node.child_by_field_name("body") else {
            return self.all(node, ctx);
        };
        let iterable = node
            .child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value"));
        let test = node.child_by_field_name("condition");
        let kind = if iterable.is_some() {
            LoopKind::For
        } else {
            LoopKind::While
        };
        let mut input = iterable.map(|n| self.iteration(n, 0)).unwrap_or_default();
        if input.kind == Collection::Sequence && probe(node, self.bytes).is_some() {
            // The modeled body below already charges the traversal.
            self.record(node, ctx, OperationKind::LinearScan, input, input.size);
        }
        let original = input.size;
        let mut head = iterable.map(|n| self.visit(n, ctx)).unwrap_or_default();
        let skip = test.and_then(|test| self.truth(test)) == Some(false);
        let one_pass = self.ends_loop(body);
        if skip {
            input.size = Bound::Fixed(0);
        } else if one_pass && input.size != Bound::Fixed(0) {
            input.size = Bound::Fixed(1);
        }
        let Some(inner) = self.begin_loop(node, ctx, kind, input) else {
            return Cost::unknown();
        };
        let index = inner.parent.unwrap() as usize;
        if let Some(test) = test {
            // A while condition is evaluated even when its body is skipped.
            // If a back edge remains, the total test count is unknown.
            let checks = if skip || one_pass {
                Bound::Fixed(1)
            } else {
                Bound::Unknown
            };
            head = head.then(self.visit(test, inner).repeated(checks));
        }
        if input.size != Bound::Fixed(0) {
            let before = self.vars.clone();
            if let Some(source) = iterable {
                head = head.then(self.adapters(source, inner));
            }
            let target = node
                .child_by_field_name("left")
                .or_else(|| node.child_by_field_name("pattern"));
            if let Some(pattern) = target {
                self.bind_item(pattern, inner)
            }
            let start = self.facts.operations.len();
            let mut each = Cost::work(Bound::Fixed(1)).then(self.visit(body, inner));
            if self.python {
                self.join_vars(&before);
            } else {
                let after = std::mem::replace(&mut self.vars, before);
                for (name, value) in &mut self.vars {
                    if after
                        .get(name)
                        .is_some_and(|new| new != value && !matches!(new.id, Value::Item(_)))
                    {
                        *value = Binding::default();
                    }
                }
            }
            self.invalidate_mutated();
            let changed: Vec<_> = self.facts.operations[start..].iter()
                .filter(|op|op.kind == OperationKind::Mutation)
                .filter(|op|!matches!(op.subject,Value::Local(offset) if offset>=body.start_byte() as u32))
                .map(|op|op.subject).collect();
            if !one_pass && self.python && changed.contains(&input.id) {
                self.facts.loops[index].bound = Bound::Unknown;
            }
            let bound = self.facts.loops[index].bound;
            if bound.may_repeat() && !changed.is_empty() {
                // A write later in this iteration can change the size read at
                // the beginning of the next one, including through an alias.
                for operation in &mut self.facts.operations[start..] {
                    if changed.contains(&operation.subject)
                        && matches!(
                            operation.kind,
                            OperationKind::Copy | OperationKind::LinearScan
                        )
                    {
                        operation.units = Bound::Unknown;
                        each.cpu = Count::Units(Bound::Unknown);
                        if operation.kind == OperationKind::Copy {
                            each.allocation = Count::Units(Bound::Unknown)
                        }
                    }
                }
                for nested in &mut self.facts.loops[index + 1..] {
                    if changed.contains(&nested.input) {
                        nested.bound = Bound::Unknown;
                        each = Cost::unknown();
                    }
                }
            }
            let once = std::mem::take(&mut self.exits[index]);
            let iterations = if one_pass {
                each.if_nonempty(original)
            } else {
                each.repeated(bound)
            };
            head = head.then(iterations).then(once.if_nonempty(bound));
        }
        if let Some(alt) = node.child_by_field_name("alternative") {
            head = head.then(self.visit(
                alt,
                Context {
                    conditional: true,
                    ..ctx
                },
            ));
        }
        head
    }

    fn invalidate_mutated(&mut self) {
        for value in self.vars.values_mut() {
            if self.facts.mutated.contains(&value.id) {
                value.size = Bound::Unknown;
                value.int = None;
            }
        }
    }

    // A terminal statement alone is insufficient when a continue can bypass
    // it. In ambiguous control flow, preserve the original iteration bound.
    fn ends_loop(&self, block: Node<'_>) -> bool {
        for child in children(block) {
            if terminal(child) {
                return true;
            }
            if self.name(child).contains("continue") {
                return false;
            }
        }
        false
    }

    fn block(&mut self, node: Node<'_>, mut ctx: Context) -> Cost {
        let mut cost = Cost::default();
        let first = self.facts.operations.len();
        let mut shadows = Vec::new();
        let mut guards = Vec::new();
        for child in children(node) {
            if self.budget == 0 {
                self.facts.incomplete = true;
                break;
            }
            if !ctx.in_callback && !self.flow.reachable(span(child)) {
                continue;
            }
            // A guard with an early return excludes the rest of the block.
            // Save its prefix once and combine both possible paths in reverse
            // order, without cloning the cost of every preceding statement.
            let stmt = statement(child);
            if matches!(stmt.kind(), "if_statement" | "if_expression")
                && stmt.child_by_field_name("alternative").is_none()
                && let Some(test) = stmt.child_by_field_name("condition")
                && let Some(arm) = stmt.child_by_field_name("consequence")
                && self.ends_loop(arm)
            {
                self.budget -= 1;
                let nested = Context {
                    depth: ctx.depth + 1,
                    ..ctx
                };
                cost = cost.then(self.visit(test, nested));
                match self.truth(test) {
                    Some(false) => continue,
                    Some(true) => {
                        cost = cost.then(self.visit(arm, nested));
                        break;
                    }
                    None => {}
                }
                let vars = self.vars.clone();
                ctx.conditional = true;
                let exit = self.visit(
                    arm,
                    Context {
                        conditional: true,
                        ..nested
                    },
                );
                self.vars = vars;
                if exit != Cost::default() {
                    if guards.len() >= MAX_DEPTH {
                        self.facts.incomplete = true;
                        break;
                    }
                    guards.push((std::mem::take(&mut cost), exit));
                }
                continue;
            }
            if child.kind() == "let_declaration"
                && let Some(target) = child.child_by_field_name("pattern")
                && target.kind() == "identifier"
            {
                let name = self.name(target);
                shadows.push((name, self.vars.get(name).copied()));
            }
            cost = cost.then(self.visit(child, ctx));
            if terminal(child)
                || matches!(
                    statement(child).kind(),
                    "continue_expression" | "continue_statement"
                )
            {
                break;
            }
            if matches!(statement(child).kind(), "if_statement" | "if_expression")
                && statement(child)
                    .child_by_field_name("consequence")
                    .is_some_and(|block| self.ends_loop(block))
            {
                ctx.conditional = true;
            }
        }
        for (prefix, exit) in guards.into_iter().rev() {
            cost = prefix.then(exit.alternative(cost));
        }
        for (name, prior) in shadows.into_iter().rev() {
            if let Some(binding) = prior {
                self.vars.insert(name, binding);
            } else {
                self.vars.remove(name);
            }
        }
        if !self.python {
            self.invalidate_mutated()
        }
        if let Some(index) = ctx.parent.map(usize::from)
            && !ctx.in_callback
            && self.facts.loops[index].bound.may_repeat()
            && matches!(
                self.facts.loops[index].kind,
                LoopKind::For | LoopKind::While
            )
            && self.ends_loop(node)
        {
            let parent = self.facts.loops[index].parent;
            for op in &mut self.facts.operations[first..] {
                if op.repeated_by == ctx.parent {
                    op.repeated_by = parent
                }
            }
            let old = std::mem::take(&mut self.exits[index]);
            self.exits[index] = old.alternative(cost);
            return Cost::default();
        }
        cost
    }
}

fn statement(node: Node<'_>) -> Node<'_> {
    if node.kind() == "expression_statement" {
        node.named_child(0).unwrap_or(node)
    } else {
        node
    }
}

fn terminal(node: Node<'_>) -> bool {
    matches!(
        statement(node).kind(),
        "break_statement"
            | "break_expression"
            | "return_statement"
            | "return_expression"
            | "raise_statement"
    )
}
