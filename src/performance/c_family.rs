//! Shared control flow for the C and C++ previews. Each language proves
//! the collection, caller, iteration bound and units of its own operations.
pub(super) mod guards;
use super::{
    extract::{MAX_ARGUMENTS, MAX_DEPTH, MAX_OPERATIONS},
    flow::Flow,
    model::*,
    syntax::*,
};
use crate::summary::FuncSummary;
use tree_sitter::Node;

pub(super) fn exact(function: Node<'_>, pos: Span) -> Option<Node<'_>> {
    function
        .named_descendant_for_byte_range(pos.start as usize, pos.end as usize)
        .filter(|n| Span::from(*n) == pos)
}

pub(super) fn only(n: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(n);
    let one = parts.next()?;
    parts.next().is_none().then_some(one)
}

pub(super) fn has(n: Node<'_>, kind: &str) -> bool {
    // The C++ grammar preserves alternative operator spellings.
    n.children(&mut n.walk()).any(|op| {
        op.kind() == kind
            || matches!(
                (kind, op.kind()),
                ("&&", "and") | ("||", "or") | ("!", "not") | ("!=", "not_eq")
            )
    })
}

pub(super) fn args(list: Node<'_>) -> Option<Vec<Node<'_>>> {
    (list.kind() == "argument_list" && list.named_child_count() <= MAX_ARGUMENTS)
        .then(|| children(list).map(peel).collect())
}

pub(super) trait Dialect: Sized {
    fn value(&self, n: Node<'_>) -> Value;
    fn input_mask(&self, n: Node<'_>) -> u32 {
        guards::bit(self.value(n))
    }
    fn branch_limit(&self, _n: Node<'_>, _taken: bool) -> Option<u32> {
        None
    }
    fn constant(&self, n: Node<'_>) -> Option<bool>;
    fn region(scan: &mut Scan<'_, Self>, n: Node<'_>, ctx: Context) -> Cost;
    fn operation(&self, n: Node<'_>) -> Option<(OperationKind, Value, Bound)>;
    fn collection(&self, subject: Value, kind: OperationKind, units: Bound) -> Collection;
    fn cost(kind: OperationKind, units: Bound) -> Cost;
}

#[derive(Clone, Copy, Default)]
pub(super) struct Context {
    pub(super) parent: Option<u16>,
    pub(super) conditional: bool,
    pub(super) guarded: bool,
    pub(super) limits: u32,
    pub(super) depth: usize,
}

pub(super) struct Scan<'a, B> {
    pub(super) bytes: &'a [u8],
    pub(super) bindings: B,
    pub(super) flow: Flow<'a>,
    pub(super) summary: &'a FuncSummary,
    pub(super) facts: FunctionFacts,
    pub(super) remaining: usize,
}

impl<B: Dialect> Scan<'_, B> {
    pub(super) fn record(
        &mut self,
        node: Node<'_>,
        ctx: Context,
        kind: OperationKind,
        subject: Value,
        units: Bound,
    ) -> Cost {
        if self.facts.operations.len() >= MAX_OPERATIONS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        let point = Span::from(node);
        let mut ordinal = None;
        let mut arguments = Vec::new();
        if let Some(c) = call(node, self.bytes) {
            if c.args.named_child_count() > MAX_ARGUMENTS {
                self.facts.incomplete = true;
                return Cost::unknown();
            }
            let mut matches = self.summary.callees.iter().filter(|site| {
                site.span == Some((point.line, point.col))
                    && site.name == text(c.function, self.bytes)
                    && c.receiver.is_none()
            });
            if let (Some(site), None) = (matches.next(), matches.next()) {
                ordinal = Some(site.ordinal)
            }
            if let Some(values) = args(c.args) {
                arguments.extend(values.into_iter().map(|v| self.bindings.value(v)));
            }
        }
        let repeated_by = ctx.parent.filter(|&index| {
            let r = &self.facts.loops[index as usize];
            r.bound.may_repeat()
                && !ctx.guarded
                && (!matches!(units, Bound::Length(_)) || ctx.limits & guards::bit(subject) == 0)
                && self
                    .flow
                    .repeats((r.span.start as usize, r.span.end as usize), span(node))
                    != Some(false)
        });
        let mut dependencies = arguments
            .iter()
            .copied()
            .chain([subject])
            .filter(|v| *v != Value::Unknown)
            .collect::<Vec<_>>();
        dependencies.sort_unstable();
        dependencies.dedup();
        self.facts.operations.push(Operation {
            span: point,
            kind,
            subject,
            collection: self.bindings.collection(subject, kind, units),
            units,
            enclosing_loop: ctx.parent,
            repeated_by,
            conditional: ctx.conditional || ctx.guarded,
            ordinal,
            arguments,
            dependencies,
        });
        B::cost(kind, units)
    }

    pub(super) fn unknown(&mut self, n: Node<'_>, ctx: Context) -> Cost {
        self.record(
            n,
            ctx,
            OperationKind::Mutation,
            Value::Unknown,
            Bound::Unknown,
        )
    }

    pub(super) fn visit(&mut self, n: Node<'_>, mut ctx: Context) -> Cost {
        if self.facts.incomplete || self.remaining == 0 || ctx.depth >= MAX_DEPTH {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        self.remaining -= 1;
        ctx.depth += 1;
        let mut cost = Cost::default();
        if !self.flow.reachable(span(n)) {
            return cost;
        }
        match n.kind() {
            "sizeof_expression"
            | "alignof_expression"
            | "generic_expression"
            | "offsetof_expression"
            | "typeof_specifier"
            | "noexcept"
            | "decltype"
            | "requires_expression"
            | "static_assert_declaration"
            | "typeid_expression"
            | "try_statement"
            | "throw_statement"
            | "throw_expression"
            | "do_statement"
            | "while_statement" => return self.unknown(n, ctx),
            "for_statement" | "for_range_loop" => return B::region(self, n, ctx),
            "switch_statement" => {
                ctx.guarded = true;
            }
            "compound_statement" => {
                for stmt in children(n) {
                    cost = cost.then(self.visit(stmt, ctx));
                    if self.facts.incomplete || guards::stops(stmt, &self.bindings) {
                        break;
                    }
                    if guards::skips(stmt) || guards::exit_in(stmt) {
                        ctx.conditional = true;
                        ctx.limits |= guards::after_exit(stmt, &self.bindings);
                        if ctx.parent.is_some() {
                            ctx.guarded = true;
                        }
                    }
                }
                return cost;
            }
            "if_statement" | "conditional_expression" => {
                let Some(test) = n.child_by_field_name("condition") else {
                    return self.unknown(n, ctx);
                };
                if test.kind() == "condition_clause" && only(test).is_none() {
                    return self.unknown(n, ctx);
                }
                cost = self.visit(test, ctx);
                let truth = guards::truth(test, &self.bindings);
                if truth.is_none() && has(n, "constexpr") {
                    return self.unknown(n, ctx);
                }
                ctx.conditional |= truth.is_none();
                ctx.guarded |= truth.is_none() && ctx.parent.is_some();
                let mut yes_ctx = ctx;
                yes_ctx.limits |= guards::limits(test, &self.bindings, true);
                ctx.limits |= guards::limits(test, &self.bindings, false);
                let yes = n
                    .child_by_field_name("consequence")
                    .filter(|_| truth != Some(false))
                    .map(|v| self.visit(v, yes_ctx))
                    .unwrap_or_default();
                let no = n
                    .child_by_field_name("alternative")
                    .filter(|_| truth != Some(true))
                    .map(|v| self.visit(v, ctx))
                    .unwrap_or_default();
                return cost.then(yes.alternative(no));
            }
            "binary_expression" if has(n, "&&") || has(n, "||") => {
                let (Some(lhs), Some(rhs)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return self.unknown(n, ctx);
                };
                cost = self.visit(lhs, ctx);
                let truth = guards::truth(lhs, &self.bindings);
                if truth != Some(has(n, "||")) {
                    ctx.conditional |= truth.is_none();
                    ctx.guarded |= truth.is_none();
                    cost = cost.then(self.visit(rhs, ctx));
                }
                return cost;
            }
            "call_expression" | "declaration" => {
                if let Some((kind, id, bound)) = self.bindings.operation(n) {
                    cost = self.record(n, ctx, kind, id, bound);
                }
            }
            _ => {}
        }
        for child in children(n) {
            cost = cost.then(self.visit(child, ctx));
            if self.facts.incomplete {
                break;
            }
        }
        cost
    }
}
