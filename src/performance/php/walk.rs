use super::guards::{exits, guarded, stops};
use super::*;

#[derive(Clone, Copy, Default)]
struct Context {
    parent: Option<u16>,
    conditional: bool,
    guarded: bool,
    depth: usize,
}

struct Scan<'a> {
    bytes: &'a [u8],
    bindings: Bindings<'a>,
    flow: Flow<'a>,
    summary: &'a FuncSummary,
    facts: FunctionFacts,
    remaining: usize,
}

pub(in crate::performance) fn analyze<'a>(
    function: Node<'_>,
    bytes: &'a [u8],
    imports: &'a Imports<'_>,
    summary: &'a FuncSummary,
    flow: Flow<'a>,
    facts: FunctionFacts,
) -> Option<FunctionFacts> {
    if !matches!(
        function.kind(),
        "method_declaration" | "function_definition"
    ) {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let mut scan = Scan {
        bytes,
        summary,
        bindings: Bindings::new(function, bytes, imports, summary),
        flow,
        facts,
        remaining: MAX_NODES,
    };
    if !scan.bindings.complete {
        return None;
    }
    scan.facts.cost = scan.visit(body, Context::default());
    let mut facts = scan.facts;
    // The only call that receives an input might itself be the pure
    // project helper. Two escapes cannot share that assumption.
    let mut escaped = scan.bindings.escaped;
    escaped.sort_unstable();
    for pair in escaped.windows(2) {
        if pair[0] == pair[1] {
            facts.mutated.push(pair[0]);
        }
    }
    escaped.dedup();
    for region in &mut facts.loops {
        if escaped.contains(&region.input) {
            facts.mutated.push(region.input);
        }
        if facts.mutated.contains(&region.input) {
            region.bound = Bound::Unknown;
        }
    }
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    for op in &mut facts.operations {
        if op
            .repeated_by
            .is_some_and(|i| facts.loops[i as usize].bound == Bound::Unknown)
        {
            op.repeated_by = None;
        }
        if let Bound::Length(id) = op.units
            && (facts.mutated.contains(&id) || escaped.contains(&id))
        {
            op.units = Bound::Unknown;
        }
    }
    if facts.incomplete || !facts.cost.fits_summary() || !facts.mutated.is_empty() {
        facts.cost = Cost::unknown()
    }
    (!facts.operations.is_empty() || facts.incomplete).then_some(facts)
}

impl Scan<'_> {
    fn record(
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
        // A lazy or cached expression cannot be exported as a per-call
        // cost. Keep the unknown effect so another helper cannot bypass it.
        let kind = if ctx.guarded && ctx.parent.is_none() {
            OperationKind::Mutation
        } else {
            kind
        };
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
                && !std::iter::successors(Some(node), Node::parent)
                    .take_while(|p| p.start_byte() > r.span.start as usize)
                    .any(|p| exits(p, &self.bindings, self.bytes))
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
            collection: if self.bindings.array(subject) || kind == OperationKind::Rebuild {
                Collection::Sequence
            } else {
                Collection::Unknown
            },
            units,
            enclosing_loop: ctx.parent,
            repeated_by,
            conditional: ctx.conditional,
            ordinal,
            arguments,
            dependencies,
        });
        match kind {
            OperationKind::Copy => Cost::allocate(units).then(Cost::work(units)),
            OperationKind::Rebuild => {
                Cost::allocate(Bound::Unknown).then(Cost::work(Bound::Unknown))
            }
            OperationKind::Call | OperationKind::Mutation => Cost::unknown(),
            OperationKind::Io => Cost::io(),
            _ => Cost::work(units),
        }
    }

    fn region(&mut self, n: Node<'_>, ctx: Context) -> Cost {
        if self.facts.loops.len() >= MAX_LOOPS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        if let Some(id) = patterns::probe(n, &self.bindings, self.bytes, ctx.parent.is_some()) {
            return self.record(n, ctx, OperationKind::LinearScan, id, Bound::Length(id));
        }
        let Some((input, bound)) = patterns::driver(n, &self.bindings, self.bytes) else {
            return self.unknown(n, ctx);
        };
        // Alternative "for: ... endfor" syntax can expose a sequence of
        // body fields. Taking the first would lose later exits or writes.
        if n.children_by_field_name("body", &mut n.walk()).count() != 1 {
            return self.unknown(n, ctx);
        }
        let Some(body) = n.child_by_field_name("body") else {
            return self.unknown(n, ctx);
        };
        let index = self.facts.loops.len() as u16;
        self.facts.loops.push(LoopFact {
            span: n.into(),
            kind: LoopKind::For,
            input,
            bound,
            parent: ctx.parent,
            conditional: ctx.conditional,
            early_exit: false,
            natural: self.flow.repeats(span(n), span(n)),
        });
        if bound == Bound::Fixed(0) {
            return Cost::default();
        }
        self.bindings.bind(n, index);
        let inner = Context {
            parent: Some(index),
            ..ctx
        };
        let cost = if let Some((site, id, width)) =
            patterns::growth(n, &self.bindings, self.bytes, index)
        {
            self.record(site, inner, OperationKind::Rebuild, id, Bound::Fixed(width))
        } else {
            self.visit(body, inner)
        };
        cost.repeated(bound)
    }

    fn unknown(&mut self, n: Node<'_>, ctx: Context) -> Cost {
        self.record(
            n,
            ctx,
            OperationKind::Mutation,
            Value::Unknown,
            Bound::Unknown,
        )
    }

    fn visit(&mut self, n: Node<'_>, mut ctx: Context) -> Cost {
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
            "function_definition"
            | "anonymous_function"
            | "anonymous_class"
            | "arrow_function"
            | "class_declaration"
            | "method_declaration" => return cost,
            "while_statement" | "do_statement" | "switch_statement" | "try_statement" => {
                return self.unknown(n, ctx);
            }
            "foreach_statement" | "for_statement" => return self.region(n, ctx),
            "if_statement" | "conditional_expression" | "else_if_clause" => {
                let Some(test) = n.child_by_field_name("condition") else {
                    return cost;
                };
                cost = self.visit(test, ctx);
                let truth = guards::truth(test, &self.bindings, self.bytes);
                ctx.conditional |= truth.is_none();
                ctx.guarded |= guarded(test, &self.bindings, self.bytes);
                let yes = n
                    .child_by_field_name("body")
                    .filter(|_| truth != Some(false))
                    .map(|v| self.visit(v, ctx))
                    .unwrap_or_default();
                let mut no = Cost::default();
                if truth != Some(true) {
                    for branch in n.children_by_field_name("alternative", &mut n.walk()) {
                        no = no.then(self.visit(branch, ctx));
                        if branch.kind() == "else_if_clause"
                            && let Some(test) = branch.child_by_field_name("condition")
                        {
                            if guards::truth(test, &self.bindings, self.bytes) == Some(true) {
                                break;
                            }
                            ctx.guarded |= guarded(test, &self.bindings, self.bytes);
                        }
                    }
                }
                return cost.then(yes.alternative(no));
            }
            "compound_statement" | "colon_block" => {
                // An unavoidable exit can occur after several intervening
                // statements. Check the entire block before emitting work.
                if ctx.parent.is_some() && children(n).any(|v| exits(v, &self.bindings, self.bytes))
                {
                    ctx.guarded = true;
                }
                for stmt in children(n) {
                    cost = cost.then(self.visit(stmt, ctx));
                    if self.facts.incomplete
                        || exits(stmt, &self.bindings, self.bytes)
                        || stmt.kind() == "continue_statement"
                    {
                        break;
                    }
                    if stops(stmt) {
                        ctx.conditional = true;
                        if let Some(test) = stmt.child_by_field_name("condition") {
                            if guards::truth(test, &self.bindings, self.bytes) == Some(true) {
                                break;
                            }
                            ctx.guarded |= guarded(test, &self.bindings, self.bytes);
                        }
                    }
                }
                return cost;
            }
            "return_statement" | "break_statement" | "exit_statement" | "throw_expression"
            | "continue_statement" => {
                if let Some(i) = ctx.parent {
                    self.facts.loops[i as usize].early_exit = true;
                }
            }
            "binary_expression"
                if has(n, "&&")
                    || has(n, "||")
                    || has(n, "and")
                    || has(n, "or")
                    || has(n, "??") =>
            {
                if let (Some(lhs), Some(rhs)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    cost = self.visit(lhs, ctx);
                    let truth = guards::truth(lhs, &self.bindings, self.bytes);
                    ctx.conditional = true;
                    ctx.guarded |= has(n, "??") || guarded(lhs, &self.bindings, self.bytes);
                    if !((has(n, "&&") || has(n, "and")) && truth == Some(false)
                        || (has(n, "||") || has(n, "or")) && truth == Some(true)
                        || has(n, "??") && truth.is_some() && peel(lhs).kind() != "null")
                    {
                        cost = cost.then(self.visit(rhs, ctx));
                    }
                }
                return cost;
            }
            "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression"
            | "object_creation_expression" => {
                if let Some((kind, id)) = patterns::operation(n, &self.bindings, self.bytes) {
                    cost = self.record(n, ctx, kind, id, Bound::Length(id));
                } else if let Some(kind) = reads::operation(n, self.bytes, &self.bindings) {
                    cost = self.record(n, ctx, kind, Value::Unknown, Bound::Fixed(1));
                } else if !self.bindings.builtin(n, "count") {
                    cost = self.record(n, ctx, OperationKind::Call, Value::Unknown, Bound::Unknown);
                }
            }
            "augmented_assignment_expression" if has(n, "??=") => ctx.guarded = true,
            "assignment_expression" | "augmented_assignment_expression" | "update_expression"
                if n.child_by_field_name("left")
                    .or_else(|| n.child_by_field_name("argument"))
                    .is_some_and(|v| {
                        !matches!(v.kind(), "variable_name" | "subscript_expression")
                    }) =>
            {
                cost = self.unknown(n, ctx);
            }
            "match_expression" if ctx.parent.is_some() => return self.unknown(n, ctx),
            "echo_statement"
            | "print_intrinsic"
            | "unset_statement"
            | "shell_command_expression" => cost = self.unknown(n, ctx),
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
