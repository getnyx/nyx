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
    if !matches!(function.kind(), "method" | "singleton_method") {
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
    facts.mutated.extend(scan.bindings.mutated);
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
            r.bound.may_repeat() && !ctx.guarded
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
            collection: if matches!(
                kind,
                OperationKind::LinearScan
                    | OperationKind::Rebuild
                    | OperationKind::Compute
                    | OperationKind::Copy
            ) {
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

    fn region(&mut self, n: Node<'_>, input: Value, ctx: Context) -> Cost {
        if self.facts.loops.len() >= MAX_LOOPS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        let Some(body) = patterns::body(n) else {
            return Cost::default();
        };
        let index = self.facts.loops.len() as u16;
        let bound = Bound::Length(input);
        self.facts.loops.push(LoopFact {
            span: n.into(),
            kind: if n.kind() == "for" {
                LoopKind::For
            } else {
                LoopKind::Iterator
            },
            input,
            bound,
            parent: ctx.parent,
            conditional: ctx.conditional,
            early_exit: false,
            natural: if n.kind() == "for" {
                self.flow.repeats(span(n), span(n))
            } else {
                None
            },
        });
        self.bindings.bind(n, index);
        let inner = Context {
            parent: Some(index),
            ..ctx
        };
        let cost = if let Some((site, var, width)) = patterns::growth(n, &self.bindings, index) {
            self.record(
                site,
                inner,
                OperationKind::Rebuild,
                var,
                Bound::Fixed(width),
            )
        } else if let Some(site) = patterns::launch(n, &self.bindings) {
            self.record(
                site,
                inner,
                OperationKind::Launch,
                Value::Unknown,
                Bound::Fixed(1),
            )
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
        // A block can have its own CFG. The method's reachability is
        // authoritative only for the iterator and outer statements.
        if ctx.parent.is_none() && !self.flow.reachable(span(n)) {
            return cost;
        }
        match n.kind() {
            "block" | "do_block" | "lambda" | "while" | "while_modifier" | "until"
            | "until_modifier" | "defined" | "begin" => return self.unknown(n, ctx),
            "unary" if has(n, "defined?") => return self.unknown(n, ctx),
            "case" if ctx.parent.is_some() => return self.unknown(n, ctx),
            "for" | "call" if n.kind() == "for" || n.child_by_field_name("block").is_some() => {
                if let Some(input) = patterns::driver(n, &self.bindings) {
                    return self.region(n, input, ctx);
                }
                if let Some((kind, id)) = patterns::operation(n, &self.bindings) {
                    return self.record(n, ctx, kind, id, Bound::Length(id));
                }
                return self.unknown(n, ctx);
            }
            _ if guards::branch(n) => {
                let Some(test) = n.child_by_field_name("condition") else {
                    return self.unknown(n, ctx);
                };
                cost = self.visit(test, ctx);
                let taken = guards::taken(n, &self.bindings);
                ctx.conditional |= taken.is_none();
                ctx.guarded |= guards::cached(test, &self.bindings);
                let yes = guards::yes(n)
                    .filter(|_| taken != Some(false))
                    .map(|x| self.visit(x, ctx))
                    .unwrap_or_default();
                let no = n
                    .child_by_field_name("alternative")
                    .filter(|_| taken != Some(true))
                    .map(|x| self.visit(x, ctx))
                    .unwrap_or_default();
                return cost.then(yes.alternative(no));
            }
            "body_statement"
            | "block_body"
            | "do"
            | "else"
            | "then"
            | "parenthesized_statements" => {
                // An index guard may stop on the first visit even when
                // the costly expression precedes the break.
                if ctx.parent.is_some()
                    && (guards::exits(n, &self.bindings)
                        || children(n).any(|stmt| {
                            guards::branch(stmt)
                                && guards::yes(stmt)
                                    .is_some_and(|v| guards::exits(v, &self.bindings))
                                && stmt
                                    .child_by_field_name("condition")
                                    .is_some_and(|test| guards::cached(test, &self.bindings))
                        }))
                {
                    ctx.guarded = true;
                }
                for stmt in children(n) {
                    cost = cost.then(self.visit(stmt, ctx));
                    if self.facts.incomplete || guards::skips_rest(stmt, &self.bindings) {
                        break;
                    }
                    if guards::branch(stmt)
                        && guards::yes(stmt).is_some_and(|v| guards::skips_rest(v, &self.bindings))
                    {
                        if guards::taken(stmt, &self.bindings) == Some(true) {
                            break;
                        }
                        ctx.conditional = true;
                        ctx.guarded |= stmt
                            .child_by_field_name("condition")
                            .is_some_and(|t| guards::cached(t, &self.bindings));
                    }
                }
                return cost;
            }
            "return" | "break" | "next" => {
                if let Some(i) = ctx.parent {
                    self.facts.loops[i as usize].early_exit = true;
                    ctx.guarded |= n.kind() != "next";
                }
            }
            "operator_assignment" if has(n, "||=") || has(n, "&&=") => return self.unknown(n, ctx),
            "binary" if has(n, "||") || has(n, "or") || has(n, "&&") || has(n, "and") => {
                let (Some(lhs), Some(rhs)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return self.unknown(n, ctx);
                };
                cost = self.visit(lhs, ctx);
                let or = has(n, "||") || has(n, "or");
                let truth = guards::truth(lhs, &self.bindings);
                if truth != Some(or) {
                    ctx.conditional |= truth.is_none();
                    ctx.guarded |= or || guards::cached(lhs, &self.bindings);
                    cost = cost.then(self.visit(rhs, ctx));
                }
                return cost;
            }
            "call" => {
                if let Some((kind, id)) = patterns::operation(n, &self.bindings) {
                    cost = self.record(n, ctx, kind, id, Bound::Length(id));
                } else if let Some(kind) = reads::operation(n, self.bytes, &self.bindings) {
                    cost = self.record(n, ctx, kind, Value::Unknown, Bound::Fixed(1));
                } else if !matches!(
                    method(n, self.bytes),
                    Some("is_a?" | "kind_of?" | "instance_of?")
                ) {
                    cost = self.record(n, ctx, OperationKind::Call, Value::Unknown, Bound::Unknown);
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
