use super::*;

#[derive(Clone, Copy, Default)]
struct Context {
    region: Option<u16>,
    conditional: bool,
    callback: bool,
    depth: usize,
}

struct Scan<'a> {
    bytes: &'a [u8],
    summary: &'a FuncSummary,
    bindings: Bindings<'a>,
    flow: Flow<'a>,
    facts: FunctionFacts,
    remaining: usize,
    escaped: Vec<Value>,
}

pub(in crate::performance) fn analyze<'a>(
    function: Node<'_>,
    bytes: &'a [u8],
    imports: &'a Imports<'_>,
    summary: &'a FuncSummary,
    flow: Flow<'a>,
    facts: FunctionFacts,
) -> Option<FunctionFacts> {
    let body = function.child_by_field_name("body")?;
    let mut scan = Scan {
        bytes,
        summary,
        bindings: Bindings::new(function, bytes, imports, summary),
        flow,
        facts,
        remaining: MAX_NODES,
        escaped: Vec::new(),
    };
    scan.writes(body);
    scan.facts.cost = scan.visit(body, Context::default());
    let mut facts = scan.facts;
    scan.escaped.sort_unstable();
    scan.escaped.dedup();
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    for op in &mut facts.operations {
        if let Bound::Length(id) = op.units
            && (facts.mutated.contains(&id) || scan.escaped.contains(&id))
        {
            op.units = Bound::Unknown;
        }
    }
    for region in &mut facts.loops {
        if facts.mutated.contains(&region.input) || scan.escaped.contains(&region.input) {
            region.bound = Bound::Unknown
        }
    }
    if facts.incomplete || !facts.cost.fits_summary() || !facts.mutated.is_empty() {
        facts.cost = Cost::unknown()
    }
    (!facts.operations.is_empty() || facts.incomplete).then_some(facts)
}

impl Scan<'_> {
    // A closure or an unsupported loop can still change a captured array.
    // Collect writes independently of which bodies we can charge as work.
    fn writes(&mut self, body: Node<'_>) {
        if body.descendant_count() > MAX_NODES {
            self.facts.incomplete = true;
            return;
        }
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "call_expression" => {
                    if let Some(c) = call(n, self.bytes) {
                        if let Some(receiver) = c.receiver
                            && !arrays::read_only(&c)
                        {
                            self.modified(receiver);
                        }
                        // A captured parameter can escape through a callback
                        // even if no call in its body is charged to this loop.
                        if c.leaf != "isArray"
                            || !c.receiver.is_some_and(|r| {
                                text(r, self.bytes) == "Array"
                                    && self.bindings.names.unbound(r, self.bytes, "Array")
                            })
                        {
                            for arg in children(c.args) {
                                if let id @ (Value::Local(_) | Value::Param(_)) =
                                    self.bindings.value(arg)
                                {
                                    self.escaped.push(id);
                                }
                            }
                        }
                    }
                }
                "variable_declarator"
                    if !n.parent().is_some_and(|decl| arrays::has(decl, "const")) =>
                {
                    if let Some(rhs) = n.child_by_field_name("value") {
                        self.alias(rhs);
                    }
                }
                "assignment_expression"
                | "augmented_assignment_expression"
                | "update_expression"
                | "unary_expression" => {
                    if let Some(lhs) = n
                        .child_by_field_name("left")
                        .or_else(|| n.child_by_field_name("argument"))
                        && (n.kind() != "unary_expression" || arrays::has(n, "delete"))
                    {
                        self.modified(lhs);
                    }
                    if let Some(rhs) = n.child_by_field_name("right") {
                        self.alias(rhs);
                    }
                }
                _ => {}
            }
            stack.extend(children(n));
        }
    }

    fn alias(&mut self, n: Node<'_>) {
        if let id @ (Value::Param(_) | Value::Local(_)) = self.bindings.value(n) {
            self.facts.mutated.push(id);
        }
    }

    fn modified(&mut self, mut n: Node<'_>) {
        while matches!(n.kind(), "member_expression" | "subscript_expression") {
            let Some(object) = n.child_by_field_name("object") else {
                break;
            };
            n = object;
        }
        self.alias(n);
    }

    fn record(
        &mut self,
        n: Node<'_>,
        ctx: Context,
        kind: OperationKind,
        subject: Value,
        units: Bound,
    ) -> Cost {
        if self.facts.operations.len() >= MAX_OPERATIONS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        let point = Span::from(n);
        let mut ordinal = None;
        let mut arguments = Vec::new();
        if let Some(c) = call(n, self.bytes) {
            let anchor = statement_anchor(n).map(Span::from);
            let mut matches = self.summary.callees.iter().filter(|site| {
                site.span.is_some_and(|loc| {
                    (loc == (point.line, point.col)
                        || anchor.is_some_and(|a| loc == (a.line, a.col)))
                        && site.name == text(c.function, self.bytes)
                })
            });
            if let (Some(site), None) = (matches.next(), matches.next()) {
                ordinal = Some(site.ordinal);
            }
            if c.args.named_child_count() > MAX_ARGUMENTS {
                self.facts.incomplete = true;
                return Cost::unknown();
            }
            for arg in children(c.args) {
                let id = self.bindings.value(arg);
                arguments.push(id);
            }
        }
        let repeated_by = ctx.region.filter(|&i| {
            let region = &self.facts.loops[i as usize];
            region.bound.may_repeat()
                && !arrays::cached(n, self.bytes, region.span)
                && (ctx.callback
                    || region.natural.is_none()
                    || self.flow.repeats(
                        (region.span.start as usize, region.span.end as usize),
                        span(n),
                    ) != Some(false))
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
            collection: if subject != Value::Unknown {
                Collection::Sequence
            } else {
                Collection::Unknown
            },
            units,
            enclosing_loop: ctx.region,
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
            OperationKind::Call => Cost::unknown(),
            OperationKind::Io | OperationKind::Blocking => Cost::io(),
            _ => Cost::work(units),
        }
    }

    fn counted(&self, n: Node<'_>) -> Option<(Value, Bound)> {
        let init = n.child_by_field_name("initializer")?;
        let var = children(init).next()?;
        if init.kind() != "lexical_declaration"
            || init.child_by_field_name("kind")?.kind() != "let"
            || text(var.child_by_field_name("value")?, self.bytes) != "0"
            || init.named_child_count() != 1
        {
            return None;
        }
        let counter = text(var.child_by_field_name("name")?, self.bytes);
        let test = n.child_by_field_name("condition")?;
        let inc = n.child_by_field_name("increment")?;
        if test.kind() != "binary_expression"
            || test.child_by_field_name("operator")?.kind() != "<"
            || text(test.child_by_field_name("left")?, self.bytes) != counter
            || inc.kind() != "update_expression"
            || inc.child_by_field_name("operator")?.kind() != "++"
            || text(inc.child_by_field_name("argument")?, self.bytes) != counter
        {
            return None;
        }
        let limit = test.child_by_field_name("right")?;
        if limit.kind() == "number" {
            return Some((
                Value::Unknown,
                Bound::Fixed(text(limit, self.bytes).parse().ok()?),
            ));
        }
        if limit.kind() != "member_expression"
            || text(limit.child_by_field_name("property")?, self.bytes) != "length"
        {
            return None;
        }
        let source = limit.child_by_field_name("object")?;
        let id = self.bindings.value(source);
        matches!(id, Value::Param(_)).then_some((id, Bound::Length(id)))
    }

    fn region(
        &mut self,
        n: Node<'_>,
        ctx: Context,
        body: Node<'_>,
        input: Value,
        bound: Bound,
        callback: Option<Node<'_>>,
    ) -> Cost {
        if self.facts.loops.len() >= MAX_LOOPS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        let bound = if matches!(input, Value::Local(_))
            && (self.facts.mutated.contains(&input) || self.escaped.contains(&input))
        {
            Bound::Unknown
        } else {
            bound
        };
        let index = self.facts.loops.len() as u16;
        let kind = if callback.is_some() {
            LoopKind::Iterator
        } else {
            LoopKind::For
        };
        let natural = if callback.is_none() && !ctx.callback {
            self.flow.repeats(span(n), span(n))
        } else {
            None
        };
        self.facts.loops.push(LoopFact {
            span: n.into(),
            kind,
            input,
            bound,
            parent: ctx.region,
            conditional: ctx.conditional,
            early_exit: false,
            natural,
        });
        let inner = Context {
            region: Some(index),
            callback: ctx.callback || callback.is_some(),
            ..ctx
        };
        if bound == Bound::Fixed(0) {
            return Cost::default();
        }
        self.bindings.bind(callback.unwrap_or(n), index);
        let cost = if let Some((rhs, subject, width)) = arrays::growth(n, self.bytes) {
            self.record(
                rhs,
                inner,
                OperationKind::Rebuild,
                subject,
                Bound::Fixed(width),
            )
        } else {
            self.visit(body, inner)
        };
        cost.repeated(bound)
    }

    fn visit(&mut self, n: Node<'_>, mut ctx: Context) -> Cost {
        if self.facts.incomplete || self.remaining == 0 || ctx.depth >= MAX_DEPTH {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        self.remaining -= 1;
        ctx.depth += 1;
        if !ctx.callback && !self.flow.reachable(span(n)) {
            return Cost::default();
        }
        let mut cost = Cost::default();
        match n.kind() {
            "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "class"
            | "class_declaration"
            | "generator_function"
            | "generator_function_declaration"
            | "type_annotation" => return cost,
            "statement_block" => {
                for child in children(n) {
                    cost = cost.then(self.visit(child, ctx));
                    if exits(child) || child.kind() == "continue_statement" || self.facts.incomplete
                    {
                        break;
                    }
                }
                return cost;
            }
            "if_statement" | "ternary_expression" => {
                let Some(test) = n.child_by_field_name("condition") else {
                    return cost;
                };
                cost = self.visit(test, ctx);
                let test = peel(test);
                ctx.conditional = true;
                let branch = |name| n.child_by_field_name(name);
                let a = branch("consequence")
                    .filter(|_| test.kind() != "false")
                    .map(|n| self.visit(n, ctx))
                    .unwrap_or_default();
                let b = branch("alternative")
                    .filter(|_| test.kind() != "true")
                    .map(|n| self.visit(n, ctx))
                    .unwrap_or_default();
                return cost.then(a.alternative(b));
            }
            "binary_expression"
                if n.child_by_field_name("operator")
                    .is_some_and(|op| matches!(op.kind(), "&&" | "||" | "??")) =>
            {
                if let (Some(lhs), Some(rhs)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    cost = self.visit(lhs, ctx);
                    ctx.conditional = true;
                    if !matches!(
                        (
                            peel(lhs).kind(),
                            n.child_by_field_name("operator").map(|o| o.kind())
                        ),
                        ("false", Some("&&")) | ("true", Some("||"))
                    ) {
                        cost = cost.then(self.visit(rhs, ctx));
                    }
                }
                return cost;
            }
            "break_statement" | "throw_statement" | "return_statement" => {
                if let Some(i) = ctx.region
                    && !(ctx.callback && n.kind() == "return_statement")
                {
                    self.facts.loops[i as usize].early_exit = true;
                }
            }
            "while_statement" | "do_statement" => return Cost::unknown(),
            "for_statement" | "for_in_statement" => {
                let Some(body) = n.child_by_field_name("body") else {
                    return Cost::unknown();
                };
                if n.kind() == "for_in_statement" {
                    let Some(source) = n.child_by_field_name("right") else {
                        return Cost::unknown();
                    };
                    if !n
                        .child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "of")
                        || arrays::has(n, "await")
                    {
                        return Cost::unknown();
                    }
                    let head = self.visit(source, ctx);
                    return head.then(self.region(
                        n,
                        ctx,
                        body,
                        self.bindings.value(source),
                        self.bindings.length(source),
                        None,
                    ));
                }
                let Some((input, bound)) = self.counted(n) else {
                    return Cost::unknown();
                };
                return self.region(n, ctx, body, input, bound, None);
            }
            "array" | "call_expression" => {
                if let Some((kind, subject)) = arrays::operation(n, self.bytes, &self.bindings) {
                    cost = self.record(n, ctx, kind, subject, Bound::Length(subject));
                } else if n.kind() == "call_expression"
                    && let Some(kind) = reads::operation(n, self.bytes, &self.bindings)
                {
                    cost = self.record(n, ctx, kind, Value::Unknown, Bound::Fixed(1));
                } else if let Some(c) = call(n, self.bytes) {
                    if let Some(receiver) = c.receiver {
                        if matches!(
                            c.leaf,
                            "map" | "filter" | "forEach" | "some" | "every" | "find" | "findIndex"
                        ) && self.bindings.array(receiver, false)
                            && let Some(cb) = children(c.args).next().filter(|f| {
                                matches!(f.kind(), "arrow_function" | "function_expression")
                                    && !arrays::has(*f, "async")
                            })
                            && !cb
                                .child_by_field_name("parameters")
                                .is_some_and(|args| args.named_child_count() > 2)
                            && let Some(body) = cb.child_by_field_name("body")
                        {
                            return self.region(
                                n,
                                ctx,
                                body,
                                self.bindings.value(receiver),
                                self.bindings.length(receiver),
                                Some(
                                    cb.child_by_field_name("parameter")
                                        .or_else(|| {
                                            children(cb.child_by_field_name("parameters")?).next()
                                        })
                                        .unwrap_or(cb),
                                ),
                            );
                        }
                        if c.leaf == "isArray"
                            && text(receiver, self.bytes) == "Array"
                            && self.bindings.names.unbound(n, self.bytes, "Array")
                        {
                            return Cost::work(Bound::Fixed(1));
                        }
                    }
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
