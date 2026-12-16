use super::*;

#[derive(Clone, Copy, Default)]
struct Context {
    parent: Option<u16>,
    conditional: bool,
    depth: usize,
}

struct Scan<'a> {
    bytes: &'a [u8],
    bindings: Bindings<'a>,
    flow: Flow<'a>,
    summary: &'a FuncSummary,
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
    if !matches!(
        function.kind(),
        "method_declaration" | "constructor_declaration"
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
        escaped: Vec::new(),
    };
    scan.writes(body);
    scan.facts.cost = scan.visit(body, Context::default());
    let mut facts = scan.facts;
    scan.escaped.sort_unstable();
    // A single unclassified call may itself be a pure project helper.
    // Another escape of the same input defeats that stability proof.
    for pair in scan.escaped.windows(2) {
        if pair[0] == pair[1] {
            facts.mutated.push(pair[0]);
        }
    }
    // A counted List.size() test observes changes between iterations.
    // A call that receives the driver can extend it or invalidate its iterator.
    for region in &facts.loops {
        if matches!(scan.bindings.shape(region.input), Shape::List { .. })
            && scan.escaped.contains(&region.input)
        {
            facts.mutated.push(region.input)
        }
    }
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    scan.escaped.dedup();
    for op in &mut facts.operations {
        if op
            .repeated_by
            .is_some_and(|i| facts.mutated.contains(&facts.loops[i as usize].input))
        {
            op.repeated_by = None;
        }
        if let Bound::Length(id) = op.units
            && (facts.mutated.contains(&id) || scan.escaped.contains(&id))
        {
            op.units = Bound::Unknown;
        }
    }
    for region in &mut facts.loops {
        if facts.mutated.contains(&region.input) {
            region.bound = Bound::Unknown
        }
    }
    if facts.incomplete || !facts.cost.fits_summary() || !facts.mutated.is_empty() {
        facts.cost = Cost::unknown()
    }
    (!facts.operations.is_empty() || facts.incomplete).then_some(facts)
}

fn exits(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "break_statement" | "continue_statement" | "return_statement" | "throw_statement"
    )
}

fn cached(n: Node<'_>, region: Span, bytes: &[u8], b: &Bindings<'_>) -> bool {
    for parent in std::iter::successors(n.parent(), Node::parent)
        .take_while(|p| p.start_byte() > region.start as usize)
    {
        if parent.kind() == "if_statement"
            && let Some(test) = parent.child_by_field_name("condition").map(peel)
            && has(test, "==")
            && parent
                .child_by_field_name("consequence")
                .is_some_and(|body| {
                    body.start_byte() <= n.start_byte() && n.end_byte() <= body.end_byte()
                })
            && children(test).any(|v| {
                matches!(b.value(v), Value::Item(_))
                    && b.declaration(v)
                        .and_then(|d| d.parent()?.parent()?.parent())
                        .is_some_and(|p| p.kind() == "for_statement")
            })
            && children(test).any(|v| v.kind() == "decimal_integer_literal")
        {
            return true;
        }
        if matches!(parent.kind(), "if_statement" | "ternary_expression")
            && let Some(test) = parent.child_by_field_name("condition")
            && test.end_byte() <= n.start_byte()
            && text(test, bytes)
                .split(|c: char| !c.is_alphanumeric())
                .any(|s| {
                    matches!(
                        s,
                        "containsKey"
                            | "seen"
                            | "cache"
                            | "cached"
                            | "memo"
                            | "getIfPresent"
                            | "found"
                            | "hit"
                    )
                })
        {
            return true;
        }
    }
    false
}

impl Scan<'_> {
    // Scan all writes, including those inside closures and unmodeled loops.
    // An array or collection handed to an unknown call can escape the method.
    fn writes(&mut self, body: Node<'_>) {
        if body.descendant_count() > MAX_NODES {
            self.facts.incomplete = true;
            return;
        }
        let b = &self.bindings;
        let mut pending = vec![body];
        while let Some(n) = pending.pop() {
            let mut invalidate = |arg: Node<'_>| {
                let id = b.value(arg);
                if b.shape(id).sequence() {
                    self.facts.mutated.push(id)
                }
            };
            match n.kind() {
                "assignment_expression" | "update_expression" => {
                    if let Some(left) = n
                        .child_by_field_name("left")
                        .or_else(|| children(n).next())
                        .map(peel)
                        && left.kind() == "array_access"
                        && let Some(input) = left.child_by_field_name("array")
                    {
                        invalidate(input)
                    }
                    if let Some(value) = n.child_by_field_name("right") {
                        invalidate(value)
                    }
                }
                "variable_declarator" => {
                    if let Some(id) = n.child_by_field_name("name")
                        && (!b.unchanged(id)
                            || n.parent()
                                .is_some_and(|stmt| stmt.kind() == "field_declaration"))
                        && let Some(value) = n.child_by_field_name("value")
                    {
                        invalidate(value)
                    }
                }
                // Aliases through a cast, a choice or a method reference
                // can mutate an input without ever naming it at the write.
                "array_initializer" | "cast_expression" | "ternary_expression"
                | "method_reference" | "lambda_expression" | "yield_statement"
                | "return_statement" => {
                    for value in children(n) {
                        invalidate(value)
                    }
                }
                "instanceof_expression" if n.child_by_field_name("name").is_some() => {
                    if let Some(source) = n.child_by_field_name("left") {
                        invalidate(source)
                    }
                }
                "expression_statement" if n.parent().is_some_and(|p| p.kind() == "switch_rule") => {
                    if let Some(source) = only(n) {
                        invalidate(source)
                    }
                }
                "object_creation_expression" => {
                    if patterns::creation(n, self.bytes, b).is_none()
                        && let Some(args) = n.child_by_field_name("arguments")
                    {
                        for arg in children(args) {
                            invalidate(arg)
                        }
                    }
                }
                "method_invocation" => {
                    if let Some(site) = call(n, self.bytes) {
                        let mut pure = patterns::operation(n, self.bytes, b).is_some();
                        if let Some(recv) = site.receiver {
                            let id = b.value(recv);
                            if b.shape(id).sequence()
                                && !matches!(
                                    site.leaf,
                                    "size"
                                        | "isEmpty"
                                        | "contains"
                                        | "get"
                                        | "indexOf"
                                        | "lastIndexOf"
                                        | "clone"
                                        | "toArray"
                                        | "equals"
                                        | "hashCode"
                                )
                            {
                                self.facts.mutated.push(id)
                            }
                            // Both partial and full copies leave their source untouched.
                            pure |= matches!(site.leaf, "copyOf" | "copyOfRange")
                                && b.is_type(recv, "java.util.Arrays");
                            pure |= site.leaf == "stream"
                                && b.is_type(recv, "java.util.Arrays")
                                && n.parent().is_some_and(|p| {
                                    patterns::operation(p, self.bytes, b).is_some()
                                });
                        }
                        if !pure {
                            for arg in children(site.args) {
                                let id = b.value(arg);
                                if b.shape(id).sequence() {
                                    self.escaped.push(id)
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            pending.extend(children(n))
        }
    }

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
        let mut ordinal = None;
        let point = Span::from(node);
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
            arguments.extend(children(c.args).map(|arg| self.bindings.value(arg)));
        }
        let repeated_by = ctx.parent.filter(|&i| {
            let r = &self.facts.loops[i as usize];
            r.bound.may_repeat()
                && !cached(node, r.span, self.bytes, &self.bindings)
                && (r.natural.is_none()
                    || self
                        .flow
                        .repeats((r.span.start as usize, r.span.end as usize), span(node))
                        != Some(false))
        });
        let mut dependencies = arguments
            .iter()
            .copied()
            .chain([subject])
            .filter(|v| *v != Value::Unknown)
            .collect::<Vec<_>>();
        dependencies.sort_unstable();
        dependencies.dedup();
        let collection = match self.bindings.shape(subject) {
            Shape::Text => Collection::Text,
            Shape::Array { .. } | Shape::List { .. } => Collection::Sequence,
            _ if kind == OperationKind::Rebuild => Collection::Text,
            _ => Collection::Unknown,
        };
        self.facts.operations.push(Operation {
            span: point,
            kind,
            subject,
            collection,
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

    fn driver(&self, n: Node<'_>) -> Option<(Value, Bound)> {
        let b = &self.bindings;
        if n.kind() == "enhanced_for_statement" {
            let id = b.value(n.child_by_field_name("value")?);
            return b.shape(id).sequence().then_some((id, Bound::Length(id)));
        }
        let init = n.child_by_field_name("init")?;
        let variable = b.loop_var(n)?;
        let test = peel(n.child_by_field_name("condition")?);
        let update = n.child_by_field_name("update")?;
        if init.kind() != "local_variable_declaration"
            || init
                .children_by_field_name("declarator", &mut init.walk())
                .count()
                != 1
            || n.children_by_field_name("update", &mut n.walk()).count() != 1
            || !matches!(
                text(init.child_by_field_name("type")?, self.bytes),
                "int" | "long" | "var"
            )
            || text(variable.parent()?.child_by_field_name("value")?, self.bytes) != "0"
            || !has(test, "<")
            || b.declaration(test.child_by_field_name("left")?) != Some(variable)
            || update.kind() != "update_expression"
            || !has(update, "++")
            || b.declaration(only(update)?) != Some(variable)
            || b.writes(variable) != Some(1)
        {
            return None;
        }
        let bound = b.bound(test.child_by_field_name("right")?)?;
        Some((
            match bound {
                Bound::Length(id) => id,
                _ => Value::Unknown,
            },
            bound,
        ))
    }

    fn region(&mut self, n: Node<'_>, ctx: Context) -> Cost {
        if self.facts.loops.len() >= MAX_LOOPS {
            self.facts.incomplete = true;
            return Cost::unknown();
        }
        if let Some(id) = patterns::probe(n, self.bytes, &self.bindings, ctx.parent.is_some()) {
            return self.record(n, ctx, OperationKind::LinearScan, id, Bound::Length(id));
        }
        let Some(body) = n.child_by_field_name("body") else {
            return Cost::unknown();
        };
        let Some((input, bound)) = self.driver(n) else {
            return Cost::unknown();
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
            patterns::growth(n, self.bytes, &self.bindings, input)
        {
            self.record(site, inner, OperationKind::Rebuild, id, width)
        } else if !ctx.conditional
            && let Some(task) = patterns::launch(n, self.bytes, &self.bindings, index)
        {
            self.record(task, inner, OperationKind::Launch, input, Bound::Fixed(1))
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
        if !self.flow.reachable(span(n)) {
            return Cost::default();
        }
        let mut cost = Cost::default();
        match n.kind() {
            "class_body"
            | "method_declaration"
            | "constructor_declaration"
            | "lambda_expression"
            | "method_reference" => return cost,
            "while_statement" | "do_statement" => return Cost::unknown(),
            "enhanced_for_statement" | "for_statement" => return self.region(n, ctx),
            "if_statement" | "ternary_expression" => {
                let Some(test) = n.child_by_field_name("condition") else {
                    return cost;
                };
                cost = cost.then(self.visit(test, ctx));
                ctx.conditional = true;
                let truth = peel(test).kind();
                let a = n
                    .child_by_field_name("consequence")
                    .filter(|_| truth != "false")
                    .map(|n| self.visit(n, ctx))
                    .unwrap_or_default();
                let b = n
                    .child_by_field_name("alternative")
                    .filter(|_| truth != "true")
                    .map(|n| self.visit(n, ctx))
                    .unwrap_or_default();
                return cost.then(a.alternative(b));
            }
            "block" => {
                for stmt in children(n) {
                    cost = cost.then(self.visit(stmt, ctx));
                    if self.facts.incomplete || exits(stmt) {
                        break;
                    }
                }
                return cost;
            }
            "return_statement" | "break_statement" | "throw_statement" => {
                if let Some(i) = ctx.parent {
                    self.facts.loops[i as usize].early_exit = true;
                }
            }
            "binary_expression" if has(n, "&&") || has(n, "||") => {
                if let (Some(lhs), Some(rhs)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    cost = self.visit(lhs, ctx);
                    ctx.conditional = true;
                    if !(has(n, "&&") && peel(lhs).kind() == "false"
                        || has(n, "||") && peel(lhs).kind() == "true")
                    {
                        cost = cost.then(self.visit(rhs, ctx))
                    }
                }
                return cost;
            }
            "object_creation_expression" => {
                if let Some(id) = patterns::creation(n, self.bytes, &self.bindings) {
                    cost = self.record(n, ctx, OperationKind::Copy, id, Bound::Length(id));
                } else {
                    cost = self.record(n, ctx, OperationKind::Call, Value::Unknown, Bound::Unknown);
                }
            }
            "method_invocation" => {
                let b = &self.bindings;
                if let Some((kind, subject, units)) = patterns::operation(n, self.bytes, b) {
                    cost = self.record(n, ctx, kind, subject, units)
                } else if let Some(kind) = reads::operation(n, self.bytes, b) {
                    cost = self.record(n, ctx, kind, Value::Unknown, Bound::Fixed(1))
                } else if let Some(i) = ctx.parent
                    && let Some(id) = patterns::collect(n, self.bytes, b, i)
                {
                    cost = self.record(n, ctx, OperationKind::Mutation, id, Bound::Unknown)
                } else if !patterns::consumer(n, self.bytes, b) {
                    cost = self.record(n, ctx, OperationKind::Call, Value::Unknown, Bound::Unknown)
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
