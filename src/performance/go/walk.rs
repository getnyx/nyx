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
    // Another escape of the same slice defeats that stability proof.
    for pair in scan.escaped.windows(2) {
        if pair[0] == pair[1] {
            facts.mutated.push(pair[0]);
        }
    }
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    scan.escaped.dedup();
    for op in &mut facts.operations {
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
        "break_statement" | "return_statement" | "goto_statement"
    )
}

fn cached(n: Node<'_>, region: Span, bytes: &[u8]) -> bool {
    for parent in std::iter::successors(n.parent(), Node::parent)
        .take_while(|p| p.start_byte() > region.start as usize)
    {
        if parent.kind() == "if_statement" {
            if let Some(init) = parent.child_by_field_name("initializer")
                && init.end_byte() <= n.start_byte()
                && text(init, bytes).contains('[')
            {
                return true;
            }
            if let Some(test) = parent.child_by_field_name("condition")
                && test.end_byte() <= n.start_byte()
                && text(test, bytes)
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|s| {
                        matches!(
                            s,
                            "cache" | "seen" | "cached" | "memo" | "loaded" | "ok" | "found"
                        )
                    })
            {
                return true;
            }
        }
    }
    false
}

impl Scan<'_> {
    fn source(&self, mut n: Node<'_>) -> Value {
        n = peel(n);
        if n.kind() == "variadic_argument"
            && let Some(arg) = only(n)
        {
            n = peel(arg)
        }
        while matches!(
            n.kind(),
            "slice_expression" | "index_expression" | "selector_expression" | "unary_expression"
        ) {
            let Some(operand) = n.child_by_field_name("operand") else {
                break;
            };
            n = peel(operand);
        }
        self.bindings.value(n)
    }

    // Track changes outside modeled loops too. A slice and its subslices
    // can share storage even when their lengths and capacities differ.
    fn writes(&mut self, body: Node<'_>) {
        if body.descendant_count() > MAX_NODES {
            self.facts.incomplete = true;
            return;
        }
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            // Ordinary assignments and reassigned aliases lose the precise
            // identity guaranteed by an unchanged local declaration.
            if matches!(
                n.kind(),
                "assignment_statement" | "var_spec" | "short_var_declaration"
            ) && let Some(rhs) = n
                .child_by_field_name("right")
                .or_else(|| n.child_by_field_name("value"))
            {
                let mut names = n.walk();
                let mut lhs = n
                    .child_by_field_name("left")
                    .into_iter()
                    .flat_map(children)
                    .chain(n.children_by_field_name("name", &mut names));
                for value in children(rhs) {
                    let target = lhs.next();
                    let id = self.bindings.value(value);
                    if matches!(self.bindings.shape(id), Shape::Slice { .. })
                        && (n.kind() == "assignment_statement"
                            || !target.is_some_and(|t| {
                                self.bindings.names.initializer(t, text(t, self.bytes))
                                    == Some(value)
                            }))
                    {
                        self.facts.mutated.push(id)
                    }
                }
            }
            match n.kind() {
                "assignment_statement"
                | "inc_statement"
                | "dec_statement"
                | "unary_expression"
                | "range_clause"
                | "receive_statement" => {
                    if match n.kind() {
                        "range_clause" | "receive_statement" => has(n, "="),
                        "unary_expression" => has(n, "&"),
                        _ => true,
                    } {
                        let targets = n.child_by_field_name("left").unwrap_or(n);
                        for lhs in children(targets) {
                            if let id @ Value::Param(_) = self.source(lhs) {
                                self.facts.mutated.push(id)
                            }
                        }
                    }
                }
                "call_expression" => {
                    if let Some(c) = call(n, self.bytes) {
                        let b = &self.bindings;
                        if !b.builtin(&c, "len")
                            && !b.builtin(&c, "cap")
                            && patterns::operation(n, self.bytes, b).is_none()
                        {
                            for arg in children(c.args).chain(c.receiver) {
                                let id = self.source(arg);
                                if !matches!(b.shape(id), Shape::Slice { .. })
                                    || arg.kind() == "index_expression"
                                {
                                    continue;
                                }
                                if arg.kind() == "variadic_argument"
                                    || b.builtin(&c, "copy")
                                    || b.builtin(&c, "append")
                                    || b.builtin(&c, "clear")
                                    || b.package(&c) == Some("slices")
                                {
                                    self.facts.mutated.push(id);
                                } else {
                                    self.escaped.push(id)
                                }
                            }
                        }
                    }
                }
                "literal_element" | "send_statement" => {
                    // A composite or channel can carry the same backing
                    // array to writes through a different expression.
                    if let Some(value) = n.child_by_field_name("value").or_else(|| only(n)) {
                        let id = self.bindings.value(value);
                        if matches!(self.bindings.shape(id), Shape::Slice { .. }) {
                            self.facts.mutated.push(id);
                        }
                    }
                }
                "slice_expression" => {
                    if let id @ Value::Param(_) = self.source(n) {
                        self.facts.mutated.push(id)
                    }
                }
                _ => {}
            }
            stack.extend(children(n));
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
            });
            if let (Some(site), None) = (matches.next(), matches.next()) {
                ordinal = Some(site.ordinal)
            }
            arguments.extend(children(c.args).map(|arg| self.bindings.value(arg)));
        }
        let repeated_by = ctx.parent.filter(|&i| {
            let r = &self.facts.loops[i as usize];
            r.bound.may_repeat()
                && !cached(node, r.span, self.bytes)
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
            Shape::Array(_) | Shape::Slice { .. } => Collection::Sequence,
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

    fn driver(&self, clause: Node<'_>, body: Node<'_>) -> Option<(Value, Bound)> {
        let source = if clause.kind() == "range_clause" {
            clause.child_by_field_name("right")?
        } else if clause.kind() == "for_clause" {
            let init = clause.child_by_field_name("initializer")?;
            let test = peel(clause.child_by_field_name("condition")?);
            let step = clause.child_by_field_name("update")?;
            let var = only(init.child_by_field_name("left")?)?;
            let name = text(var, self.bytes);
            if init.kind() != "short_var_declaration"
                || text(only(init.child_by_field_name("right")?)?, self.bytes) != "0"
                || step.kind() != "inc_statement"
                || !has(test, "<")
                || text(test.child_by_field_name("left")?, self.bytes) != name
                || text(only(step)?, self.bytes) != name
            {
                return None;
            }
            let mut stack = vec![body];
            while let Some(n) = stack.pop() {
                if matches!(
                    n.kind(),
                    "assignment_statement"
                        | "inc_statement"
                        | "dec_statement"
                        | "unary_expression"
                        | "range_clause"
                        | "receive_statement"
                ) {
                    let lhs = n.child_by_field_name("left").unwrap_or(n);
                    if children(lhs).any(|id| text(id, self.bytes) == name) {
                        return None;
                    }
                }
                stack.extend(children(n));
            }
            test.child_by_field_name("right")?
        } else {
            return None;
        };
        let bound = self.bindings.bound(source);
        let input = match bound {
            Bound::Scalar(id) | Bound::Length(id) => id,
            _ => self.bindings.value(source),
        };
        if matches!(bound, Bound::Unknown) {
            return None;
        }
        Some((input, bound))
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
        let Some(clause) = children(n).next() else {
            return Cost::unknown();
        };
        let Some((input, bound)) = self.driver(clause, body) else {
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
        self.bindings.bind(clause, index);
        let inner = Context {
            parent: Some(index),
            ..ctx
        };
        let cost = if let Some((site, id, width)) = patterns::growth(n, self.bytes, &self.bindings)
        {
            self.record(site, inner, OperationKind::Rebuild, id, width)
        } else if !ctx.conditional
            && !self.facts.mutated.contains(&input)
            && let Some(site) = patterns::launch(n, self.bytes, &self.bindings)
        {
            self.record(site, inner, OperationKind::Launch, input, Bound::Fixed(1))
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
            "func_literal" | "function_declaration" | "method_declaration" => return cost,
            "go_statement" | "defer_statement" => return Cost::unknown(),
            "for_statement" => return self.region(n, ctx),
            "if_statement" => {
                if let Some(init) = n.child_by_field_name("initializer") {
                    cost = self.visit(init, ctx)
                }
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
            "statement_list" => {
                for stmt in children(n) {
                    cost = cost.then(self.visit(stmt, ctx));
                    if self.facts.incomplete || exits(stmt) || stmt.kind() == "continue_statement" {
                        break;
                    }
                }
                return cost;
            }
            "return_statement" | "break_statement" | "goto_statement" => {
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
            "call_expression" => {
                let b = &self.bindings;
                if let Some((kind, subject, units)) = patterns::operation(n, self.bytes, b) {
                    cost = self.record(n, ctx, kind, subject, units)
                } else if let Some(index) = ctx.parent
                    && let Some(id) = patterns::collect_item(
                        n,
                        self.bytes,
                        b,
                        index,
                        self.facts.loops[index as usize].input,
                    )
                {
                    cost = self.record(n, ctx, OperationKind::Mutation, id, Bound::Unknown)
                } else if let Some(kind) = reads::operation(n, self.bytes, b) {
                    cost = self.record(n, ctx, kind, Value::Unknown, Bound::Fixed(1))
                } else if !call(n, self.bytes)
                    .is_some_and(|c| b.builtin(&c, "len") || b.builtin(&c, "cap"))
                {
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
