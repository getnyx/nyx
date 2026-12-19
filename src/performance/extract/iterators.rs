use super::*;

/// How far an eager consumer can drive its input.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Demand {
    All,
    ShortCircuit,
    One,
}

fn capped(bound: Bound, limit: u64) -> Bound {
    Bound::Fixed(match bound {
        Bound::Fixed(n) => n.min(limit),
        _ => limit,
    })
}

fn rust_source(name: &str) -> bool {
    matches!(
        name,
        "iter" | "iter_mut" | "into_iter" | "keys" | "values" | "values_mut"
    )
}

fn rust_adapter(name: &str) -> bool {
    matches!(
        name,
        "rev"
            | "cloned"
            | "copied"
            | "enumerate"
            | "filter"
            | "map"
            | "filter_map"
            | "inspect"
            | "take"
            | "skip"
            | "take_while"
            | "skip_while"
    )
}

fn generator_input(node: Node<'_>) -> Option<Node<'_>> {
    children(node)
        .find(|n| n.kind() == "for_in_clause")?
        .child_by_field_name("right")
}

fn first_argument(args: Node<'_>) -> Option<Node<'_>> {
    if args.kind() == "generator_expression" {
        Some(args)
    } else {
        children(args).next().map(peel)
    }
}

impl<'a> Extractor<'a> {
    /// A generator evaluates just the outer iterable when it is created.
    /// Filters, nested iterables and the result expression are deferred.
    pub(super) fn generator_setup(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        generator_input(node)
            .map(|input| self.visit(input, ctx))
            .unwrap_or_default()
    }

    pub(super) fn iteration(&self, node: Node<'_>, depth: usize) -> Binding {
        if depth > MAX_DEPTH {
            return Binding::default();
        }
        let node = peel(node);
        let mut iterable = self.binding(node);
        if node.kind() == "generator_expression" {
            if children(node)
                .filter(|n| n.kind() == "for_in_clause")
                .count()
                == 1
                && let Some(input) = generator_input(node)
            {
                return self.iteration(input, depth + 1);
            }
            return iterable;
        }
        if node.kind() == "range_expression" {
            iterable.kind = Collection::Iterator;
            let mut ends = children(node);
            let Some(start) = ends.next() else {
                return iterable;
            };
            let Some(end) = ends.next() else {
                return iterable;
            };
            let inclusive = self.bytes[start.end_byte()..end.start_byte()].contains(&b'=');
            iterable.size = match (self.integer(start), self.integer(end)) {
                (Some(a), Some(b)) if inclusive && a <= b => a
                    .abs_diff(b)
                    .checked_add(1)
                    .map_or(Bound::Unknown, Bound::Fixed),
                (Some(a), Some(b)) => Bound::Fixed(if a < b { a.abs_diff(b) } else { 0 }),
                (Some(0), None) if !inclusive => self.scalar(end),
                _ => Bound::Unknown,
            };
            return iterable;
        }
        if let Some(c) = call(node, self.bytes) {
            if !self.python
                && let Some(receiver) = c.receiver
                && (rust_source(c.leaf) || rust_adapter(c.leaf))
            {
                let mut input = self.iteration(receiver, depth + 1);
                if c.leaf == "take"
                    && let Some(n) = first_argument(c.args)
                        .and_then(|v| self.integer(v))
                        .and_then(|v| u64::try_from(v).ok())
                {
                    input.size = capped(input.size, n);
                }
                return input;
            }
            if c.receiver.is_none() && self.builtin(self.name(c.function)) {
                if c.args.kind() == "generator_expression" && matches!(c.leaf, "enumerate" | "iter")
                {
                    return self.iteration(c.args, depth + 1);
                }
                let args = children(c.args).take(4).collect::<Vec<_>>();
                match (c.leaf, args.as_slice()) {
                    ("range", [end]) => iterable.size = self.scalar(*end),
                    ("range", [start, end, ..]) if args.len() <= 3 => {
                        let step = args.get(2).map(|a| self.integer(*a)).unwrap_or(Some(1));
                        iterable.size = match (self.integer(*start), self.integer(*end), step) {
                            (Some(a), Some(b), Some(s)) => {
                                range_len(a, b, s).map_or(Bound::Unknown, Bound::Fixed)
                            }
                            (Some(0), None, Some(1)) => self.scalar(*end),
                            _ => Bound::Unknown,
                        }
                    }
                    ("enumerate" | "reversed", [input, ..])
                    | ("iter", [input])
                    | ("map" | "filter", [_, input, ..]) => {
                        return self.iteration(*input, depth + 1);
                    }
                    _ => {}
                }
            }
        }
        iterable
    }

    pub(super) fn comprehension(&mut self, node: Node<'_>, ctx: Context, allocate: bool) -> Cost {
        self.consume_comprehension(node, ctx, allocate, Demand::All)
    }

    fn consume_comprehension(
        &mut self,
        node: Node<'_>,
        outer: Context,
        allocate: bool,
        demand: Demand,
    ) -> Cost {
        let saved = self.vars.clone();
        let mut ctx = outer;
        let mut levels = Vec::new();
        let mut prefix = Cost::default();
        let mut skip = false;
        // With a filter or multiple clauses, next() may examine many candidates
        // to produce its one result. Only the result expression has a hard cap.
        let single = demand == Demand::One
            && children(node)
                .filter(|n| matches!(n.kind(), "for_in_clause" | "if_clause"))
                .count()
                == 1;
        for part in children(node) {
            match part.kind() {
                "for_in_clause" => {
                    let Some(source) = part.child_by_field_name("right") else {
                        continue;
                    };
                    let mut input = self.iteration(source, 0);
                    if single {
                        input.size = capped(input.size, 1);
                    }
                    if node.kind() != "generator_expression" || !levels.is_empty() {
                        prefix = prefix.then(self.visit(source, ctx));
                    }
                    let Some(mut inner) =
                        self.begin_loop(part, ctx, LoopKind::Comprehension, input)
                    else {
                        skip = true;
                        break;
                    };
                    let index = inner.parent.unwrap() as usize;
                    self.facts.loops[index].early_exit = demand != Demand::All;
                    prefix = prefix.then(self.drive_adapters(source, &mut inner));
                    levels.push((prefix, index));
                    prefix = Cost::work(Bound::Fixed(1));
                    ctx = inner;
                    if input.size == Bound::Fixed(0) {
                        skip = true;
                        break;
                    }
                    if let Some(pattern) = part.child_by_field_name("left") {
                        self.bind_item(pattern, ctx)
                    }
                }
                "if_clause" => {
                    prefix = prefix.then(self.visit(part, ctx));
                    match children(part).next().and_then(|n| self.truth(n)) {
                        Some(false) => {
                            skip = true;
                            break;
                        }
                        None => ctx.conditional = true,
                        Some(true) => {}
                    }
                }
                _ => {}
            }
        }
        let mut once = Cost::default();
        if !skip && let Some(expr) = node.child_by_field_name("body") {
            if demand == Demand::One && !single {
                let first = self.facts.operations.len();
                once = self.visit(
                    expr,
                    Context {
                        conditional: true,
                        ..ctx
                    },
                );
                for op in &mut self.facts.operations[first..] {
                    if let Some(index) = op.repeated_by
                        && levels.iter().any(|(_, level)| *level == index as usize)
                    {
                        op.repeated_by = outer.parent;
                    }
                }
            } else {
                prefix = prefix.then(self.visit(expr, ctx));
            }
            if allocate {
                prefix = prefix.then(self.record(
                    node,
                    ctx,
                    OperationKind::Allocate,
                    self.binding(node),
                    Bound::Fixed(1),
                ));
            }
        }
        self.vars = saved;
        self.invalidate_mutated();
        for (before, index) in levels.into_iter().rev() {
            let bound = self.iteration_bound(index);
            prefix = before.then(prefix.repeated(bound))
        }
        prefix.then(once)
    }

    fn iteration_bound(&mut self, index: usize) -> Bound {
        let current = &mut self.facts.loops[index];
        if self.python
            && current.bound != Bound::Fixed(0)
            && (!current.early_exit || current.bound.may_repeat())
            && self.facts.mutated.contains(&current.input)
        {
            current.bound = Bound::Unknown;
        }
        current.bound
    }

    pub(super) fn adapters(&mut self, node: Node<'_>, mut ctx: Context) -> Cost {
        self.drive_adapters(node, &mut ctx)
    }

    /// Traverse toward the source to propagate demand, then evaluate callbacks
    /// in source order. A filter before take(1) may examine the entire input.
    /// Such upstream work is a sibling of the consumer, never a nested product.
    fn drive_adapters(&mut self, node: Node<'_>, consumer: &mut Context) -> Cost {
        let mut ctx = *consumer;
        let mut index = ctx.parent.unwrap() as usize;
        if self.facts.loops[index].bound == Bound::Fixed(0) {
            return Cost::default();
        }
        let outer = Context {
            parent: self.facts.loops[index].parent,
            ..ctx
        };
        let mut stages = Vec::new();
        let mut cursor = peel(node);
        let mut cost = Cost::default();
        let mut conditional = ctx.conditional;
        for depth in 0..=MAX_DEPTH {
            if depth == MAX_DEPTH {
                self.facts.incomplete = true;
                return Cost::unknown();
            }
            if cursor.kind() == "generator_expression" {
                let current = &self.facts.loops[index];
                let demand = if current.bound == Bound::Fixed(1) {
                    Demand::One
                } else if current.early_exit {
                    Demand::ShortCircuit
                } else {
                    Demand::All
                };
                cost = cost.then(self.consume_comprehension(cursor, outer, false, demand));
                break;
            }
            let Some(c) = call(cursor, self.bytes) else {
                break;
            };
            let source = if self.python {
                if c.receiver.is_some() || !self.builtin(c.leaf) {
                    break;
                }
                match c.leaf {
                    "map" | "filter" => children(c.args).nth(1),
                    "enumerate" | "reversed" | "iter" => first_argument(c.args),
                    _ => None,
                }
            } else if rust_adapter(c.leaf) {
                c.receiver
            } else {
                None
            };
            let Some(source) = source else { break };
            let drops = matches!(
                c.leaf,
                "filter" | "filter_map" | "skip" | "skip_while" | "take_while"
            );
            if drops {
                consumer.conditional = true;
                let input = self.iteration(source, 0);
                if input.size != self.facts.loops[index].bound {
                    let Some(upstream) = self.begin_loop(cursor, outer, LoopKind::Iterator, input)
                    else {
                        return Cost::unknown();
                    };
                    ctx = upstream;
                    index = ctx.parent.unwrap() as usize;
                    self.facts.loops[index].early_exit = true;
                    cost = cost.then(Cost::work(input.size));
                }
            }
            if matches!(c.leaf, "take" | "take_while") {
                self.facts.loops[index].early_exit = true;
            }
            if matches!(
                c.leaf,
                "map" | "filter" | "filter_map" | "inspect" | "take_while" | "skip_while"
            ) && let Some(callback) = children(c.args).next()
                && !(c.leaf == "filter" && callback.kind() == "none")
            {
                stages.push((callback, ctx, drops));
            }
            cursor = peel(source);
        }
        for (callback, mut stage, drops) in stages.into_iter().rev() {
            stage.conditional = conditional;
            let work = self.callback(callback, stage);
            cost = cost.then(work.repeated(self.iteration_bound(stage.parent.unwrap() as usize)));
            conditional |= drops;
        }
        cost
    }

    pub(super) fn callback(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        let node = peel(node);
        if matches!(node.kind(), "closure_expression" | "lambda")
            && let Some(body) = node.child_by_field_name("body")
        {
            let saved = self.vars.clone();
            if let Some(params) = node.child_by_field_name("parameters") {
                self.bind_item(params, ctx)
            }
            // Closures have separate SSA bodies. Reachability at their statements
            // cannot be inferred from the enclosing function's graph.
            let index = ctx.parent.unwrap() as usize;
            let early = self.facts.loops[index].early_exit;
            let cost = self.visit(
                body,
                Context {
                    in_callback: true,
                    ..ctx
                },
            );
            // A return in a closure only exits that invocation.
            self.facts.loops[index].early_exit = early;
            self.vars = saved;
            self.invalidate_mutated();
            cost
        } else {
            let index = self.facts.operations.len();
            let cost = self.record(
                node,
                ctx,
                OperationKind::Callback,
                self.binding(node),
                Bound::Unknown,
            );
            if let Some(op) = self.facts.operations.get_mut(index) {
                let item = Value::Item(ctx.parent.unwrap());
                op.arguments = vec![item];
                op.dependencies.push(item);
                op.dependencies.sort_unstable();
                op.dependencies.dedup();
                if op.dependencies.len() > MAX_ARGUMENTS {
                    op.dependencies.truncate(MAX_ARGUMENTS - 1);
                    op.dependencies.push(Value::Unknown);
                    self.facts.incomplete = true;
                }
                op.ordinal = None;
            }
            cost
        }
    }

    fn rust_iterator(&self, mut node: Node<'_>) -> bool {
        for _ in 0..MAX_DEPTH {
            node = peel(node);
            if node.kind() == "range_expression" {
                return true;
            }
            let Some(c) = call(node, self.bytes) else {
                return self.binding(node).kind == Collection::Iterator;
            };
            let Some(receiver) = c.receiver else { break };
            if rust_source(c.leaf) {
                return true;
            }
            if !rust_adapter(c.leaf) {
                break;
            }
            node = receiver;
        }
        false
    }

    pub(super) fn invocation(&mut self, node: Node<'_>, ctx: Context) -> Cost {
        let Some(c) = call(node, self.bytes) else {
            return self.all(node, ctx);
        };
        let qualified = self.name(c.function);
        let first = first_argument(c.args);
        let mut cost = self.all(node, ctx);
        let builtin = c.receiver.is_none() && self.builtin(qualified);
        let mut subject = c.receiver.map(|r| self.binding(r)).unwrap_or_default();
        let one = Bound::Fixed(1);
        use OperationKind::*;

        let demand = match c.leaf {
            "next" => Demand::One,
            "any" | "all" | "find" | "find_map" | "position" => Demand::ShortCircuit,
            _ => Demand::All,
        };
        let materialize = matches!(c.leaf, "list" | "set" | "dict" | "tuple" | "sorted");
        if builtin
            && (materialize || matches!(c.leaf, "sum" | "min" | "max" | "any" | "all" | "next"))
            && let Some(source) = first
            && (!matches!(c.leaf, "min" | "max")
                || c.args.kind() == "generator_expression"
                || children(c.args)
                    .skip(1)
                    .all(|n| n.kind() == "keyword_argument"))
        {
            if source.kind() == "generator_expression" {
                if let Some(probe) = probe(node, self.bytes) {
                    let input = self.binding(probe.source);
                    if input.kind == Collection::Sequence {
                        // Attribute the already-modeled traversal to its consumer.
                        self.record(node, ctx, LinearScan, input, input.size);
                    }
                }
                return cost.then(self.consume_comprehension(source, ctx, materialize, demand));
            }
            subject = self.iteration(source, 0);
            if demand == Demand::One {
                subject.size = capped(subject.size, 1);
            }
            if call(source, self.bytes).is_some_and(|f| {
                f.receiver.is_none()
                    && self.builtin(f.leaf)
                    && matches!(f.leaf, "map" | "filter" | "enumerate" | "iter" | "reversed")
            }) {
                let Some(inner) = self.begin_loop(source, ctx, LoopKind::Iterator, subject) else {
                    return Cost::unknown();
                };
                let index = inner.parent.unwrap() as usize;
                self.facts.loops[index].early_exit = demand != Demand::All;
                cost = cost.then(self.adapters(source, inner));
                subject.size = self.iteration_bound(index);
            }
            let kind = if materialize { Copy } else { LinearScan };
            return cost.then(self.record(node, ctx, kind, subject, subject.size));
        }

        if !self.python
            && let Some(receiver) = c.receiver
            && matches!(
                c.leaf,
                "find"
                    | "find_map"
                    | "position"
                    | "any"
                    | "all"
                    | "for_each"
                    | "count"
                    | "collect"
                    | "sum"
                    | "product"
                    | "last"
                    | "next"
                    | "min"
                    | "max"
            )
            && self.rust_iterator(receiver)
        {
            let mut input = self.iteration(receiver, 0);
            if demand == Demand::One {
                input.size = capped(input.size, 1);
            }
            let Some(mut inner) = self.begin_loop(node, ctx, LoopKind::Iterator, input) else {
                return Cost::unknown();
            };
            self.facts.loops[inner.parent.unwrap() as usize].early_exit = demand != Demand::All;
            cost = cost.then(self.drive_adapters(receiver, &mut inner));
            if input.size != Bound::Fixed(0)
                && let Some(callback) = first
            {
                cost = cost.then(self.callback(callback, inner).repeated(input.size));
            }
            if c.leaf == "collect" {
                cost = cost.then(self.record(node, ctx, Allocate, input, input.size));
            }
            return cost.then(self.record(node, ctx, LinearScan, input, input.size));
        }
        let root = qualified.split('.').next().unwrap_or("");
        let resolved = if self.python && !self.vars.contains_key(root) {
            self.imports.resolve(qualified)
        } else {
            None
        };
        let (kind, units) = if matches!(resolved.as_deref(), Some("time.sleep"))
            || (!self.python && matches!(qualified, "std::thread::sleep" | "std::thread::park"))
        {
            (Blocking, one)
        } else if matches!(
            resolved.as_deref(),
            Some(
                "requests.get"
                    | "requests.post"
                    | "requests.put"
                    | "requests.delete"
                    | "requests.request"
                    | "httpx.get"
                    | "httpx.post"
                    | "os.read"
                    | "os.write"
            )
        ) || (builtin && qualified == "open")
            || (!self.python
                && matches!(
                    qualified,
                    "std::fs::read"
                        | "std::fs::read_to_string"
                        | "std::fs::write"
                        | "std::fs::File::open"
                        | "tokio::fs::read"
                        | "tokio::fs::write"
                ))
        {
            (Io, one)
        } else if c.receiver.is_some()
            && matches!(c.leaf, "index" | "count" | "contains")
            && subject.kind == Collection::Sequence
        {
            (LinearScan, subject.size)
        } else if c.receiver.is_some()
            && matches!(c.leaf, "get" | "contains_key" | "contains")
            && matches!(subject.kind, Collection::Map | Collection::Set)
        {
            (KeyLookup, one)
        } else if c.receiver.is_some()
            && matches!(
                c.leaf,
                "push"
                    | "push_str"
                    | "append"
                    | "extend"
                    | "remove"
                    | "add"
                    | "pop"
                    | "insert"
                    | "clear"
                    | "update"
                    | "sort"
                    | "reverse"
                    | "retain"
                    | "truncate"
                    | "discard"
                    | "resize"
                    | "setdefault"
            )
        {
            (Mutation, one)
        } else if c.receiver.is_some()
            && matches!(c.leaf, "clone" | "to_vec" | "to_owned" | "copy")
            && matches!(
                subject.kind,
                Collection::Sequence | Collection::Map | Collection::Text | Collection::Set
            )
        {
            (Copy, subject.size)
        } else if (builtin && (materialize || c.leaf == "bytearray"))
            || (!self.python && rust_constructor(qualified))
        {
            (
                Allocate,
                first.map_or(Bound::Fixed(0), |input| self.scalar(input)),
            )
        } else if (builtin
            && matches!(
                c.leaf,
                "len" | "range" | "enumerate" | "iter" | "map" | "filter" | "reversed"
            ))
            || (!self.python
                && c.receiver.is_some()
                && (matches!(c.leaf, "len" | "is_empty") || self.rust_iterator(node)))
        {
            return cost;
        } else if builtin && matches!(c.leaf, "abs" | "round" | "int" | "float" | "str" | "hash") {
            (Compute, one)
        } else if c.receiver.is_none() && self.vars.contains_key(qualified) {
            subject = self.binding(c.function);
            (Callback, Bound::Unknown)
        } else {
            (Call, Bound::Unknown)
        };
        cost.then(self.record(node, ctx, kind, subject, units))
    }
}
