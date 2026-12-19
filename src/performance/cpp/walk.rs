use super::super::c_family::{Context, Dialect, Scan, guards};
use super::*;

pub(in crate::performance) fn analyze<'a>(
    function: Node<'_>,
    bytes: &'a [u8],
    imports: &'a Imports<'_>,
    summary: &'a FuncSummary,
    flow: Flow<'a>,
    facts: FunctionFacts,
) -> Option<FunctionFacts> {
    let mut scan = Scan {
        bytes,
        bindings: Bindings::new(function, bytes, imports, summary)?,
        flow,
        summary,
        facts,
        remaining: MAX_NODES,
    };
    scan.facts.cost = scan.visit(function.child_by_field_name("body")?, Context::default());
    let mut facts = scan.facts;
    facts.mutated.extend(scan.bindings.mutated);
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    // A const reference can alias a mutable argument. A direct project
    // call may still prove a clean forwarding path in the project pass.
    let opaque = scan.bindings.opaque || !facts.mutated.is_empty();
    let unknown = opaque
        || facts.operations.iter().any(|op| {
            matches!(
                op.kind,
                OperationKind::Call
                    | OperationKind::Mutation
                    | OperationKind::Io
                    | OperationKind::Launch
            )
        });
    for region in &mut facts.loops {
        if facts.mutated.contains(&region.input) {
            region.bound = Bound::Unknown;
        }
    }
    for op in &mut facts.operations {
        if op
            .repeated_by
            .is_some_and(|i| facts.loops[i as usize].bound == Bound::Unknown)
            || unknown
                && matches!(
                    op.kind,
                    OperationKind::Compute
                        | OperationKind::LinearScan
                        | OperationKind::Copy
                        | OperationKind::Allocate
                        | OperationKind::Rebuild
                )
        {
            op.repeated_by = None;
        }
    }
    if facts.incomplete || opaque || !facts.cost.fits_summary() {
        facts.cost = Cost::unknown();
    }
    (!facts.operations.is_empty() || facts.incomplete).then_some(facts)
}

impl Dialect for Bindings<'_> {
    fn value(&self, n: Node<'_>) -> Value {
        Bindings::value(self, n)
    }
    fn input_mask(&self, n: Node<'_>) -> u32 {
        super::conditions::inputs(n, self)
    }
    fn branch_limit(&self, n: Node<'_>, taken: bool) -> Option<u32> {
        if n.kind() == "identifier" && self.initializer(n).is_some() {
            return Some(self.input_mask(n));
        }
        // A nonempty test is a lower bound. Only the empty branch
        // establishes that there is no work on the collection.
        if let Some(("empty", receiver)) = patterns::method(n, self) {
            return Some(if taken { self.input_mask(receiver) } else { 0 });
        }
        None
    }
    fn constant(&self, n: Node<'_>) -> Option<bool> {
        super::conditions::constant(n, self)
    }
    fn collection(&self, subject: Value, kind: OperationKind, _units: Bound) -> Collection {
        if kind == OperationKind::Rebuild || self.shape(subject) == Shape::String {
            Collection::Text
        } else if self.shape(subject).item().is_some() || kind == OperationKind::Launch {
            Collection::Sequence
        } else {
            Collection::Unknown
        }
    }
    fn operation(&self, n: Node<'_>) -> Option<(OperationKind, Value, Bound)> {
        if let Some(op) = patterns::operation(n, self) {
            return Some(op);
        }
        if patterns::accessor(n, self) {
            return None;
        }
        if let Some(kind) = reads::operation(n, self.bytes, self) {
            return Some((kind, Value::Unknown, Bound::Fixed(1)));
        }
        (n.kind() == "call_expression").then_some((
            OperationKind::Call,
            Value::Unknown,
            Bound::Unknown,
        ))
    }
    fn cost(kind: OperationKind, units: Bound) -> Cost {
        match kind {
            OperationKind::LinearScan | OperationKind::Compute | OperationKind::Launch => {
                Cost::work(units)
            }
            OperationKind::Copy => Cost::allocate(units).then(Cost::work(units)),
            OperationKind::Io => Cost::io(),
            _ => Cost::unknown(),
        }
    }
    fn region(scan: &mut Scan<'_, Self>, n: Node<'_>, ctx: Context) -> Cost {
        if scan.facts.loops.len() >= MAX_LOOPS {
            scan.facts.incomplete = true;
            return Cost::unknown();
        }
        let Some(input) = patterns::driver(n, &scan.bindings) else {
            return scan.unknown(n, ctx);
        };
        let bound = Bound::Length(input);
        if let Some(outer) = ctx.parent
            && patterns::lookup(n, &scan.bindings, outer, input).is_some()
        {
            return scan.record(n, ctx, OperationKind::LinearScan, input, bound);
        }
        let Some(body) = n.child_by_field_name("body") else {
            return scan.unknown(n, ctx);
        };
        let index = scan.facts.loops.len() as u16;
        if scan.bindings.bind(n, index, input).is_none() {
            return scan.unknown(n, ctx);
        }
        let exit = guards::exit_in(body);
        scan.facts.loops.push(LoopFact {
            span: n.into(),
            kind: LoopKind::For,
            input,
            bound,
            parent: ctx.parent,
            conditional: ctx.conditional,
            early_exit: exit,
            natural: scan.flow.repeats(span(n), span(n)),
        });
        let inner = Context {
            parent: Some(index),
            guarded: ctx.guarded || exit || ctx.limits & guards::bit(input) != 0,
            ..ctx
        };
        let cost = if let Some((site, id)) = resources::launch(n, &scan.bindings, index) {
            scan.record(site, inner, OperationKind::Launch, id, Bound::Fixed(1))
        } else if let Some((site, id, width)) = memory::growth(n, &scan.bindings, index) {
            scan.record(site, inner, OperationKind::Rebuild, id, width)
        } else if let Some((site, kind, id, units)) = memory::copy(n, &scan.bindings, input, index)
        {
            scan.record(site, inner, kind, id, units)
        } else {
            scan.visit(body, inner)
        };
        cost.repeated(bound)
    }
}
