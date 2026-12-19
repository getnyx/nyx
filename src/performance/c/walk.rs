use super::*;
use crate::performance::c_family::{Context, Dialect, Scan, guards};

pub(in crate::performance) fn analyze<'a>(
    function: Node<'_>,
    bytes: &'a [u8],
    imports: &'a Imports<'_>,
    summary: &'a FuncSummary,
    flow: Flow<'a>,
    facts: FunctionFacts,
) -> Option<FunctionFacts> {
    if function.kind() != "function_definition" {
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
    let bindings = scan.bindings;
    facts.mutated.extend(bindings.mutated);
    facts.mutated.sort_unstable();
    facts.mutated.dedup();
    // A store through any pointer or a call with unknown effects can
    // change the bytes observed through a second, read-only pointer.
    let unstable = bindings.memory_write
        || facts
            .operations
            .iter()
            .any(|v| !matches!(v.kind, OperationKind::LinearScan | OperationKind::Compute));
    for region in &mut facts.loops {
        if matches!(region.bound, Bound::Length(_)) && unstable
            || facts.mutated.contains(&region.input)
        {
            region.bound = Bound::Unknown;
        }
    }
    for op in &mut facts.operations {
        if op
            .repeated_by
            .is_some_and(|r| facts.loops[r as usize].bound == Bound::Unknown)
        {
            op.repeated_by = None;
        }
        if matches!(op.kind, OperationKind::LinearScan | OperationKind::Compute)
            && (unstable || facts.mutated.contains(&op.subject))
        {
            op.units = Bound::Unknown;
        }
    }
    if facts.incomplete
        || !facts.cost.fits_summary()
        || !facts.mutated.is_empty()
        || facts.loops.iter().any(|r| r.bound == Bound::Unknown)
    {
        facts.cost = Cost::unknown();
    }
    (!facts.operations.is_empty() || facts.incomplete).then_some(facts)
}

impl Dialect for Bindings<'_> {
    fn value(&self, n: Node<'_>) -> Value {
        Bindings::value(self, n)
    }
    fn constant(&self, n: Node<'_>) -> Option<bool> {
        super::guards::constant(n, self)
    }
    fn collection(&self, subject: Value, kind: OperationKind, units: Bound) -> Collection {
        if matches!(units, Bound::Length(_)) {
            Collection::Text
        } else if self.shape(subject).pointer() || kind == OperationKind::Rebuild {
            Collection::Sequence
        } else {
            Collection::Unknown
        }
    }
    fn operation(&self, n: Node<'_>) -> Option<(OperationKind, Value, Bound)> {
        if n.kind() != "call_expression" {
            return None;
        }
        patterns::operation(n, self)
            .or_else(|| {
                reads::operation(n, self.bytes, self)
                    .map(|kind| (kind, Value::Unknown, Bound::Fixed(1)))
            })
            .or(Some((OperationKind::Call, Value::Unknown, Bound::Unknown)))
    }
    fn cost(kind: OperationKind, units: Bound) -> Cost {
        match kind {
            OperationKind::Allocate => Cost::allocate(units),
            OperationKind::Io => Cost::io(),
            OperationKind::LinearScan | OperationKind::Compute
                if matches!(units, Bound::Length(_)) =>
            {
                Cost::work(units).then(Cost::work(Bound::Fixed(1)))
            }
            OperationKind::LinearScan | OperationKind::Launch => Cost::work(units),
            _ => Cost::unknown(),
        }
    }

    fn region(scan: &mut Scan<'_, Self>, n: Node<'_>, ctx: Context) -> Cost {
        if scan.facts.loops.len() >= MAX_LOOPS {
            scan.facts.incomplete = true;
            return Cost::unknown();
        }
        let Some(driver) = patterns::driver(n, &scan.bindings) else {
            return scan.unknown(n, ctx);
        };
        if ctx.parent.is_some()
            && let Some(id) = patterns::probe(n, &driver, &scan.bindings)
        {
            return scan.record(n, ctx, OperationKind::LinearScan, id, driver.bound);
        }
        let Some(body) = n.child_by_field_name("body") else {
            return scan.unknown(n, ctx);
        };
        let index = scan.facts.loops.len() as u16;
        scan.bindings.bind(n, index);
        let bound = driver.bound;
        let scratch = scratch::allocation(n, &scan.bindings);
        let exit = guards::exit_in(body);
        scan.facts.loops.push(LoopFact {
            span: n.into(),
            kind: driver.kind,
            input: driver.input,
            bound,
            parent: ctx.parent,
            conditional: ctx.conditional,
            early_exit: exit,
            natural: scan.flow.repeats(span(n), span(n)),
        });
        if bound == Bound::Fixed(0) {
            return Cost::default();
        }
        let inner = Context {
            parent: Some(index),
            guarded: ctx.guarded
                || (exit && scratch.is_none())
                || ctx.limits & guards::bit(driver.input) != 0,
            ..ctx
        };
        let test = driver
            .length
            .map(|site| scan.record(site, inner, OperationKind::Compute, driver.input, bound))
            .unwrap_or_default();
        let cost = if let Some((site, id, size)) = scratch {
            scan.record(site, inner, OperationKind::Allocate, id, size)
        } else if let Some((site, kind, id, units)) = resources::resource(n, &scan.bindings, index)
        {
            scan.record(site, inner, kind, id, units)
        } else {
            scan.visit(body, inner)
        };
        // The last failed test still calls strlen, even for an empty input.
        test.clone().then(test.then(cost).repeated(bound))
    }
}
