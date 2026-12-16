//! Propagate a witness for each blocking category through synchronous
//! calls only. Calling an async function can create an unpolled future.
//! Attribute blocking to the async body that actually invokes sync code.
use super::{
    async_work::Blocking,
    propagation::{MAX_TRACE, Step},
    resolution::Links,
    *,
};

#[derive(Clone)]
pub(super) struct Witness {
    pub(super) kind: Blocking,
    guard: async_work::Guard,
    conditional: bool,
    path: Vec<Step>,
}

pub(super) type Blocks = HashMap<NodeIndex, Vec<Witness>>;

pub(super) fn summarize(
    id: NodeIndex,
    f: &Function<'_>,
    states: &Blocks,
    links: &Links,
) -> Vec<Witness> {
    if f.project.async_body {
        return vec![];
    }
    let mut out = Vec::new();
    for site in &f.project.blocks {
        if out
            .iter()
            .any(|w: &Witness| w.kind == site.kind && w.guard == site.guard)
        {
            continue;
        }
        let op = &f.facts.operations[site.op as usize];
        if out.len() == propagation::MAX_EFFECTS {
            return vec![];
        }
        out.push(Witness {
            guard: site.guard,
            kind: site.kind,
            conditional: op.conditional || op.enclosing_loop.is_some(),
            path: vec![Step { id, op: site.op }],
        });
    }
    for site in &f.project.calls {
        let Some(call) = site.synchronous.as_ref() else {
            continue;
        };
        let Some(link) = links.get(&(id, site.op)) else {
            continue;
        };
        for effect in states.get(&link.target).into_iter().flatten() {
            let Some(guard) = effect.guard.rebind(call, link.offset) else {
                continue;
            };
            if effect.path.len() >= MAX_TRACE
                || out
                    .iter()
                    .any(|w| w.kind == effect.kind && w.guard == guard)
            {
                continue;
            }
            if out.len() == propagation::MAX_EFFECTS {
                return vec![];
            }
            let mut witness = effect.clone();
            witness.guard = guard;
            let op = &f.facts.operations[site.op as usize];
            witness.path.push(Step { id, op: site.op });
            witness.conditional |= op.conditional || op.enclosing_loop.is_some();
            out.push(witness);
        }
    }
    out
}

impl Witness {
    pub(super) fn steps(&self) -> usize {
        self.path.len()
    }

    pub(super) fn diagnostic(
        &self,
        id: NodeIndex,
        site: &Call,
        functions: &Functions<'_>,
        offset: usize,
    ) -> Option<Diag> {
        self.guard.rebind(site.synchronous.as_ref()?, offset)?;
        if self.steps() >= MAX_TRACE {
            return None;
        }
        let caller = &functions[&id];
        let op = &caller.facts.operations[site.op as usize];
        let mut path = self.path.clone();
        path.push(Step { id, op: site.op });
        let d = self.kind.diagnostic(
            caller.summary,
            op,
            caller.facts,
            self.conditional,
            report::frames(functions, &path),
        );
        report::identify(functions, site, &path, Bound::Unknown, &self.kind, d)
    }
}

/// Same-file Python helpers can already have an AST advisory. Retain
/// its primary site and triage identity when adding the cross-file proof.
pub(super) fn merge(existing: &mut [Diag], findings: &mut Vec<Diag>) {
    if findings.is_empty() {
        return;
    }
    let mut local = existing
        .iter_mut()
        .filter(|d| Blocking::python(&d.id).is_some())
        .map(|d| ((d.path.clone(), d.line, d.col, d.id.clone()), d))
        .collect::<HashMap<_, _>>();
    if local.is_empty() {
        return;
    }
    findings.retain_mut(|d| {
        if Blocking::python(&d.id).is_none() {
            return true;
        }
        let Some(original) = local.remove(&(d.path.clone(), d.line, d.col, d.id.clone())) else {
            return true;
        };
        original.message = d.message.take();
        if let Some(work) = d.evidence.as_mut().and_then(|ev| ev.performance.take()) {
            original
                .evidence
                .get_or_insert_with(Default::default)
                .performance = Some(work);
        }
        false
    });
}
