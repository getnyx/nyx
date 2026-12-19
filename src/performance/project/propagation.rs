//! Bottom-up cost propagation. Follow concrete calls, never multiply by
//! the number of callers or add mutually exclusive dispatch targets.
use super::resolution::{Link, Links};
use super::*;
use std::collections::{HashSet, VecDeque};

pub(super) const MAX_TRACE: usize = 8;
pub(super) const MAX_EFFECTS: usize = 16;
const MAX_SUMMARY_STEPS: usize = 65_536;
const MAX_RESULTS: usize = 4096;
const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Step {
    pub id: NodeIndex,
    pub op: u16,
}

/// Stored leaf first, so two wrappers exposing the same origin can share
/// a single deterministic explanation. Units refer to the *current* formals.
#[derive(Clone, Debug)]
pub(super) struct Effect {
    pub export: Export,
    pub units: Bound,
    pub conditional: bool,
    pub path: Vec<Step>,
}

enum State {
    Known(Vec<Effect>),
    Unknown,
}

impl Effect {
    fn rebind(
        &self,
        caller: &Function<'_>,
        site: &Call,
        link: Link,
        id: NodeIndex,
    ) -> Option<Self> {
        if self.path.len() >= MAX_TRACE {
            return None;
        }
        let call = &caller.facts.operations[usize::from(site.op)];
        let map = |formal| {
            let Value::Param(index) = formal else {
                return None;
            };
            let i = (index as usize).checked_sub(link.offset)?;
            if site.stable? & 1u32.checked_shl(i as u32)? == 0 {
                return None;
            }
            let actual = *call.arguments.get(i)?;
            matches!(actual, Value::Param(_)).then_some(actual)
        };
        let units = match self.units {
            Bound::Length(v) => Bound::Length(map(v)?),
            Bound::Scalar(v) => Bound::Scalar(map(v)?),
            Bound::Unknown if self.export.kind != ExportKind::Regex => return None,
            other => other,
        };
        let mut path = self.path.clone();
        path.push(Step { id, op: site.op });
        Some(Self {
            export: self.export,
            units,
            conditional: self.conditional || call.conditional,
            path,
        })
    }
}

/// A forwarding function must be free of independent observable effects.
/// A repeated call is handled at its own loop, never re-exported as one unit.
fn summarize(
    id: NodeIndex,
    f: &Function<'_>,
    states: &HashMap<NodeIndex, State>,
    links: &Links,
) -> State {
    if !f.project.exports.is_empty() {
        if f.project.exports.len() > MAX_EFFECTS {
            return State::Unknown;
        }
        return State::Known(
            f.project
                .exports
                .iter()
                .map(|export| {
                    let op = &f.facts.operations[usize::from(export.op)];
                    Effect {
                        export: *export,
                        units: op.units,
                        conditional: op.conditional,
                        path: vec![Step { id, op: export.op }],
                    }
                })
                .collect(),
        );
    }
    if !f.facts.loops.is_empty()
        || !f.facts.mutated.is_empty()
        || f.project.calls.len() != f.facts.operations.len()
        || f.project.calls.iter().any(|site| site.stable.is_none())
    {
        return State::Unknown;
    }
    let mut out = Vec::new();
    for site in &f.project.calls {
        let Some(&link) = links.get(&(id, site.op)) else {
            return State::Unknown;
        };
        let Some(State::Known(effects)) = states.get(&link.target) else {
            return State::Unknown;
        };
        for effect in effects {
            let Some(bound) = effect.rebind(f, site, link, id) else {
                return State::Unknown;
            };
            if out.len() >= MAX_EFFECTS {
                return State::Unknown;
            }
            out.push(bound);
        }
    }
    if out.is_empty() {
        State::Unknown
    } else {
        State::Known(out)
    }
}

#[derive(Default)]
struct Summaries {
    local: HashMap<NodeIndex, State>,
    reads: reads::Reads,
    blocks: blocking::Blocks,
}

fn propagate(scan: &ProjectScan<'_>, functions: &Functions<'_>, links: &Links) -> Summaries {
    // Begin in the shared callee-first order. Imports can refine an ambiguous
    // or missing edge, so defer each caller until those targets are ready too.
    // Recursive components never drain and remain unknown without unrolling.
    let mut incoming: HashMap<NodeIndex, Vec<NodeIndex>> = HashMap::new();
    let mut waiting: HashMap<NodeIndex, usize> = HashMap::new();
    for (&(from, _), link) in links {
        incoming.entry(link.target).or_default().push(from);
        *waiting.entry(from).or_default() += 1;
    }
    let mut ready = VecDeque::new();
    for &component in &scan.analysis.topo_scc_callee_first {
        for &id in &scan.analysis.sccs[component] {
            if functions.contains_key(&id) && !waiting.contains_key(&id) {
                ready.push_back(id);
            }
        }
    }
    let mut states = HashMap::new();
    let mut reads = reads::Reads::new();
    let mut blocks = blocking::Blocks::new();
    let mut steps = 0;
    while let Some(id) = ready.pop_front() {
        let witnesses = blocking::summarize(id, &functions[&id], &blocks, links);
        if !witnesses.is_empty() {
            steps += witnesses
                .iter()
                .map(blocking::Witness::steps)
                .sum::<usize>();
            if steps > MAX_SUMMARY_STEPS {
                return Default::default();
            }
            blocks.insert(id, witnesses);
        }
        let effects = reads::summarize(id, functions, links, &reads);
        if !effects.is_empty() {
            steps += effects.iter().map(|e| e.path.len()).sum::<usize>();
            if steps > MAX_SUMMARY_STEPS {
                return Default::default();
            }
            reads.insert(id, effects);
        }
        let state = summarize(id, &functions[&id], &states, links);
        if let State::Known(effects) = &state {
            steps += effects
                .iter()
                .map(|effect| effect.path.len())
                .sum::<usize>();
            // Discard the partial result on budget exhaustion. The choice of
            // which graph node is visited last must not affect output.
            if steps > MAX_SUMMARY_STEPS {
                return Default::default();
            }
        }
        states.insert(id, state);
        for &caller in incoming.get(&id).into_iter().flatten() {
            let count = waiting.get_mut(&caller).unwrap();
            *count -= 1;
            if *count == 0 {
                ready.push_back(caller)
            }
        }
    }
    Summaries {
        local: states,
        reads,
        blocks,
    }
}

fn repeatable(
    f: &Function<'_>,
    id: NodeIndex,
    region: u16,
    links: &Links,
    states: &HashMap<NodeIndex, State>,
) -> bool {
    let Some(outer) = f.facts.loops.get(usize::from(region)) else {
        return false;
    };
    f.facts.operations.iter().enumerate().all(|(i, op)| {
        if !matches!(
            op.kind,
            OperationKind::Call
                | OperationKind::Callback
                | OperationKind::Io
                | OperationKind::Blocking
        ) || !f.facts.loop_nest(op).any(|r| std::ptr::eq(r, outer))
        {
            return true;
        }
        f.project
            .calls
            .iter()
            .any(|site| usize::from(site.op) == i && site.stable.is_some())
            && links
                .get(&(id, i as u16))
                .is_some_and(|target| matches!(states.get(&target.target), Some(State::Known(_))))
    })
}

pub(super) fn analyze(
    scan: &ProjectScan<'_>,
    functions: &Functions<'_>,
    links: &Links,
) -> Vec<Diag> {
    let Summaries {
        local: states,
        reads,
        blocks,
    } = propagate(scan, functions, links);
    let mut roots = functions.iter().collect::<Vec<_>>();
    roots.sort_unstable_by_key(|(_, f)| (f.path, f.facts.span.start));
    let mut results = Vec::new();
    let mut byte_budget = MAX_REPORT_BYTES;
    let mut emit = |diag: Diag| {
        let Some(remaining) = rmp_serde::to_vec_named(&diag)
            .ok()
            .and_then(|bytes| byte_budget.checked_sub(bytes.len()))
        else {
            return false;
        };
        byte_budget = remaining;
        results.push(diag);
        results.len() < MAX_RESULTS
    };
    for (&id, f) in roots {
        let mut checked = HashMap::new();
        let mut seen = HashSet::new();
        for site in &f.project.calls {
            let op = &f.facts.operations[usize::from(site.op)];
            let Some(&link) = links.get(&(id, site.op)) else {
                continue;
            };
            if f.project.async_body && site.synchronous.is_some() {
                let mut reported = Vec::new();
                for witness in blocks.get(&link.target).into_iter().flatten() {
                    if !reported.contains(&witness.kind.id())
                        && let Some(d) = witness.diagnostic(id, site, functions, link.offset)
                    {
                        reported.push(witness.kind.id());
                        if !emit(d) {
                            return results;
                        }
                    }
                }
            }
            let Some(region) = op.repeated_by else {
                continue;
            };
            for (read, count) in reads::grouped(id, site, link, functions, &reads) {
                if let Some(d) = report::read(functions, site, &read, count)
                    && !emit(d)
                {
                    return results;
                }
            }
            if site.stable.is_none() {
                continue;
            }
            let Some(State::Known(effects)) = states.get(&link.target) else {
                continue;
            };
            if !*checked
                .entry(region)
                .or_insert_with(|| repeatable(f, id, region, links, &states))
            {
                continue;
            }
            for effect in effects {
                let Some(effect) = effect.rebind(f, site, link, id) else {
                    continue;
                };
                // Group duplicate paths to the same operation on the same
                // input in one driving loop. Report one real path, in source
                // order, with a per-site bound. Distinct inputs stay separate.
                let key = (region, effect.path[0], effect.units);
                if !seen.insert(key) {
                    continue;
                }
                if let Some(diag) = report::finding(functions, site, &effect)
                    && !emit(diag)
                {
                    return results;
                }
            }
        }
    }
    results
}
