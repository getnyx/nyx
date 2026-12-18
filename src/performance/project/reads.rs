//! Executed reads can be forwarded through an impure wrapper. They must
//! never be used as proof that a wrapper is pure or safe to hoist.
use super::{
    propagation::{MAX_EFFECTS, MAX_TRACE, Step},
    resolution::{Link, Links},
    *,
};

pub(super) type Reads = HashMap<NodeIndex, Vec<Read>>;

pub(super) struct Read {
    pub kind: io::Kind,
    input: io::Input,
    pub conditional: bool,
    pub independent: bool,
    pub path: Vec<Step>,
}

pub(super) fn summarize(
    id: NodeIndex,
    functions: &Functions<'_>,
    links: &Links,
    states: &Reads,
) -> Vec<Read> {
    let f = &functions[&id];
    let mut out = Vec::new();
    for s in &f.project.reads {
        let op = &f.facts.operations[usize::from(s.op)];
        if op.enclosing_loop.is_none() && s.input.params != 0 {
            if out.len() == MAX_EFFECTS {
                return vec![];
            }
            out.push(Read {
                kind: s.kind,
                independent: s.independent,
                input: s.input,
                conditional: op.conditional,
                path: vec![Step { id, op: s.op }],
            });
        }
    }
    for site in &f.project.calls {
        if f.facts.operations[usize::from(site.op)]
            .enclosing_loop
            .is_some()
        {
            continue;
        }
        let Some(&link) = links.get(&(id, site.op)) else {
            continue;
        };
        for read in rebind(id, site, link, functions, states) {
            if out.len() == MAX_EFFECTS {
                return vec![];
            }
            out.push(read)
        }
    }
    out
}

/// One wrapper can invoke the same read several times. Keep a single
/// real trace and count just the paths reached from this driver call.
pub(super) fn grouped(
    id: NodeIndex,
    site: &Call,
    link: Link,
    functions: &Functions<'_>,
    states: &Reads,
) -> Vec<(Read, u64)> {
    let mut groups: Vec<(Read, u64)> = Vec::new();
    for read in rebind(id, site, link, functions, states) {
        if let Some((sample, count)) = groups.iter_mut().find(|(r, _)| r.path[0] == read.path[0]) {
            *count += 1;
            sample.conditional |= read.conditional;
            sample.independent = false;
        } else {
            groups.push((read, 1))
        }
    }
    groups
}

fn rebind<'a>(
    id: NodeIndex,
    site: &'a Call,
    link: Link,
    functions: &'a Functions<'_>,
    states: &'a Reads,
) -> impl Iterator<Item = Read> + 'a {
    let op = &functions[&id].facts.operations[usize::from(site.op)];
    // A normal JavaScript function can return the Promise of its read.
    // Require evidence of consumption at the use site in either case.
    let consumed = functions[&link.target].project.async_body
        || super::super::ecma::supports(&functions[&id].summary.lang);
    states
        .get(&link.target)
        .into_iter()
        .flatten()
        .filter_map(move |read| {
            let args = site.io.as_ref()?;
            if args.awaited != consumed || read.path.len() >= MAX_TRACE {
                return None;
            }
            let input = args.map(read.input.params, link.offset);
            let relevant = match op.repeated_by {
                Some(region) => input.depends_on(region),
                None => input.params != 0,
            };
            let independent = read.independent && args.independent;
            if !relevant || read.kind.file_read() && !independent {
                return None;
            }
            let mut path = read.path.clone();
            path.push(Step { id, op: site.op });
            Some(Read {
                kind: read.kind,
                independent,
                input,
                conditional: read.conditional || op.conditional,
                path,
            })
        })
}
