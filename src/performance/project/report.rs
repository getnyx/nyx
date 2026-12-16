use super::propagation::{Effect, Step};
use super::*;

pub(super) fn finding(functions: &Functions<'_>, site: &Call, effect: &Effect) -> Option<Diag> {
    render(
        functions,
        site,
        &effect.path,
        effect.units,
        effect.conditional,
        &effect.export,
        |report| report.render_export(effect.export),
    )
}

pub(super) fn read(
    functions: &Functions<'_>,
    site: &Call,
    read: &reads::Read,
    count: u64,
) -> Option<Diag> {
    let leaf = read.path.first()?;
    let source = &functions[&read.path.last()?.id].summary.file_path;
    render(
        functions,
        site,
        &read.path,
        Bound::Fixed(count),
        read.conditional,
        &(read.kind, leaf.op),
        |report| Some(report.render_read(Path::new(source), read.kind, read.independent)),
    )
}

fn render(
    functions: &Functions<'_>,
    site: &Call,
    path: &[Step],
    units: Bound,
    conditional: bool,
    identity: &impl Serialize,
    produce: impl FnOnce(local::Report<'_>) -> Option<Diag>,
) -> Option<Diag> {
    let caller = &functions[&path.last()?.id];
    let op = &caller.facts.operations[usize::from(site.op)];
    let region = caller.facts.loops.get(usize::from(op.repeated_by?))?;
    let trace = frames(functions, path);
    let d = produce(local::Report {
        summary: caller.summary,
        region,
        site: op.span,
        units,
        conditional,
        trace,
    })?;
    identify(functions, site, path, units, identity, d)
}

pub(super) fn frames(functions: &Functions<'_>, path: &[Step]) -> Vec<PerformanceFrame> {
    path.iter()
        .rev()
        .map(|step| {
            let f = &functions[&step.id];
            let op = &f.facts.operations[usize::from(step.op)];
            PerformanceFrame {
                function: local::display_name(f.summary),
                path: f.path.replace(std::path::MAIN_SEPARATOR, "/"),
                span: op.span,
                ordinal: op.ordinal,
            }
        })
        .collect()
}

pub(super) fn identify(
    functions: &Functions<'_>,
    site: &Call,
    path: &[Step],
    units: Bound,
    identity: &impl Serialize,
    mut d: Diag,
) -> Option<Diag> {
    let caller = &functions[&path.last()?.id];
    let op = &caller.facts.operations[usize::from(site.op)];
    // A decision belongs to this caller and operation. Helper line shifts or
    // a new unrelated function in either file must not change that identity.
    let mut hash = blake3::Hasher::new();
    for part in [
        d.id.as_str(),
        caller.summary.container.as_str(),
        caller.summary.name.as_str(),
    ] {
        hash.update(part.as_bytes());
        hash.update(&[0]);
    }
    hash.update(&(caller.summary.param_count as u64).to_le_bytes());
    if caller.sibling != 0 {
        hash.update(b"sibling");
        hash.update(&caller.sibling.to_le_bytes());
    }
    hash.update(
        &op.span
            .line
            .saturating_sub(caller.facts.span.line)
            .to_le_bytes(),
    );
    hash.update(&op.span.col.to_le_bytes());
    hash.update(&site.site_hash.to_le_bytes());
    // One invocation can reach the same scan on two different inputs,
    // or two different helpers with identical operation ordinals.
    let leaf = &functions[&path.first()?.id];
    hash.update(
        &signature(&(
            leaf.path.replace(std::path::MAIN_SEPARATOR, "/"),
            &leaf.summary.container,
            &leaf.summary.name,
            identity,
            units,
        ))
        .ok()?,
    );
    d.finding_id = format!("perf-{}", &hash.finalize().to_hex()[..32]);
    Some(d)
}

/// A direct Rust clone advisory is already anchored on the method. Attach
/// the first driving loop to it, preserving the original rule, suppression
/// site and triage identity. Other independent driving loops remain visible.
pub(super) fn merge_clones(
    functions: &Functions<'_>,
    existing: &mut [Diag],
    findings: &mut Vec<Diag>,
) {
    if findings.is_empty() {
        return;
    }
    let local: HashMap<_, _> = existing
        .iter()
        .enumerate()
        .filter(|(_, d)| d.id == "perf.rust.redundant_buffer_clone")
        .map(|(i, d)| ((d.path.as_str(), d.line, d.col), i))
        .collect();
    if local.is_empty() {
        return;
    }
    let mut sites: HashMap<&Path, HashMap<u32, usize>> = HashMap::new();
    for f in functions.values() {
        for &(op, line, col) in &f.project.clone_sites {
            let Some(&i) = local.get(&(f.summary.file_path.as_str(), line as usize, col as usize))
            else {
                continue;
            };
            let Some(op) = f.facts.operations.get(usize::from(op)) else {
                continue;
            };
            sites
                .entry(Path::new(f.path))
                .or_default()
                .insert(op.span.start, i);
        }
    }
    findings.retain_mut(|d| {
        if d.id != "perf.rust.repeated_allocation" {
            return true;
        }
        let Some(evidence) = d.evidence.as_mut() else {
            return true;
        };
        let Some(work) = evidence.performance.as_ref() else {
            return true;
        };
        let (Some(caller), Some(leaf)) = (work.trace.first(), work.trace.last()) else {
            return true;
        };
        let Some(i) = sites
            .get_mut(Path::new(&leaf.path))
            .and_then(|map| map.remove(&leaf.span.start))
        else {
            return true;
        };
        let original = &mut existing[i];
        let message = original.message.get_or_insert_with(String::new);
        message.push_str(&format!(
            " The loop in `{}` ({}:{}) can repeat this copy.",
            caller.function, caller.path, work.loop_span.line
        ));
        if let Some(bound) = &work.work_bound {
            message.push_str(&format!(" Up to {bound} elements copied."));
        }
        original
            .evidence
            .get_or_insert_with(Default::default)
            .performance = evidence.performance.take();
        false
    });
}
