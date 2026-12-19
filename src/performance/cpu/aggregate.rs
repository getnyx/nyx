//! Time is charged to the actual leaf, even if the last symbol we can
//! resolve is its parent. A recursive activation contributes inclusive time
//! once per sample. Keep a bounded histogram of calling contexts by ID.
use super::{
    samples::Samples,
    symbols::{Match, Symbols},
    *,
};
use std::{cmp::Reverse, collections::HashSet, path::Path};

const MAX_PATHS: usize = 131_072;
const MAX_HOTSPOTS: usize = 64;
const MAX_PATH_DEPTH: usize = 6;
const MAX_SAFE_NS: u64 = (1 << 53) - 1;

#[derive(Default)]
struct Time {
    own: u64,
    inclusive: u64,
}

#[derive(Default)]
pub(super) struct Totals {
    time: HashMap<usize, Time>,
    paths: HashMap<(Vec<usize>, bool), u64>,
    budget: Budget,
    unattributed_ns: u64,
    unmatched: usize,
    ambiguous: usize,
}

#[derive(Default)]
pub(super) struct Budget {
    total_ns: u64,
    samples: usize,
    indices: usize,
}
impl Budget {
    pub(super) fn charge(&mut self, run: &Samples) -> Result<u64, &'static str> {
        // The parser has already checked the per-run sum for overflow.
        let ns = run.weights_ns.iter().sum::<u64>();
        self.total_ns = self
            .total_ns
            .checked_add(ns)
            .filter(|&v| v <= MAX_SAFE_NS)
            .ok_or("CPU time exceeds the portable integer range")?;
        self.samples += run.stacks.len();
        self.indices += run.stacks.iter().map(Vec::len).sum::<usize>();
        if self.samples > 500_000 || self.indices > 4_000_000 {
            return Err("CPU capture exceeds the aggregation limit");
        }
        Ok(ns)
    }
}

impl Totals {
    pub(super) fn add(
        &mut self,
        root: &Path,
        symbols: &Symbols,
        run: Samples,
    ) -> Result<u64, &'static str> {
        let ns = self.budget.charge(&run)?;
        let mut used = vec![false; run.frames.len()];
        for &i in run.stacks.iter().flatten() {
            used[i] = true
        }
        let resolved: Vec<_> = run
            .frames
            .iter()
            .zip(used)
            .map(|(frame, used)| {
                if !used {
                    return None;
                }
                match symbols.resolve(root, frame) {
                    Match::Unique(id) => Some(id),
                    Match::Missing => {
                        self.unmatched += 1;
                        None
                    }
                    Match::Ambiguous => {
                        self.ambiguous += 1;
                        None
                    }
                }
            })
            .collect();
        let mut seen = HashSet::new();
        for (stack, weight) in run.stacks.into_iter().zip(run.weights_ns) {
            if let Some(id) = stack.last().and_then(|&i| resolved[i]) {
                self.time.entry(id).or_default().own += weight;
            } else {
                self.unattributed_ns += weight;
            }
            seen.clear();
            for (depth, &frame) in stack.iter().enumerate().rev() {
                let Some(id) = resolved[frame] else { continue };
                if !seen.insert(id) {
                    continue;
                }
                self.time.entry(id).or_default().inclusive += weight;
                // Stop at an unresolved frame. Splicing across a gap would
                // invent a direct call between two known functions.
                let mut path = Vec::with_capacity(MAX_PATH_DEPTH);
                for &step in stack[..=depth].iter().rev().take(MAX_PATH_DEPTH) {
                    let Some(parent) = resolved[step] else { break };
                    path.push(parent);
                }
                let truncated = path.len() < depth + 1;
                *self.paths.entry((path, truncated)).or_default() += weight;
                if self.paths.len() > MAX_PATHS {
                    return Err("Too many distinct CPU call paths");
                }
            }
        }
        Ok(ns)
    }

    pub(super) fn finish(self, report: &mut CpuProfile, symbols: &Symbols) {
        report.total_ns = self.budget.total_ns;
        report.samples = self.budget.samples;
        report.unmatched_frames = self.unmatched;
        report.ambiguous_frames = self.ambiguous;
        report.unattributed_ns = self.unattributed_ns;
        let mut ranked: Vec<_> = self.time.into_iter().collect();
        ranked.sort_unstable_by_key(|&(id, ref time)| {
            let loc = symbols.location(id);
            (
                Reverse(time.own),
                Reverse(time.inclusive),
                &loc.path,
                loc.line,
                loc.col,
                &loc.function,
            )
        });
        report.omitted_hotspots = ranked.len().saturating_sub(MAX_HOTSPOTS);
        ranked.truncate(MAX_HOTSPOTS);
        let mut paths: HashMap<_, Vec<_>> = ranked.iter().map(|&(id, _)| (id, vec![])).collect();
        for ((path, truncated), ns) in self.paths {
            if let Some(list) = paths.get_mut(&path[0]) {
                list.push((path, truncated, ns));
            }
        }
        for (i, (id, time)) in ranked.into_iter().enumerate() {
            let loc = symbols.location(id);
            let mut list = paths.remove(&id).unwrap_or_default();
            list.sort_unstable_by(|(a, ta, na), (b, tb, nb)| {
                let key = |&id: &usize| {
                    let loc = symbols.location(id);
                    (&loc.path, loc.line, loc.col, &loc.function)
                };
                nb.cmp(na)
                    .then(ta.cmp(tb))
                    .then_with(|| a.iter().rev().map(key).cmp(b.iter().rev().map(key)))
            });
            let call_paths = list
                .into_iter()
                .take(3)
                .map(|(path, truncated, inclusive_ns)| CallPath {
                    locations: path
                        .into_iter()
                        .rev()
                        .map(|id| symbols.location(id).clone())
                        .collect(),
                    inclusive_ns,
                    truncated,
                })
                .collect();
            report.hotspots.push(Hotspot {
                rank: i + 1,
                path: loc.path.clone(),
                function: loc.function.clone(),
                line: loc.line,
                col: loc.col,
                exclusive_ns: time.own,
                inclusive_ns: time.inclusive,
                exclusive_percent: percent(time.own, self.budget.total_ns),
                inclusive_percent: percent(time.inclusive, self.budget.total_ns),
                call_paths,
                rule_ids: vec![],
                finding_ids: vec![],
                sites: vec![],
                links: symbols.links(id),
            });
        }
    }
}

fn mean(values: &[u64]) -> f64 {
    values.iter().map(|&v| u128::from(v)).sum::<u128>() as f64 / values.len() as f64
}

pub(super) fn compare(before: &[u64], after: &[u64]) -> Comparison {
    let (a, b) = (mean(before), mean(after));
    let uncertainty = if before.len() < 2 || after.len() < 2 {
        "At least one capture has only one run. Run-to-run variation is unknown.".to_owned()
    } else {
        format!(
            "Observed ranges span {} to {} before and {} to {} after.",
            super::output::time(*before.iter().min().unwrap()),
            super::output::time(*before.iter().max().unwrap()),
            super::output::time(*after.iter().min().unwrap()),
            super::output::time(*after.iter().max().unwrap())
        )
    };
    Comparison {
        before_ns: a.round() as u64,
        after_ns: b.round() as u64,
        before_runs: before.len(),
        after_runs: after.len(),
        change_percent: (((b - a) / a) * 1_000_000.0).round() / 10_000.0,
        uncertainty,
    }
}
