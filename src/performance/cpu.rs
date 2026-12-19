//! CPU sampling is a separate scan result. Neither sample counts nor rank
//! enter diagnostic identity, severity, verification, triage or health.
mod aggregate;
mod manifest;
mod output;
mod samples;
mod symbols;

use crate::{
    commands::scan::Diag,
    utils::config::{AnalysisMode, Config, PerformanceMode},
};
pub(crate) use manifest::{capture_manifest, collect_profiles};
pub(crate) use output::render_cpu;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
pub(crate) use symbols::exclude_dynamic_methods;

pub(crate) fn cpu_enabled(cfg: &Config) -> bool {
    cfg.advisory.performance == PerformanceMode::Full && cfg.scanner.mode != AnalysisMode::Ast
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CpuProfile {
    pub manifest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_id: Option<String>,
    pub total_ns: u64,
    pub samples: usize,
    pub runs: usize,
    pub unmatched_frames: usize,
    pub ambiguous_frames: usize,
    pub unattributed_ns: u64,
    pub omitted_hotspots: usize,
    pub hotspots: Vec<Hotspot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Comparison {
    pub before_ns: u64,
    pub after_ns: u64,
    pub before_runs: usize,
    pub after_runs: usize,
    pub change_percent: f64,
    pub uncertainty: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hotspot {
    pub rank: usize,
    pub path: String,
    pub function: String,
    pub line: u32,
    pub col: u32,
    pub exclusive_ns: u64,
    pub inclusive_ns: u64,
    pub exclusive_percent: f64,
    pub inclusive_percent: f64,
    pub call_paths: Vec<CallPath>,
    pub finding_ids: Vec<String>,
    /// Scan-local coordinates disambiguate portable IDs shared by identical files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<CpuSite>,
    pub rule_ids: Vec<String>,
    // Temporary keys for the final, filtered output. Never serialized.
    #[serde(skip)]
    links: SiteKeys,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallPath {
    pub locations: Vec<Location>,
    pub inclusive_ns: u64,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Location {
    pub path: String,
    pub function: String,
    pub line: u32,
    pub col: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CpuSite {
    pub index: usize,
    pub finding_id: String,
    pub rule_id: String,
    pub path: String,
    pub line: usize,
    pub col: usize,
}

// A site ID is intentionally portable across checkouts. Include its owning
// file when resolving so an identical site elsewhere cannot revive a hidden one.
type SiteKeys = std::sync::Arc<[blake3::Hash]>;

fn site_key(d: &Diag) -> blake3::Hash {
    let mut hash = blake3::Hasher::new();
    hash.update(d.path.as_bytes());
    hash.update(&[0]);
    hash.update(d.finding_id.as_bytes());
    hash.finalize()
}

pub(crate) fn link_cpu(profiles: &mut [CpuProfile], diags: &[Diag], root: &std::path::Path) {
    if profiles.is_empty() {
        return;
    }
    let mut visible = HashMap::new();
    for (index, diag) in diags
        .iter()
        .enumerate()
        .filter(|(_, d)| d.id.starts_with("perf.") && !d.finding_id.is_empty())
    {
        visible
            .entry(site_key(diag))
            .and_modify(|slot| *slot = None)
            .or_insert(Some((index, diag)));
    }
    for h in profiles.iter_mut().flat_map(|p| &mut p.hotspots) {
        for key in std::mem::take(&mut h.links).iter() {
            if h.sites.len() >= 64 {
                break;
            }
            if let Some(&Some((index, diag))) = visible.get(key)
                && let Some(path) = symbols::relative(root, &diag.path)
                && safe_text(&path, 1024)
                && !path.split('/').any(|part| part == "..")
            {
                h.sites.push(CpuSite {
                    index,
                    finding_id: diag.finding_id.clone(),
                    rule_id: diag.id.clone(),
                    path,
                    line: diag.line,
                    col: diag.col,
                });
                h.rule_ids.push(diag.id.clone());
                h.finding_ids.push(diag.finding_id.clone());
            }
        }
        h.sites.sort_unstable_by_key(|site| site.index);
        h.finding_ids.sort_unstable();
        h.finding_ids.dedup();
        h.rule_ids.sort_unstable();
        h.rule_ids.dedup();
    }
}

fn percent(n: u64, d: u64) -> f64 {
    ((n as f64 / d as f64) * 1_000_000.0).round() / 10_000.0
}

// Never echo arbitrary file contents, frame names or raw stack data from a capture.
fn safe_text(s: &str, limit: usize) -> bool {
    !s.is_empty()
        && s.len() <= limit
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
