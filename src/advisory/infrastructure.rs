//! Infrastructure artifacts reuse their own content snapshots independently
//! of application summaries and cross-file dataflow.

use super::{ArtifactScanner, Diag, dockerfile, enabled_findings, github_workflow, kubernetes};
use crate::database::index::Indexer;
use crate::errors::NyxResult;
use crate::patterns::Severity;
use crate::utils::Config;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) const SAVED_REPORTS: &[(&str, ArtifactScanner)] = &[
    (".tfplan.json", super::terraform::scan),
    (".aws-utilization.json", super::cloud_utilization::scan),
    (".aws-transfer.json", super::cloud_transfer::scan),
];

pub(super) fn scanner(path: &Path, cfg: &Config) -> Option<ArtifactScanner> {
    if !cfg.advisory.infrastructure {
        return None;
    }
    if github_workflow::is_workflow(path) {
        return Some(github_workflow::scan);
    }
    let name = path.file_name()?.to_str()?;
    if Severity::Medium <= cfg.scanner.min_severity && super::is_dockerfile(name) {
        return Some(dockerfile::scan);
    }
    if Severity::Low > cfg.scanner.min_severity {
        return None;
    }
    if let Some(review) = super::saved_artifact_scanner(name, &cfg.advisory) {
        // Saved plan, workload and contract files keep their own analyzers.
        return SAVED_REPORTS
            .iter()
            .any(|(suffix, _)| name.ends_with(suffix))
            .then_some(review);
    }
    path.extension()
        .is_some_and(|ext| {
            ["yaml", "yml", "json"]
                .iter()
                .any(|kind| ext.eq_ignore_ascii_case(kind))
        })
        .then_some(kubernetes::scan)
}

#[derive(Deserialize, Serialize)]
struct CachedArtifact {
    hash: [u8; 32],
    findings: Vec<Diag>,
}

type ArtifactCache = BTreeMap<Vec<u8>, CachedArtifact>;

fn scan_files(paths: &[PathBuf], cfg: &Config, index: Option<&Indexer>) -> NyxResult<Vec<Diag>> {
    let key = env!("NYX_SOURCE_ID").as_bytes();
    let cache: ArtifactCache = index
        .map(|index| index.load_project_analysis("infrastructure-files", key))
        .transpose()?
        .flatten()
        .and_then(|payload| rmp_serde::from_slice(&payload).ok())
        .unwrap_or_default();
    let candidates: Vec<_> = paths
        .iter()
        .filter_map(|path| Some((path, scanner(path, cfg)?)))
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect();
    let inputs: Vec<_> = candidates
        .into_par_iter()
        .filter_map(|(path, review)| {
            let bytes = std::fs::read(path).ok()?;
            let key = path.as_os_str().as_encoded_bytes();
            let hash = *blake3::hash(&bytes).as_bytes();
            let updated = if cache.get(key).is_some_and(|cached| cached.hash == hash) {
                None
            } else {
                Some(CachedArtifact {
                    hash,
                    findings: review(path, &bytes),
                })
            };
            Some((key, updated))
        })
        .collect();
    let mut findings = Vec::new();
    let changed =
        inputs.len() != cache.len() || inputs.iter().any(|(_, updated)| updated.is_some());
    let mut cache = cache;
    let mut next = BTreeMap::new();
    for (key, updated) in inputs {
        let artifact = updated
            .or_else(|| cache.remove(key))
            .expect("cached artifact was validated");
        findings.extend(artifact.findings.iter().cloned());
        if changed && index.is_some() {
            next.insert(key.to_vec(), artifact);
        }
    }
    if changed && let Some(index) = index {
        index.store_project_analysis(
            "infrastructure-files",
            key,
            &rmp_serde::to_vec_named(&next)
                .map_err(|error| format!("could not serialize infrastructure findings: {error}"))?,
        )?;
    }
    Ok(enabled_findings(findings, cfg))
}

pub(crate) fn scan_project(
    root: &Path,
    paths: &[PathBuf],
    cfg: &Config,
    index: Option<&Indexer>,
) -> NyxResult<Vec<Diag>> {
    let mut findings = Vec::new();
    if cfg.advisory.infrastructure {
        findings = scan_files(paths, cfg, index)?;
        if Severity::Low <= cfg.scanner.min_severity {
            findings.extend(enabled_findings(
                super::scan_terraform_source(paths, index)?,
                cfg,
            ));
        }
        if Severity::Medium <= cfg.scanner.min_severity {
            // Build selections and dependency locks may change without an edit
            // to either the workflow or Dockerfile.
            dockerfile::apply_compose_builds(&mut findings, paths, cfg);
            github_workflow::apply_dependency_locks(&mut findings, paths);
        }
        crate::ast::apply_artifact_severity(&mut findings, cfg, Some(root));
    }
    if let Some(index) = index {
        index.replace_infrastructure_issues(&findings)?;
    }
    Ok(findings)
}
