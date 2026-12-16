use crate::commands::scan::Diag;
use crate::database::index::{Indexer, finding_history::HistoryCell};
use crate::patterns::FindingCategory;
use crate::server::app::{AppState, CachedFindings};
use crate::server::error::{ApiError, ApiResult};
use crate::server::jobs::JobStatus;
use crate::server::models::{
    FilterValues, FindingScope, FindingSummary, FindingView, collect_filter_values,
    dynamic_status_label, finding_from_diag, finding_from_diag_with_detail, overlay_triage_states,
    summarize_findings,
};
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::Arc;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/findings", get(list_findings))
        .route("/findings/summary", get(findings_summary))
        .route("/findings/filters", get(findings_filters))
        .route("/findings/{index}", get(get_finding))
        .route(
            "/targets/{target_id}/scans/{scan_id}/findings/{index}",
            get(get_scoped_finding),
        )
        .route(
            "/targets/{target_id}/scans/{scan_id}/findings/{index}/history",
            get(get_finding_history),
        )
}

pub(super) struct LoadedFindings {
    pub scope: Option<FindingScope>,
    pub started_at: Option<String>,
    pub findings: Arc<Vec<Diag>>,
}

/// Resolve the snapshot and its identity together, retaining the same project
/// root even if another tab changes the active project during this request.
pub(super) fn load_latest_for_root(
    state: &AppState,
    scan_root: &std::path::Path,
) -> LoadedFindings {
    let memory = state.job_manager.list_jobs().into_iter().find(|job| {
        job.status == JobStatus::Completed && job.scan_root == scan_root && job.findings.is_some()
    });
    let started_at = memory
        .as_ref()
        .and_then(|job| job.started_at)
        .map(crate::utils::time::rfc3339);
    // Another process may have persisted a newer run. The timestamp condition
    // avoids reading the (potentially large) JSON for the in-memory scan.
    if let Some(pool) = state.db_pool_for(scan_root)
        && let Ok(idx) = Indexer::from_pool("_scans", &pool)
        && let Ok(Some((id, started_at, json))) =
            idx.latest_scan_findings(scan_root, started_at.as_deref())
        && let Ok(findings) = serde_json::from_str(&json)
    {
        return LoadedFindings {
            scope: Some(FindingScope::new(scan_root, &id)),
            started_at,
            findings: Arc::new(findings),
        };
    }
    if let Some(job) = memory
        && let Some(findings) = job.findings
    {
        return LoadedFindings {
            scope: Some(FindingScope::new(scan_root, &job.id)),
            started_at,
            findings,
        };
    }
    LoadedFindings {
        scope: None,
        started_at: None,
        findings: Arc::new(Vec::new()),
    }
}

/// Build (or fetch from cache) the per-scan derived views.
///
/// Returns clones of `Arc`s so callers can drop the lock immediately and work
/// without contention. Triage state is *not* baked into the cached views, it
/// changes on a different cadence and is overlaid per request.
fn cached_for_latest(state: &AppState, root: &std::path::Path) -> CachedFindings {
    let loaded = load_latest_for_root(state, root);

    // Fast path: cache hit for the same job id.
    if let Some(cached) = state.findings_cache.read().as_ref() {
        if cached.scope == loaded.scope {
            return cached.clone();
        }
    }

    // Slow path: rebuild. Guard against concurrent rebuilds of the same key ,
    // a second writer that finds the cache already populated for our key
    // simply returns it.
    let mut guard = state.findings_cache.write();
    if let Some(existing) = guard.as_ref() {
        if existing.scope == loaded.scope {
            return existing.clone();
        }
    }

    let views: Vec<FindingView> = loaded
        .findings
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let mut view = finding_from_diag(i, d);
            view.scope = loaded.scope.clone();
            view
        })
        .collect();
    let summary = summarize_findings(&loaded.findings);
    let (ordinary, performance) = crate::server::models::split_snapshot(&loaded.findings);
    let mut performance_filters = collect_filter_values(performance);
    performance_filters.verification_statuses.clear();

    let entry = CachedFindings {
        scope: loaded.scope,
        views: Arc::new(views),
        summary: Arc::new(summary),
        filters: Arc::new(collect_filter_values(ordinary)),
        performance_filters: Arc::new(performance_filters),
    };
    *guard = Some(entry.clone());
    entry
}

/// Load triage states and suppression rules from DB, apply to views.
///
/// Triage state is overlaid onto a freshly-cloned `Vec` rather than mutating
/// the cached views so concurrent readers see consistent data and the cache
/// stays valid across triage edits.
pub(super) fn apply_triage_overlay(
    state: &AppState,
    root: &std::path::Path,
    views: &mut [FindingView],
) {
    if let Some(pool) = state.db_pool_for(root) {
        if let Ok(idx) = Indexer::from_pool("_triage", &pool) {
            let triage_map = idx.get_all_triage_states().unwrap_or_default();
            let rules = idx.get_suppression_rules().unwrap_or_default();
            overlay_triage_states(views, &triage_map, &rules);
            let notes = idx.get_triage_notes().unwrap_or_default();
            if notes.is_empty() {
                return;
            }
            for view in views {
                let keys = crate::server::models::TriageKeys::for_view(view);
                if let Some(note) = keys.standalone_note(&triage_map, &rules, &notes) {
                    view.triage_note.clone_from(note);
                }
            }
        }
    }
}

/// Performance gets its own queue. A normal listing (including severity
/// and verification filters) must agree with the main findings count.
pub(super) fn matches_category(category: FindingCategory, filter: Option<&str>) -> bool {
    match filter {
        Some(value) => category.to_string().eq_ignore_ascii_case(value),
        None => category != FindingCategory::Performance,
    }
}

#[derive(Debug, Deserialize, Default)]
struct FindingsQuery {
    severity: Option<String>,
    category: Option<String>,
    advisory_domain: Option<String>,
    rule_id: Option<String>,
    path: Option<String>,
    search: Option<String>,
    language: Option<String>,
    confidence: Option<String>,
    status: Option<String>,
    verification: Option<String>,
    sort_by: Option<String>,
    sort_dir: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

pub(super) fn matches_advisory_labels(labels: &[(String, String)], needle: &str) -> bool {
    labels.iter().any(|(name, value)| {
        name.to_ascii_lowercase().contains(needle) || value.to_ascii_lowercase().contains(needle)
    })
}

async fn list_findings(
    State(state): State<AppState>,
    Query(query): Query<FindingsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let root = state.active_scan_root();
    let cached = cached_for_latest(&state, &root);
    let mut views: Vec<FindingView> = cached
        .views
        .iter()
        .filter(|f| matches_category(f.category, query.category.as_deref()))
        .filter(|f| {
            query
                .advisory_domain
                .as_deref()
                .is_none_or(|domain| f.advisory_domain == Some(domain))
        })
        .cloned()
        .collect();
    apply_triage_overlay(&state, &root, &mut views);

    if let Some(ref sev) = query.severity {
        let sev_upper = sev.to_ascii_uppercase();
        views.retain(|f| f.severity.as_db_str() == sev_upper);
    }
    if let Some(ref rule) = query.rule_id {
        views.retain(|f| f.rule_id == *rule);
    }
    if let Some(ref path_prefix) = query.path {
        views.retain(|f| f.path.starts_with(path_prefix.as_str()));
    }
    if let Some(ref lang) = query.language {
        let lang_lower = lang.to_ascii_lowercase();
        views.retain(|f| {
            f.language
                .as_ref()
                .is_some_and(|l| l.to_ascii_lowercase() == lang_lower)
        });
    }
    if let Some(ref conf) = query.confidence {
        let conf_lower = conf.to_ascii_lowercase();
        views.retain(|f| {
            f.confidence
                .as_ref()
                .is_some_and(|c| format!("{c:?}").to_ascii_lowercase() == conf_lower)
        });
    }
    if let Some(ref status) = query.status {
        let status_lower = status.to_ascii_lowercase();
        views.retain(|f| f.status.to_ascii_lowercase() == status_lower);
    }
    if let Some(ref verification) = query.verification {
        let verification_lower = verification.to_ascii_lowercase();
        views.retain(|f| {
            if f.category == FindingCategory::Performance {
                return false;
            }
            let status = f
                .dynamic_verdict
                .as_ref()
                .map(|verdict| dynamic_status_label(verdict.status))
                .unwrap_or("Unverified");
            status.to_ascii_lowercase() == verification_lower
        });
    }
    if let Some(ref search) = query.search {
        let needle = search.to_ascii_lowercase();
        views.retain(|f| {
            f.path.to_ascii_lowercase().contains(&needle)
                || f.rule_id.to_ascii_lowercase().contains(&needle)
                || (f.advisory_domain.is_some() && matches_advisory_labels(&f.labels, &needle))
                || f.message
                    .as_ref()
                    .is_some_and(|m| m.to_ascii_lowercase().contains(&needle))
        });
    }

    match query.sort_by.as_deref() {
        Some("severity") => views.sort_by_key(|a| a.severity),
        Some("path") | Some("file") => views.sort_by(|a, b| a.path.cmp(&b.path)),
        Some("rule_id") => views.sort_by(|a, b| a.rule_id.cmp(&b.rule_id)),
        Some("score") => views.sort_by(|a, b| {
            b.rank_score
                .unwrap_or(0.0)
                .partial_cmp(&a.rank_score.unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        }),
        Some("confidence") => views.sort_by(|a, b| {
            let ca = a.confidence.map(|c| c as u8).unwrap_or(0);
            let cb = b.confidence.map(|c| c as u8).unwrap_or(0);
            ca.cmp(&cb)
        }),
        Some("line") => views.sort_by_key(|a| a.line),
        Some("language") => views.sort_by(|a, b| {
            a.language
                .as_deref()
                .unwrap_or("")
                .cmp(b.language.as_deref().unwrap_or(""))
        }),
        Some("status") => views.sort_by(|a, b| a.status.cmp(&b.status)),
        Some("category") => views.sort_by_key(|a| a.category.to_string()),
        _ => {}
    }
    if query.sort_dir.as_deref() == Some("desc") {
        views.reverse();
    }

    let total = views.len();
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 10000);
    let start = (page - 1).saturating_mul(per_page);
    let page_views: Vec<_> = views.into_iter().skip(start).take(per_page).collect();

    Ok(Json(serde_json::json!({
        "findings": page_views,
        "scan_root": root,
        "finding_count": cached.summary.total,
        "performance_count": cached.summary.performance_count,
        "total": total,
        "page": page,
        "per_page": per_page,
    })))
}

async fn findings_summary(State(state): State<AppState>) -> Json<FindingSummary> {
    Json((*cached_for_latest(&state, &state.active_scan_root()).summary).clone())
}

async fn findings_filters(
    State(state): State<AppState>,
    Query(query): Query<FindingsQuery>,
) -> Json<FilterValues> {
    let cached = cached_for_latest(&state, &state.active_scan_root());
    if matches_category(FindingCategory::Performance, query.category.as_deref()) {
        Json((*cached.performance_filters).clone())
    } else {
        Json((*cached.filters).clone())
    }
}

async fn get_finding(
    State(state): State<AppState>,
    Path(index): Path<usize>,
) -> ApiResult<Json<FindingView>> {
    let root = state.active_scan_root();
    let snapshot = load_latest_for_root(&state, &root);
    finding_detail(
        &state,
        &root,
        snapshot.scope,
        snapshot.started_at,
        &snapshot.findings,
        index,
    )
}

async fn get_scoped_finding(
    State(state): State<AppState>,
    Path((target_id, scan_id, index)): Path<(String, String, usize)>,
) -> ApiResult<Json<FindingView>> {
    let root = super::targets::resolve_target_root(&state, Some(&target_id))?;
    let (scan, findings) = super::scans::load_scan_snapshot(&state, &root, &scan_id)?;
    finding_detail(
        &state,
        &root,
        Some(FindingScope { target_id, scan_id }),
        scan.started_at,
        &findings,
        index,
    )
}

async fn get_finding_history(
    State(state): State<AppState>,
    Path((target_id, scan_id, index)): Path<(String, String, usize)>,
) -> ApiResult<Json<Vec<HistoryCell>>> {
    let root = super::targets::resolve_target_root(&state, Some(&target_id))?;
    tokio::task::spawn_blocking(move || {
        let pool = state
            .db_pool_for(&root)
            .ok_or_else(|| ApiError::service_unavailable("scan history unavailable"))?;
        let idx =
            Indexer::from_pool("_scans", &pool).map_err(|e| ApiError::internal(e.to_string()))?;
        let job = state
            .job_manager
            .get_job(&scan_id)
            .filter(|job| job.scan_root == root && job.status == JobStatus::Completed);
        let live = job.as_ref().and_then(|job| {
            job.findings.as_ref().map(|diags| {
                (
                    job.started_at.map(crate::utils::time::rfc3339),
                    diags.as_slice(),
                )
            })
        });
        idx.finding_history(&root, &scan_id, index, live)
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map(Json)
            .ok_or_else(|| ApiError::not_found("finding not found in completed scans"))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
}

fn finding_detail(
    state: &AppState,
    root: &std::path::Path,
    scope: Option<FindingScope>,
    started_at: Option<String>,
    findings: &[Diag],
    index: usize,
) -> ApiResult<Json<FindingView>> {
    let diag = findings
        .get(index)
        .ok_or_else(|| ApiError::not_found(format!("finding {index} not found")))?;
    let mut view = finding_from_diag_with_detail(index, diag, root, findings);
    if diag.id.starts_with("perf.")
        && !diag.finding_id.is_empty()
        && let Some(scope) = &scope
        && let Some(profiles) = scan_profiles(state, root, &scope.scan_id)
    {
        for profile in profiles.iter().filter(|p| p.status == "ready") {
            let Some(workload) = &profile.workload else {
                continue;
            };
            for h in &profile.hotspots {
                if h.sites.iter().any(|site| {
                    site.index == index
                        && site.finding_id == diag.finding_id
                        && site.rule_id == diag.id
                }) {
                    view.cpu_measurements
                        .push(crate::server::models::FunctionMeasurement {
                            workload: workload.clone(),
                            manifest: profile.manifest.clone(),
                            function: h.function.clone(),
                            path: h.path.clone(),
                            line: h.line,
                            col: h.col,
                            rank: h.rank,
                            exclusive_ns: h.exclusive_ns,
                            inclusive_ns: h.inclusive_ns,
                            exclusive_percent: h.exclusive_percent,
                            inclusive_percent: h.inclusive_percent,
                        });
                }
            }
        }
    }
    view.scope = scope;
    view.scan_started_at = started_at;
    apply_triage_overlay(state, root, std::slice::from_mut(&mut view));
    Ok(Json(view))
}

fn scan_profiles(
    state: &AppState,
    root: &std::path::Path,
    id: &str,
) -> Option<Arc<Vec<crate::performance::CpuProfile>>> {
    if let Some(job) = state.job_manager.get_job(id) {
        return (job.scan_root == root && job.status == JobStatus::Completed)
            .then_some(job.cpu_profiles);
    }
    let pool = state.db_pool_for(root)?;
    let idx = Indexer::from_pool("_scans", &pool).ok()?;
    let json = idx.cpu_profiles_for_scan(root, id).ok()??;
    serde_json::from_str(&json).ok().map(Arc::new)
}

/// Public alias for callers (overview, explorer, triage) that just want
/// the raw diag list. Kept as `load_latest_findings` for source-compat.
pub fn load_latest_findings(state: &AppState) -> Arc<Vec<Diag>> {
    load_latest_for_root(state, &state.active_scan_root()).findings
}
