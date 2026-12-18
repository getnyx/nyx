use crate::server::jobs::JobManager;
use crate::server::models::{FilterValues, FindingScope, FindingSummary, FindingView};
use crate::server::observability;
use crate::server::progress::TimingBreakdown;
use crate::server::routes;
use crate::server::security::LocalServerSecurity;
use crate::utils::config::Config;
use crate::utils::project::get_project_info;
use axum::Router;
use parking_lot::RwLock;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;

/// Events broadcast over SSE to connected clients.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", content = "data")]
pub enum ServerEvent {
    ScanStarted {
        job_id: String,
    },
    ScanCompleted {
        job_id: String,
    },
    ScanFailed {
        job_id: String,
        error: String,
    },
    ScanProgress {
        job_id: String,
        stage: String,
        files_discovered: u64,
        files_parsed: u64,
        files_analyzed: u64,
        files_skipped: u64,
        batches_total: u64,
        batches_completed: u64,
        dynamic_enabled: bool,
        dynamic_total: u64,
        dynamic_completed: u64,
        current_file: String,
        elapsed_ms: u64,
        timing: TimingBreakdown,
    },
    ConfigChanged,
}

/// Pre-computed views over the latest scan's findings.
///
/// Built once per completed scan and reused across `/findings`,
/// `/findings/summary`, `/findings/filters`, and `/overview` requests so we
/// don't re-walk the diag list (or re-deserialize from SQLite) on every hit.
/// The scope lets readers detect a stale entry without holding a write
/// lock on hot paths.
#[derive(Debug, Clone)]
pub struct CachedFindings {
    pub scope: Option<FindingScope>,
    pub views: Arc<Vec<FindingView>>,
    pub summary: Arc<FindingSummary>,
    pub filters: Arc<FilterValues>,
    pub performance_filters: Arc<FilterValues>,
}

/// Shared application state accessible to all route handlers.
#[derive(Clone)]
pub struct AppState {
    pub scan_root: Arc<RwLock<PathBuf>>,
    pub config_dir: PathBuf,
    pub database_dir: PathBuf,
    pub security: Arc<LocalServerSecurity>,
    pub config: Arc<RwLock<Config>>,
    pub job_manager: Arc<JobManager>,
    pub event_tx: broadcast::Sender<ServerEvent>,
    pub db_pools: Arc<RwLock<HashMap<PathBuf, Arc<Pool<SqliteConnectionManager>>>>>,
    pub findings_cache: Arc<RwLock<Option<CachedFindings>>>,
}

impl AppState {
    pub fn active_scan_root(&self) -> PathBuf {
        self.scan_root.read().clone()
    }

    pub fn set_active_scan_root(&self, scan_root: PathBuf) {
        *self.scan_root.write() = scan_root;
        *self.findings_cache.write() = None;
    }

    pub fn db_pool_for(
        &self,
        scan_root: &std::path::Path,
    ) -> Option<Arc<Pool<SqliteConnectionManager>>> {
        let canonical = scan_root
            .canonicalize()
            .unwrap_or_else(|_| scan_root.to_path_buf());
        if let Some(pool) = self.db_pools.read().get(&canonical).cloned() {
            return Some(pool);
        }

        let (_, db_path) = match get_project_info(&canonical, &self.database_dir) {
            Ok(info) => info,
            Err(e) => {
                tracing::warn!("Failed to resolve target DB path: {e}");
                return None;
            }
        };
        let pool = match crate::database::index::Indexer::init(&db_path) {
            Ok(pool) => pool,
            Err(e) => {
                tracing::warn!("Failed to initialize target DB {}: {e}", db_path.display());
                return None;
            }
        };

        self.db_pools.write().insert(canonical, Arc::clone(&pool));
        Some(pool)
    }

    pub fn active_db_pool(&self) -> Option<Arc<Pool<SqliteConnectionManager>>> {
        self.db_pool_for(&self.active_scan_root())
    }
}

/// 50 MiB cap on request bodies, generous for config uploads, tight
/// enough to prevent OOM from a rogue client.
const MAX_BODY_BYTES: usize = 50 * 1024 * 1024;

/// CSP allowing self-hosted scripts only; `'unsafe-inline'` on styles is
/// required by the Vite-built React bundle's inlined CSS.
const CSP: &str = "default-src 'self'; \
    script-src 'self'; \
    style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; \
    connect-src 'self'";

/// Build the main axum router with all API routes and static asset fallback.
pub fn build_router(state: AppState) -> Router {
    use axum::extract::DefaultBodyLimit;
    use axum::http::{HeaderName, HeaderValue, header};
    use axum::middleware;
    use tower_http::compression::CompressionLayer;
    use tower_http::set_header::SetResponseHeaderLayer;

    let security = Arc::clone(&state.security);

    Router::new()
        .nest("/api", routes::api_routes())
        .fallback(crate::server::assets::static_handler)
        .layer(middleware::from_fn_with_state(
            security,
            crate::server::security::guard_requests,
        ))
        .layer(middleware::from_fn(observability::observe))
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP),
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::scan::Diag;
    use crate::database::index::{Indexer, ScanRecord};
    use crate::evidence::Evidence;
    use crate::utils::targets::{TargetTouch, remember_target};

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use tower::util::ServiceExt;

    fn test_state(scan_root: PathBuf, port: u16) -> AppState {
        let (event_tx, _) = broadcast::channel(8);
        AppState {
            scan_root: Arc::new(RwLock::new(scan_root.clone())),
            config_dir: scan_root.clone(),
            database_dir: scan_root,
            security: LocalServerSecurity::new(port),
            config: Arc::new(RwLock::new(Config::default())),
            job_manager: Arc::new(JobManager::new(4, 8 * 1024 * 1024)),
            event_tx,
            db_pools: Arc::new(RwLock::new(HashMap::new())),
            findings_cache: Arc::new(RwLock::new(None)),
        }
    }

    async fn session_token(state: &AppState) -> String {
        let response = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        payload["csrf_token"].as_str().unwrap().to_string()
    }

    async fn get_json(app: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn post_json(
        app: &Router,
        token: &str,
        uri: &str,
        data: serde_json::Value,
    ) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("host", "localhost:9700")
                    .header("x-nyx-csrf", token)
                    .header("content-type", "application/json")
                    .body(Body::from(data.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    fn project_root(base: &std::path::Path, path: &str) -> PathBuf {
        let root = base.join(path);
        std::fs::create_dir_all(&root).unwrap();
        root.canonicalize().unwrap()
    }

    #[tokio::test]
    async fn rules_show_when_the_ownership_taint_class_requires_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path().to_path_buf(), 9700);
        let app = build_router(state.clone());
        for enabled in [false, true] {
            state.config.write().scanner.enable_auth_as_taint = enabled;
            let (_, rules) = get_json(&app, "/api/rules").await;
            let rule = rules
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["is_class"] == true && r["cap"] == "unauthorized_id")
                .unwrap();
            assert_eq!(rule["enabled"], enabled);
            assert_eq!(
                rule["required_setting"].as_str(),
                (!enabled).then_some("scanner.enable_auth_as_taint")
            );
        }
    }

    #[tokio::test]
    async fn copying_a_shared_matcher_uses_the_selected_capability() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path().to_path_buf(), 9700);
        let token = session_token(&state).await;
        let app = build_router(state);
        let id = crate::labels::rule_id("javascript", "gated_sink", &["fetch"]);
        let path = "/api/rules/clone";
        let request = serde_json::json!({"rule_id": id, "cap": "data_exfil"});
        assert_eq!(
            post_json(&app, &token, path, request).await,
            StatusCode::CREATED
        );
        let (_, rules) = get_json(&app, "/api/rules").await;
        let custom: Vec<_> = rules
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["is_custom"] == true)
            .collect();
        assert_eq!(custom.len(), 1);
        assert_eq!(custom[0]["cap"], "data_exfil");
        assert_eq!(custom[0]["matchers"], serde_json::json!(["fetch"]));
        assert_eq!(
            post_json(
                &app,
                &token,
                path,
                serde_json::json!({"rule_id": id, "cap": "missing"})
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post_json(&app, &token, path, serde_json::json!({"rule_id": id})).await,
            StatusCode::CREATED
        );
    }

    #[tokio::test]
    async fn explorer_symbols_use_the_index_for_the_resolved_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "first/app");
        let other = project_root(dir.path(), "second/app");
        let state = test_state(root.clone(), 9700);
        let file = root.join("example.rs");
        let other_file = other.join("example.rs");
        std::fs::write(&file, "fn indexed() {}").unwrap();
        std::fs::write(&other_file, "").unwrap();
        let pool = state.db_pool_for(&root).unwrap();
        let mut idx = Indexer::from_pool("app", &pool).unwrap();
        for (path, name) in [
            (file.as_path(), "indexed"),
            (std::path::Path::new("example.rs"), "unscoped"),
        ] {
            idx.replace_ssa_summaries_for_file(
                path,
                b"hash",
                &[(
                    name.into(),
                    0,
                    "rust".into(),
                    String::new(),
                    String::new(),
                    None,
                    crate::symbol::FuncKind::Function,
                    None,
                    Default::default(),
                )],
            )
            .unwrap();
        }
        drop(idx);
        let app = build_router(state.clone());
        let uri = "/api/explorer/symbols?path=example.rs";
        let (status, symbols) = get_json(&app, uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(symbols.as_array().unwrap().len(), 1);
        assert_eq!(symbols[0]["name"], "indexed");
        state.set_active_scan_root(other);
        let (status, symbols) = get_json(&app, uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(symbols, serde_json::json!([]));
    }

    #[tokio::test]
    async fn explorer_return_inputs_use_one_indexed_declaration_and_its_revision() {
        use crate::summary::FuncSummary;
        use crate::summary::ssa_summary::{SsaFuncSummary, TaintTransform::Identity};
        use crate::symbol::FuncKind;

        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "app");
        let state = test_state(root.clone(), 9700);
        let file = root.join("example.py");
        // All evidence comes from the index, even in the absence of source text.
        std::fs::write(&file, "").unwrap();
        std::fs::write(root.join("other.py"), "").unwrap();
        let pool = state.db_pool_for(&root).unwrap();
        let mut idx = Indexer::from_pool("app", &pool).unwrap();
        let definitions = [
            ("A", None, "prefix"),
            ("B", None, "label"),
            ("B", Some(17), "suffix"),
        ];
        let ssa = definitions.map(|(container, disambig, _)| {
            (
                "format".into(),
                2,
                "python".into(),
                String::new(),
                container.into(),
                disambig,
                FuncKind::Method,
                None,
                SsaFuncSummary {
                    param_to_return: vec![(1, Identity), (1, Identity)],
                    receiver_to_return: Some(Identity),
                    ..Default::default()
                },
            )
        });
        let declarations = definitions.map(|(container, disambig, name)| FuncSummary {
            name: "format".into(),
            lang: "python".into(),
            file_path: file.to_string_lossy().into_owned(),
            container: container.into(),
            disambig,
            kind: FuncKind::Method,
            param_count: 2,
            param_names: vec!["first".into(), name.into()],
            ..Default::default()
        });
        idx.replace_ssa_summaries_for_file(&file, b"same", &ssa)
            .unwrap();
        idx.replace_summaries_for_file(&file, b"same", &declarations)
            .unwrap();
        drop(idx);
        let app = build_router(state);
        let (_, symbols) = get_json(&app, "/api/explorer/symbols?path=example.py").await;
        assert_eq!(symbols.as_array().unwrap().len(), 3);
        for symbol in symbols.as_array().unwrap() {
            let id = symbol["summary_id"].as_str().unwrap();
            let uri = format!("/api/explorer/return-inputs?path=example.py&summary_id={id}");
            let (status, flow) = get_json(&app, &uri).await;
            assert_eq!(status, StatusCode::OK);
            let (_, _, name) = definitions
                .iter()
                .find(|(container, disambig, _)| {
                    symbol["container"] == *container
                        && symbol["disambig"] == serde_json::json!(disambig)
                })
                .unwrap();
            assert_eq!(
                flow["inputs"],
                serde_json::json!([
                    {"kind": "receiver"}, {"kind": "parameter", "index": 1, "name": name}
                ])
            );
            let wrong_file = format!("/api/explorer/return-inputs?path=other.py&summary_id={id}");
            assert_eq!(
                get_json(&app, &wrong_file).await,
                (StatusCode::OK, serde_json::Value::Null)
            );
            assert_eq!(
                get_json(&app, &format!("{uri}&target_id=other")).await.0,
                StatusCode::CONFLICT
            );
        }
        let id = symbols[0]["summary_id"].as_str().unwrap();
        let uri = format!("/api/explorer/return-inputs?path=example.py&summary_id={id}");
        Indexer::from_pool("app", &pool)
            .unwrap()
            .replace_summaries_for_file(&file, b"another revision", &declarations)
            .unwrap();
        let (_, flow) = get_json(&app, &uri).await;
        assert_eq!(
            flow["inputs"],
            serde_json::json!([
                {"kind": "receiver"}, {"kind": "parameter", "index": 1, "name": null}
            ])
        );
        for (payload, expected) in [
            (
                r#"{"param_to_return":[]}"#,
                serde_json::json!({"inputs": []}),
            ),
            ("{}", serde_json::Value::Null),
        ] {
            pool.get()
                .unwrap()
                .execute(
                    "UPDATE ssa_function_summaries SET summary=?1 WHERE id=?2",
                    rusqlite::params![payload, id],
                )
                .unwrap();
            assert_eq!(get_json(&app, &uri).await, (StatusCode::OK, expected));
        }
    }

    fn finding(rule: &str, note: &str) -> Diag {
        Diag {
            path: "example.rs".into(),
            id: rule.into(),
            line: 1,
            stable_hash: rule.as_bytes()[0] as u64,
            evidence: Some(Evidence {
                notes: vec![note.into()],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn explorer_hotspots_include_nested_files_before_tree_navigation() {
        use crate::patterns::Severity::{High, Low, Medium};
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "app");
        let state = test_state(root.clone(), 9700);
        let app = build_router(state.clone());
        let uri = "/api/explorer/hotspots";
        assert_eq!(
            get_json(&app, uri).await,
            (StatusCode::OK, serde_json::json!([]))
        );

        let diagnostic = |rule: &str, path: PathBuf, severity| {
            let mut d = finding(rule, "");
            d.path = path.to_string_lossy().into_owned();
            d.severity = severity;
            d
        };
        store_snapshot(
            &state,
            &root,
            "old",
            "1",
            &[diagnostic("old", "old.rs".into(), High)],
        );
        store_snapshot(
            &state,
            &root,
            "current",
            "2",
            &[
                diagnostic("nested", root.join("deep/x.rs"), Low),
                diagnostic("another", "./deep/x.rs".into(), High),
                diagnostic("root", "x.rs".into(), Medium),
                diagnostic("other", dir.path().join("app-other/x.rs"), High),
                diagnostic("outside", "../x.rs".into(), High),
            ],
        );
        assert_eq!(
            get_json(&app, uri).await,
            (
                StatusCode::OK,
                serde_json::json!([
                    {"path":"deep/x.rs","finding_count":2,"severity_max":"High"},
                    {"path":"x.rs","finding_count":1,"severity_max":"Medium"}
                ])
            )
        );
        assert_eq!(
            get_json(&app, "/api/explorer/hotspots?target_id=other")
                .await
                .0,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn explorer_counts_each_finding_once_for_an_unambiguous_local_symbol() {
        use crate::evidence::{FlowStep, FlowStepKind};
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "app");
        let state = test_state(root.clone(), 9700);
        let file = root.join("example.rs");
        std::fs::write(&file, "").unwrap();
        let rows = [("unique", ""), ("remote", ""), ("same", "A"), ("same", "B")].map(
            |(name, container)| {
                (
                    name.into(),
                    0,
                    "rust".into(),
                    String::new(),
                    container.into(),
                    None,
                    crate::symbol::FuncKind::Method,
                    None,
                    Default::default(),
                )
            },
        );
        let pool = state.db_pool_for(&root).unwrap();
        Indexer::from_pool("app", &pool)
            .unwrap()
            .replace_ssa_summaries_for_file(&file, b"hash", &rows)
            .unwrap();
        let step = |path: &str, function: &str| FlowStep {
            step: 1,
            kind: FlowStepKind::Call,
            file: path.into(),
            line: 1,
            col: 0,
            snippet: None,
            variable: None,
            callee: None,
            function: Some(function.into()),
            is_cross_file: false,
        };
        let mut first = finding("first", "");
        first.evidence.as_mut().unwrap().flow_steps = vec![
            step(&file.to_string_lossy(), "unique"),
            step("example.rs", "unique"),
            step("other/example.rs", "remote"),
            step("example.rs", "same"),
        ];
        let mut second = finding("second", "");
        second.evidence.as_mut().unwrap().flow_steps = vec![step("./example.rs", "unique")];
        store_snapshot(&state, &root, "scan", "1", &[first, second]);
        let (status, symbols) = get_json(
            &build_router(state),
            "/api/explorer/symbols?path=example.rs",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let symbols = symbols.as_array().unwrap();
        assert_eq!(symbols.len(), 4);
        for symbol in symbols {
            let expected = if symbol["name"] == "unique" { 2 } else { 0 };
            assert_eq!(symbol["finding_count"], expected, "{symbol}");
        }
    }

    fn store_snapshot(
        state: &AppState,
        root: &std::path::Path,
        id: &str,
        started_at: &str,
        diags: &[Diag],
    ) {
        let idx = Indexer::from_pool("_scans", &state.db_pool_for(root).unwrap()).unwrap();
        let (findings, performance) = crate::server::models::split_snapshot(diags);
        idx.insert_scan(&ScanRecord {
            id: id.into(),
            status: "completed".into(),
            scan_root: root.display().to_string(),
            started_at: Some(started_at.into()),
            finished_at: None,
            duration_secs: None,
            engine_version: None,
            languages: None,
            files_scanned: None,
            files_skipped: None,
            finding_count: Some(findings.len() as i64),
            performance_count: Some(performance.len() as i64),
            performance_mode: Some("auto".into()),
            cpu_profiles_json: None,
            advisory_domains: None,
            findings_json: Some(serde_json::to_string(diags).unwrap()),
            timing_json: None,
            error: None,
        })
        .unwrap();
    }

    #[tokio::test]
    async fn finding_history_uses_scoped_completed_snapshots_and_original_positions() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "first/app");
        let other = project_root(dir.path(), "second/app");
        let state = test_state(root.clone(), 9700);
        let project = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let another = remember_target(&state.database_dir, &other, TargetTouch::Seen).unwrap();
        let pool = state.db_pool_for(&root).unwrap();
        let idx = Indexer::from_pool("_scans", &pool).unwrap();

        let needle = finding("selected", "evidence");
        let mut moved = needle.clone();
        moved.line += 7;
        moved.stable_hash = u64::MAX;
        let mut different_evidence = needle.clone();
        different_evidence.evidence.as_mut().unwrap().sink = Some(crate::evidence::SpanEvidence {
            path: needle.path.clone(),
            line: 1,
            col: 1,
            kind: "sink".into(),
            snippet: Some("different sink".into()),
        });
        for (id, date, findings) in [
            ("outside-window", "-1", vec![]),
            ("earliest", "0", vec![moved.clone()]),
            ("missing", "1", vec![]),
            ("corrupt", "2", vec![]),
            ("incomplete", "3", vec![]),
            ("clean", "4", vec![]),
            ("ambiguous", "5", vec![needle.clone(), moved.clone()]),
            ("old-match", "6", vec![different_evidence, moved.clone()]),
            ("viewed", "6", vec![needle.clone()]),
            ("after", "6", vec![moved.clone()]),
            ("failed", "5", vec![]),
        ] {
            store_snapshot(&state, &root, id, date, &findings);
        }
        store_snapshot(
            &state,
            &other,
            "foreign",
            "5",
            std::slice::from_ref(&needle),
        );
        let conn = pool.get().unwrap();
        conn.execute_batch(
            "UPDATE scans SET findings_json = NULL WHERE id = 'missing';
             UPDATE scans SET findings_json = '[' WHERE id = 'corrupt';
             UPDATE scans SET finding_count = 1 WHERE id = 'incomplete';
             UPDATE scans SET status = 'failed' WHERE id = 'failed';",
        )
        .unwrap();
        drop(conn);

        // Use the normal persistence path for the viewed and clean scans.
        for (id, diags) in [("viewed", vec![needle.clone()]), ("clean", vec![])] {
            let fingerprints = diags
                .iter()
                .map(crate::server::models::compute_fingerprint)
                .collect::<Vec<_>>();
            idx.update_scan_with_fingerprints(
                id,
                "completed",
                None,
                None,
                Some(diags.len() as i64),
                Some(0),
                Some(&serde_json::to_string(&diags).unwrap()),
                Some(&fingerprints),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        }

        state.set_active_scan_root(other);
        let app = build_router(state);
        let uri = |target: &str, scan: &str, index: usize| {
            format!("/api/targets/{target}/scans/{scan}/findings/{index}/history")
        };
        let (status, body) = get_json(&app, &uri(&project.id, "viewed", 0)).await;
        assert_eq!(status, StatusCode::OK);
        let cells = body.as_array().unwrap();
        assert_eq!(cells.len(), 8);
        assert_eq!(
            cells
                .iter()
                .map(|c| c["scan_id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "earliest",
                "missing",
                "corrupt",
                "incomplete",
                "clean",
                "ambiguous",
                "old-match",
                "viewed"
            ]
        );
        for (cell, (status, count, pos)) in cells.iter().zip([
            ("seen", Some(1usize), Some(0usize)),
            ("unavailable", None, None),
            ("unavailable", None, None),
            ("unavailable", None, None),
            ("absent", Some(0), None),
            ("seen", Some(2), None),
            ("seen", Some(1), Some(1usize)),
            ("seen", Some(1), Some(0)),
        ]) {
            assert_eq!(cell["status"], status);
            assert_eq!(cell["match_count"], serde_json::json!(count));
            assert_eq!(cell["finding_index"], serde_json::json!(pos));
        }
        let (_, duplicate_anchor) = get_json(&app, &uri(&project.id, "ambiguous", 0)).await;
        let first_match = duplicate_anchor
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["scan_id"] == "earliest")
            .unwrap();
        assert_eq!(first_match["match_count"], 1);
        assert!(first_match["finding_index"].is_null());

        // A large pre-index snapshot is unavailable even when it contains valid
        // JSON with the correct count. Indexed runs bypass the legacy limit.
        pool.get()
            .unwrap()
            .execute(
                "UPDATE scans SET findings_json = findings_json || printf('%.*c', 9000000, ' ')
             WHERE id = 'earliest'",
                [],
            )
            .unwrap();
        let (_, capped) = get_json(&app, &uri(&project.id, "viewed", 0)).await;
        assert_eq!(capped[0]["status"], "unavailable");
        let (status, capped_anchor) = get_json(&app, &uri(&project.id, "earliest", 0)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(capped_anchor, serde_json::json!([]));
        for url in [
            uri(&project.id, "earliest", 1),
            uri(&another.id, "viewed", 0),
            uri(&project.id, "viewed", 1),
            uri(&project.id, "failed", 0),
        ] {
            assert_eq!(get_json(&app, &url).await.0, StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn finding_links_preserve_project_scan_and_original_index() {
        let dir = tempfile::tempdir().unwrap();
        // Identical basenames exercise legacy shared database files.
        let root = project_root(dir.path(), "first/app");
        let other = project_root(dir.path(), "second/app");
        let state = test_state(root.clone(), 9700);
        let project = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let second_project =
            remember_target(&state.database_dir, &other, TargetTouch::Seen).unwrap();
        store_snapshot(
            &state,
            &root,
            "old",
            "1",
            &[
                finding("shared", "first run"),
                finding("removed", "old evidence"),
            ],
        );
        store_snapshot(
            &state,
            &root,
            "new",
            "2",
            &[
                finding("added", "new evidence"),
                finding("shared", "second run"),
            ],
        );
        store_snapshot(
            &state,
            &other,
            "separate",
            "3",
            &[finding("other", "different project")],
        );
        std::fs::write(root.join("example.rs"), "first project").unwrap();
        std::fs::write(other.join("example.rs"), "other project").unwrap();

        let app = build_router(state.clone());
        let (_, current) = get_json(&app, "/api/findings").await;
        assert_eq!(current["findings"][0]["scan_id"], "new");
        assert_eq!(current["findings"][0]["target_id"], project.id);
        let (_, history) = get_json(&app, "/api/scans/old/findings?search=removed").await;
        assert_eq!(history["findings"][0]["index"], 1);
        assert_eq!(history["findings"][0]["scan_id"], "old");
        let (_, diff) = get_json(&app, "/api/scans/compare?left=old&right=new").await;
        for (section, scan, index) in [
            ("fixed_findings", "old", 1),
            ("new_findings", "new", 0),
            ("unchanged_findings", "new", 1),
        ] {
            assert_eq!(diff[section][0]["target_id"], project.id);
            assert_eq!(diff[section][0]["scan_id"], scan);
            assert_eq!(diff[section][0]["index"], index);
        }

        let verdicts = diff["verdict_diff"].as_array().unwrap();
        assert_eq!(verdicts.len(), 3);
        let resolved = verdicts
            .iter()
            .find(|row| row["transition"] == "Resolved")
            .unwrap();
        assert_eq!(resolved["scan_id"], "old");
        assert_eq!(resolved["index"], 1);
        assert_eq!(resolved["line"], 1);

        state.set_active_scan_root(other.clone());
        let (_, current) = get_json(&app, "/api/findings/0").await;
        assert_eq!(current["rule_id"], "other");
        let prefix = format!("/api/targets/{}/scans", project.id);
        let (status, detail) = get_json(&app, &format!("{prefix}/old/findings/1")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(detail["rule_id"], "removed");
        assert_eq!(detail["evidence"]["notes"][0], "old evidence");
        assert_eq!(detail["related_findings"][0]["index"], 0);
        assert_eq!(detail["related_findings"][0]["rule_id"], "shared");
        assert_eq!(detail["code_context"]["lines"][0], "first project");
        let (_, live_file) = get_json(
            &app,
            &format!("/api/files?path=example.rs&target_id={}", project.id),
        )
        .await;
        assert_eq!(live_file["lines"][0]["content"], "first project");
        for invalid in [
            format!("{prefix}/missing/findings/0"),
            format!("{prefix}/old/findings/2"),
            format!("/api/targets/{}/scans/old/findings/0", second_project.id),
        ] {
            assert_eq!(get_json(&app, &invalid).await.0, StatusCode::NOT_FOUND);
        }
        assert_eq!(state.active_scan_root(), other);
    }

    #[tokio::test]
    async fn trace_comparison_requires_unique_completed_pairs_with_saved_steps() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "review");
        let state = test_state(root.clone(), 9700);
        let traced = |rule| {
            let mut diag = finding(rule, "");
            diag.evidence.as_mut().unwrap().flow_steps = vec![serde_json::from_value(
                serde_json::json!({"step": 1, "kind": "source", "file": "example.rs", "line": 1, "col": 0}),
            ).unwrap()];
            diag
        };
        let mut renamed = traced("edited");
        renamed.evidence.as_mut().unwrap().flow_steps[0].variable = Some("next_value".into());
        let mut relocated = traced("same");
        let step = &mut relocated.evidence.as_mut().unwrap().flow_steps[0];
        step.step = 2;
        step.line = 10;
        step.col = 3;
        step.file = root.join("example.rs").to_string_lossy().into_owned();
        let mut over_limit = traced("long");
        let steps = &mut over_limit.evidence.as_mut().unwrap().flow_steps;
        steps.resize(501, steps[0].clone());
        let long_baseline = over_limit.clone();
        over_limit.evidence.as_mut().unwrap().flow_steps[500].snippet = Some("renamed".into());
        let mut ambiguous = traced("duplicate");
        ambiguous.evidence.as_mut().unwrap().flow_steps[0].variable = Some("different".into());
        store_snapshot(
            &state,
            &root,
            "left",
            "1",
            &[
                traced("duplicate"),
                traced("duplicate"),
                finding("no-trace", ""),
                traced("moved"),
                traced("same"),
                traced("edited"),
                long_baseline,
            ],
        );
        store_snapshot(
            &state,
            &root,
            "right",
            "2",
            &[
                relocated,
                Diag {
                    line: 2,
                    ..traced("moved")
                },
                ambiguous,
                traced("no-trace"),
                renamed,
                over_limit,
            ],
        );
        let app = build_router(state.clone());
        let uri = "/api/scans/compare?left=left&right=right";
        let (status, diff) = get_json(&app, uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(diff["left_scan"]["status"], "completed");
        let changed = diff["changed_findings"].as_array().unwrap();
        assert_eq!(diff["summary"]["changed_count"], 3);
        let moved = changed.iter().find(|r| r["rule_id"] == "moved").unwrap();
        assert_eq!(moved["index"], 1);
        assert_eq!(moved["trace_baseline_index"], 3);
        assert!(moved.get("trace_changed").is_none());
        let edited = changed.iter().find(|r| r["rule_id"] == "edited").unwrap();
        assert_eq!(edited["trace_changed"], true);
        assert_eq!(edited["trace_baseline_index"], 5);
        assert_eq!(edited["changes"], serde_json::json!([]));
        assert!(edited.get("evidence").is_none());
        let long = changed.iter().find(|r| r["rule_id"] == "long").unwrap();
        assert_eq!(long["trace_baseline_index"], 6);
        assert_eq!(long["trace_changed"], true);
        for row in diff["unchanged_findings"].as_array().unwrap() {
            if row["rule_id"] == "same" {
                assert_eq!(row["index"], 0);
                assert_eq!(row["trace_baseline_index"], 4);
            } else {
                assert!(row.get("trace_baseline_index").is_none());
            }
            assert!(row.get("trace_changed").is_none());
            assert!(row.get("evidence").is_none());
        }
        let idx = Indexer::from_pool("_scans", &state.db_pool_for(&root).unwrap()).unwrap();
        let mut incomplete = idx.get_scan("right").unwrap().unwrap();
        incomplete.status = "failed".into();
        idx.insert_scan(&incomplete).unwrap();
        let (_, diff) = get_json(&app, uri).await;
        assert_eq!(diff["right_scan"]["status"], "failed");
        for group in ["changed_findings", "unchanged_findings", "fixed_findings"] {
            assert!(
                diff[group]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r.get("trace_baseline_index").is_none())
            );
        }
    }

    async fn wait_for_saved_scan(idx: &Indexer, id: &str) -> ScanRecord {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            loop {
                if let Some(scan) = idx.get_scan(id).unwrap()
                    && scan.status != "running"
                {
                    break scan;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn dashboard_advisory_domains_apply_once_and_survive_history() {
        use crate::utils::config::PerformanceMode;
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        std::fs::write(
            root.join("worker.py"),
            "import time\nasync def job():\n    time.sleep(1)\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Dockerfile.worker"),
            "FROM scratch\nUSER 0\nCMD [\"/app\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("orders.pg-plan.json"),
            r#"[{"Plan":{
            "Node Type":"Sort","Actual Loops":1,"Sort Space Type":"Disk","Sort Space Used":1024
        }}]"#,
        )
        .unwrap();
        let before = json!({"openapi":"3.1.0","info":{"title":"Orders","version":"1.0.0"},
            "paths":{"/orders":{"get":{"responses":{"200":{"description":"Success"}}}}}});
        let mut after = before.clone();
        after["paths"] = json!({});
        std::fs::write(
            root.join("service.openapi-review.json"),
            json!({"version":1,"before":before,"after":after}).to_string(),
        )
        .unwrap();
        let state = test_state(root.clone(), 9700);
        state.config.write().advisory.database = true;
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let idx = Indexer::from_pool("_scans", &state.db_pool_for(&root).unwrap()).unwrap();
        let mut all_id = String::new();
        for (body, enabled, visible, mode, automatic) in [
            (
                json!({"all_domains":true}),
                json!(["database", "infrastructure", "apis", "performance"]),
                json!(["apis", "database", "infrastructure", "performance"]),
                "full",
                0,
            ),
            (
                json!({"all_domains":true,"database":false,"performance":"off"}),
                json!(["infrastructure", "apis"]),
                json!(["apis", "infrastructure"]),
                "off",
                0,
            ),
            (
                json!({"database":false,"infrastructure":true,"apis":false}),
                json!(["infrastructure", "performance"]),
                json!(["infrastructure"]),
                "auto",
                1,
            ),
            (
                json!({"database":false,"apis":true,"performance":"off"}),
                json!(["apis"]),
                json!(["apis"]),
                "off",
                0,
            ),
            (
                json!({}),
                json!(["database", "performance"]),
                json!(["database"]),
                "auto",
                1,
            ),
        ] {
            let mut request = body;
            request["verify"] = false.into();
            assert_eq!(
                post_json(&app, &token, "/api/scans", request).await,
                StatusCode::ACCEPTED
            );
            let id = state.job_manager.list_jobs()[0].id.clone();
            let saved = wait_for_saved_scan(&idx, &id).await;
            assert_eq!(saved.status, "completed", "{:?}", saved.error);
            assert_eq!(saved.performance_count, Some(automatic));
            let (_, scan) = get_json(&app, &format!("/api/scans/{id}")).await;
            assert_eq!(scan["advisory_domains"], enabled);
            assert_eq!(scan["performance_mode"], mode);
            let (_, filters) = get_json(&app, "/api/findings/filters").await;
            assert_eq!(filters["advisory_domains"], visible, "{filters}");
            if mode == "full" {
                all_id = id;
                for (domain, rule) in [
                    ("database", "postgres.plan.sort_spill"),
                    ("infrastructure", "docker.runtime.root_user"),
                    ("apis", "openapi.compat.operation_removed"),
                    ("performance", "perf.python.blocking_sleep"),
                ] {
                    let (_, page) =
                        get_json(&app, &format!("/api/findings?advisory_domain={domain}")).await;
                    assert_eq!(page["total"], 1, "{page}");
                    assert_eq!(page["findings"][0]["rule_id"], rule);
                    assert_eq!(page["findings"][0]["advisory_domain"], domain);
                    let index = &page["findings"][0]["index"];
                    let (status, detail) = get_json(&app, &format!("/api/findings/{index}")).await;
                    assert_eq!(status, StatusCode::OK);
                    assert_eq!(detail["rule_id"], rule);
                    assert_eq!(
                        detail.get("code_context").is_some(),
                        matches!(domain, "infrastructure" | "performance")
                    );
                    let (_, info) = get_json(&app, &format!("/api/rules/{rule}")).await;
                    assert_eq!(info["advisory_domain"], domain, "{info}");
                    assert_eq!(info["finding_count"], 1);
                }
            }
        }
        assert!(state.config.read().advisory.database);
        assert!(!state.config.read().advisory.infrastructure);
        assert!(!state.config.read().advisory.apis);
        assert_eq!(
            state.config.read().advisory.performance,
            PerformanceMode::Auto
        );
        let restarted = build_router(test_state(root, 9700));
        let (_, saved) = get_json(&restarted, &format!("/api/scans/{all_id}")).await;
        assert_eq!(
            saved["advisory_domains"],
            json!(["database", "infrastructure", "apis", "performance"])
        );
        let (_, page) = get_json(
            &restarted,
            &format!("/api/scans/{all_id}/findings?advisory_domain=apis&search=orders"),
        )
        .await;
        assert_eq!(page["total"], 1, "{page}");
        assert_eq!(page["findings"][0]["advisory_domain"], "apis");
        assert!(page["findings"][0].get("code_context").is_none());
    }

    #[tokio::test]
    async fn dashboard_scans_inherit_or_override_performance_without_changing_the_project() {
        use crate::utils::config::PerformanceMode;
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        std::fs::write(
            root.join("worker.py"),
            "import time\nasync def job():\n    time.sleep(1)\n",
        )
        .unwrap();
        let state = test_state(root.clone(), 9700);
        state.config.write().advisory.performance = PerformanceMode::Off;
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let idx = Indexer::from_pool("_scans", &state.db_pool_for(&root).unwrap()).unwrap();
        for (mode, expected, normal, automatic) in [
            (Some("auto"), "auto", 0, 1),
            (Some("full"), "full", 1, 0),
            (None, "off", 0, 0),
        ] {
            let mut body = serde_json::json!({"verify": false});
            if let Some(mode) = mode {
                body["performance"] = mode.into();
            }
            assert_eq!(
                post_json(&app, &token, "/api/scans", body).await,
                StatusCode::ACCEPTED
            );
            let id = state.job_manager.list_jobs()[0].id.clone();
            let saved = wait_for_saved_scan(&idx, &id).await;
            assert_eq!(saved.status, "completed", "{:?}", saved.error);
            assert_eq!(saved.performance_mode.as_deref(), Some(expected));
            assert_eq!(saved.finding_count, Some(normal));
            assert_eq!(saved.performance_count, Some(automatic));
            assert!(saved.cpu_profiles_json.is_none());
            let (_, scan) = get_json(&app, &format!("/api/scans/{id}")).await;
            assert_eq!(scan["performance_mode"], expected);
            assert_eq!(scan["finding_count"], normal);
            assert_eq!(scan["performance_count"], automatic);
            assert!(scan.get("cpu_profiles").is_none());
            assert_eq!(
                state.config.read().advisory.performance,
                PerformanceMode::Off
            );
        }
    }

    #[tokio::test]
    async fn dashboard_cpu_profiles_are_detail_only_and_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let source = b"def burn(n):\n    return n + 1\n";
        let capture = serde_json::json!({
            "$schema": "https://www.speedscope.app/file-format-schema.json",
            "shared": {"frames": [{"name": "burn", "file": "app.py", "line": 2}]},
            "profiles": [{
                "name": "sample", "type": "sampled", "unit": "milliseconds",
                "startValue": 0, "endValue": 10, "samples": [[0]], "weights": [10]
            }]
        })
        .to_string();
        let manifest = serde_json::json!({
            "version": 1, "workload": "burn", "metric": "cpu_time",
            "profile": "burn.speedscope.json",
            "profile_blake3": blake3::hash(capture.as_bytes()).to_hex().to_string(),
            "sources": {"app.py": blake3::hash(source).to_hex().to_string()}
        });
        std::fs::write(root.join("app.py"), source).unwrap();
        std::fs::write(root.join("burn.speedscope.json"), capture).unwrap();
        std::fs::write(root.join("burn.nyx-cpu.json"), manifest.to_string()).unwrap();

        let state = test_state(root.clone(), 9700);
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let body = serde_json::json!({"verify": false, "performance": "full"});
        assert_eq!(
            post_json(&app, &token, "/api/scans", body).await,
            StatusCode::ACCEPTED
        );
        let id = state.job_manager.list_jobs()[0].id.clone();
        let idx = Indexer::from_pool("_scans", &state.db_pool_for(&root).unwrap()).unwrap();
        let saved = wait_for_saved_scan(&idx, &id).await;
        assert_eq!(saved.status, "completed", "{:?}", saved.error);
        assert_eq!(saved.findings_json.as_deref(), Some("[]"));
        let json = saved.cpu_profiles_json.as_deref().unwrap();
        assert!(!json.contains("\"samples\":["));
        assert!(!json.contains("\"weights\":["));
        let profiles: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(profiles[0]["status"], "ready", "{profiles}");
        assert_eq!(profiles[0]["total_ns"], 10_000_000);
        assert_eq!(profiles[0]["hotspots"][0]["function"], "burn");
        assert!(
            idx.list_scan_metadata_for_root(&root, 1).unwrap()[0]
                .cpu_profiles_json
                .is_none()
        );

        let restarted = build_router(test_state(root, 9700));
        for router in [&app, &restarted] {
            let (status, detail) = get_json(router, &format!("/api/scans/{id}")).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(detail["cpu_profiles"], profiles);
            assert_eq!(detail["finding_count"], 0);
            assert_eq!(detail["performance_count"], 0);
            let (_, list) = get_json(router, "/api/scans").await;
            assert_eq!(list[0]["id"], id);
            assert!(list[0].get("cpu_profiles").is_none());
        }
    }

    #[tokio::test]
    async fn dashboard_cpu_links_match_the_exact_historical_finding() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let source = b"def missing(rows: list[int], keys: list[int]):\n    for row in rows:\n        if row not in keys:\n            pass\n";
        let capture = serde_json::json!({
            "$schema":"https://www.speedscope.app/file-format-schema.json",
            "shared":{"frames":[{"name":"missing","file":"x.py","line":3}]},
            "profiles":[{"name":"sample","type":"sampled","unit":"milliseconds",
                "startValue":0,"endValue":7,"samples":[[0]],"weights":[7]}]
        })
        .to_string();
        let hash = blake3::hash(source).to_hex().to_string();
        let manifest = serde_json::json!({
            "version":1,"workload":"lookup","metric":"cpu_time",
            "profile":"x.speedscope.json",
            "profile_blake3":blake3::hash(capture.as_bytes()).to_hex().to_string(),
            "sources":{"x.py":hash,"y.py":hash}
        });
        for path in ["x.py", "y.py"] {
            std::fs::write(root.join(path), source).unwrap();
        }
        std::fs::write(root.join("x.speedscope.json"), capture).unwrap();
        std::fs::write(root.join("x.nyx-cpu.json"), manifest.to_string()).unwrap();
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let body = serde_json::json!({"verify": false,"performance":"full"});
        assert_eq!(
            post_json(&app, &token, "/api/scans", body).await,
            StatusCode::ACCEPTED
        );
        let id = state.job_manager.list_jobs()[0].id.clone();
        let idx = Indexer::from_pool("_scans", &state.db_pool_for(&root).unwrap()).unwrap();
        let saved = wait_for_saved_scan(&idx, &id).await;
        assert_eq!(saved.finding_count, Some(2), "{saved:?}");
        let restarted = build_router(test_state(root.clone(), 9700));
        for router in [&app, &restarted] {
            let (_, detail) = get_json(router, &format!("/api/scans/{id}")).await;
            assert_eq!(detail["target_id"], target.id);
            let site = &detail["cpu_profiles"][0]["hotspots"][0]["sites"][0];
            assert_eq!(site["path"], "x.py", "{detail}");
            let i = site["index"].as_u64().unwrap();
            let url = format!("/api/targets/{}/scans/{id}/findings", target.id);
            for path in [format!("{url}/{i}"), format!("/api/findings/{i}")] {
                let (status, view) = get_json(router, &path).await;
                assert_eq!(status, StatusCode::OK, "{view}");
                assert_eq!(view["cpu_measurements"][0]["exclusive_ns"], 7_000_000);
                assert_eq!(view["cpu_measurements"][0]["workload"], "lookup");
                assert_eq!(view["evidence"]["performance"]["function"], "missing");
            }
            let (_, other) = get_json(router, &format!("{url}/{}", 1 - i)).await;
            assert!(other["path"].as_str().unwrap().ends_with("y.py"));
            assert!(other.get("cpu_measurements").is_none());
        }
    }

    #[tokio::test]
    async fn automatic_performance_has_its_own_queue_and_preserves_history_indices() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let security = finding("security", "ordinary LOW");
        let advisory = Diag {
            category: crate::patterns::FindingCategory::Performance,
            ..finding("perf.python.blocking_sleep", "automatic")
        };
        let ignored = Diag {
            suppressed: true,
            path: "other.py".into(),
            ..advisory.clone()
        };
        store_snapshot(
            &state,
            &root,
            "before",
            "2025-01-01",
            std::slice::from_ref(&security),
        );
        store_snapshot(
            &state,
            &root,
            "after",
            "2025-02-01",
            &[security, advisory, ignored],
        );
        let (_, overview) = get_json(&app, "/api/overview").await;
        assert_eq!(overview["performance_count"], 2);
        let (_, rule) = get_json(&app, "/api/rules/perf.python.blocking_sleep").await;
        assert_eq!(rule["performance_tier"], "auto");
        assert_eq!(rule["enabled"], true);
        assert_eq!(rule["suppression_rate"], 0.5);
        assert_eq!(overview["open_performance_count"], 1);
        assert_eq!(overview["total_findings"], 1);
        assert_eq!(overview["by_severity"]["LOW"], 1);
        assert_eq!(overview["new_since_last"], 0);
        assert_eq!(overview["recent_scans"][0]["finding_count"], 1);
        let (_, diff) = get_json(&app, "/api/scans/compare?left=before&right=after").await;
        assert_eq!(diff["summary"]["new_count"], 0);
        assert_eq!(diff["summary"]["unchanged_count"], 1);
        let (_, summary) = get_json(&app, "/api/findings/summary").await;
        assert_eq!(summary["total"], 1);
        assert_eq!(summary["performance_count"], 2);
        let (_, queue) = get_json(&app, "/api/findings?verification=Unverified").await;
        assert_eq!(queue["total"], 1);
        let (_, queue) = get_json(&app, "/api/findings?category=Performance&status=open").await;
        assert_eq!(queue["total"], 1);
        let row = &queue["findings"][0];
        assert_eq!(row["index"], 1);
        assert_eq!(row["scan_id"], "after");
        let body = serde_json::json!({
            "target_id": target.id, "scan_id": "after", "fingerprints": [row["fingerprint"]],
            "state": "suppressed"
        });
        assert_eq!(
            post_json(&app, &token, "/api/triage", body).await,
            StatusCode::OK
        );
        let (_, reviewed) = get_json(&app, "/api/overview").await;
        assert_eq!(reviewed["open_performance_count"], 0);
        assert_eq!(reviewed["triage_coverage"], overview["triage_coverage"]);
        let (_, saved) = get_json(&app, "/api/scans/after/findings?category=Performance").await;
        assert_eq!(saved["total"], 2);
        assert_eq!(saved["findings"][0]["status"], "suppressed");
        let uri = format!("/api/targets/{}/scans/after/findings/1/history", target.id);
        let (_, history) = get_json(&app, &uri).await;
        assert_eq!(history[0]["status"], "absent");
        assert_eq!(history[1]["finding_index"], 1);
    }

    #[tokio::test]
    async fn performance_suppression_note_takes_priority_over_legacy_notes_on_read_and_edit() {
        use crate::server::models::{compute_fingerprint, legacy_advisory_fingerprint};
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let current = Diag {
            category: crate::patterns::FindingCategory::Performance,
            finding_id: "perf-first".into(),
            ..finding("perf.python.blocking_sleep", "")
        };
        store_snapshot(
            &state,
            &root,
            "current",
            "1",
            std::slice::from_ref(&current),
        );
        let pool = state.db_pool_for(&root).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let old = legacy_advisory_fingerprint(&current.id, &current.path).unwrap();
        let key = compute_fingerprint(&current);
        idx.set_triage_note(&old, &current, &root, "legacy", "import_note")
            .unwrap();
        idx.add_suppression_rule("fingerprint", &key, "suppressed", "site")
            .unwrap();
        let (_, queue) = get_json(&app, "/api/findings?category=Performance").await;
        assert_eq!(queue["findings"][0]["triage_note"], "site");
        let body = serde_json::json!({
            "scan_id": "current", "fingerprints": [key], "state": "open"
        });
        assert_eq!(
            post_json(&app, &token, "/api/triage", body).await,
            StatusCode::OK
        );
        assert_eq!(idx.get_triage_state(&key).unwrap().unwrap().1, "site");
    }

    #[tokio::test]
    async fn performance_triage_and_history_resolve_sites_in_legacy_and_current_indexes() {
        use crate::patterns::FindingCategory::{Performance, Quality};
        use crate::server::models::{compute_fingerprint, legacy_advisory_fingerprint};
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let token = session_token(&state).await;
        let app = build_router(state.clone());
        let pool = state.db_pool_for(&root).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let first = Diag {
            category: Quality,
            ..finding("perf.rust.redundant_buffer_clone", "")
        };
        let second = Diag {
            line: 8,
            ..first.clone()
        };
        let old = legacy_advisory_fingerprint(&first.id, &first.path).unwrap();
        let position = compute_fingerprint(&first);
        store_snapshot(
            &state,
            &root,
            "legacy",
            "1",
            &[second.clone(), first.clone()],
        );
        for i in 0..2 {
            pool.get()
                .unwrap()
                .execute(
                    "INSERT INTO scan_finding_fingerprints(scan_id, finding_index, fingerprint)
                 VALUES ('legacy', ?1, ?2)",
                    rusqlite::params![i, old],
                )
                .unwrap();
        }
        let current = [
            Diag {
                category: Performance,
                finding_id: "perf-first".into(),
                ..first
            },
            Diag {
                category: Performance,
                finding_id: "perf-second".into(),
                ..second
            },
        ];
        store_snapshot(&state, &root, "current", "2", &current);
        let keys = current.each_ref().map(compute_fingerprint);
        idx.update_scan_with_fingerprints(
            "current",
            "completed",
            None,
            None,
            Some(0),
            Some(2),
            Some(&serde_json::to_string(&current).unwrap()),
            Some(&keys),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        idx.set_triage_state(&old, "accepted_risk", "legacy note", "import")
            .unwrap();
        let body = serde_json::json!({
            "target_id": target.id, "scan_id": "legacy", "fingerprints": [position],
            "state": "investigating", "note": "position note"
        });
        assert_eq!(
            post_json(&app, &token, "/api/triage", body).await,
            StatusCode::OK
        );
        let (_, queue) = get_json(
            &app,
            "/api/findings?category=Performance&status=investigating",
        )
        .await;
        assert_eq!(queue["total"], 1);
        assert_eq!(queue["findings"][0]["fingerprint"], keys[0]);
        let (_, overview) = get_json(&app, "/api/overview").await;
        assert_eq!(overview["open_performance_count"], 0);
        let body = serde_json::json!({
            "target_id": target.id, "scan_id": "current", "fingerprints": [keys[0]],
            "state": "open"
        });
        assert_eq!(
            post_json(&app, &token, "/api/triage", body).await,
            StatusCode::OK
        );
        let (_, overview) = get_json(&app, "/api/overview").await;
        assert_eq!(overview["open_performance_count"], 1);
        let (_, queue) = get_json(&app, "/api/findings?category=Performance&status=open").await;
        assert_eq!(queue["total"], 1);
        assert_eq!(queue["findings"][0]["fingerprint"], keys[0]);
        assert_eq!(queue["findings"][0]["triage_note"], "position note");
        let uri = format!(
            "/api/targets/{}/scans/current/findings/0/history",
            target.id
        );
        let (_, history) = get_json(&app, &uri).await;
        assert_eq!(history[0]["finding_index"], 1);
        assert_eq!(history[1]["finding_index"], 0);
        let uri = format!("/api/targets/{}/scans/legacy/findings/0/history", target.id);
        let (_, history) = get_json(&app, &uri).await;
        assert_eq!(history[0]["match_count"], 1);
        assert_eq!(history[0]["finding_index"], 0);

        // The viewed site's indexed key alone cannot identify a position
        // inside a file-wide index if the evidence exceeds the read budget.
        pool.get().unwrap().execute(
            "UPDATE scans SET findings_json = findings_json || printf('%*s', 8388608, '') WHERE id = 'current'",
            [],
        ).unwrap();
        let uri = format!(
            "/api/targets/{}/scans/current/findings/0/history",
            target.id
        );
        let (_, history) = get_json(&app, &uri).await;
        assert_eq!(history[0]["status"], "unavailable");
        assert_eq!(history[1]["finding_index"], 0);
    }

    #[tokio::test]
    async fn overview_grade_depends_on_the_current_completed_scan() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let app = build_router(state.clone());
        let (_, empty) = get_json(&app, "/api/overview").await;
        assert!(empty.get("health").is_none());

        let findings = vec![finding("current", "evidence"); 24];
        store_snapshot(&state, &root, "current", "2025-02-01", &findings);
        let (_, first) = get_json(&app, "/api/overview").await;
        assert!(first["health"]["score"].is_number());
        assert!(first.get("posture").is_none());

        store_snapshot(&state, &root, "older", "2025-01-01", &[]);
        let idx = Indexer::from_pool("_triage", &state.db_pool_for(&root).unwrap()).unwrap();
        idx.set_triage_state(
            &crate::server::models::compute_fingerprint(&findings[0]),
            "false_positive",
            "Reviewed",
            "set_state",
        )
        .unwrap();
        let (_, reviewed) = get_json(&app, "/api/overview").await;
        assert_ne!(first["triage_coverage"], reviewed["triage_coverage"]);
        assert_ne!(first["new_since_last"], reviewed["new_since_last"]);
        assert_eq!(first["health"], reviewed["health"]);

        store_snapshot(&state, &root, "clean", "2025-03-01", &[]);
        let mut record = idx.get_scan("clean").unwrap().unwrap();
        // Legacy snapshots may omit the file count. Neither those nor an
        // explicit zero establish coverage in the absence of findings.
        for count in [None, Some(0)] {
            record.files_scanned = count;
            idx.insert_scan(&record).unwrap();
            let (_, ungraded) = get_json(&app, "/api/overview").await;
            assert_eq!(ungraded["latest_scan_id"], "clean");
            assert!(ungraded.get("health").is_none());
        }
        record.files_scanned = Some(12);
        record.files_skipped = Some(12);
        idx.insert_scan(&record).unwrap();
        let (_, clean) = get_json(&app, "/api/overview").await;
        assert_eq!(clean["health"]["score"], 100);
        assert_eq!(clean["health"]["grade"], "A");
    }

    #[tokio::test]
    async fn overview_queue_and_delta_match_the_linked_finding_lists() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let high = |rule| Diag {
            severity: crate::patterns::Severity::High,
            ..finding(rule, "evidence")
        };
        store_snapshot(
            &state,
            &root,
            "before",
            "2025-01-01",
            &[high("duplicate"), high("removed"), high("removed")],
        );
        store_snapshot(
            &state,
            &root,
            "after",
            "2025-02-01",
            &[
                high("duplicate"),
                high("duplicate"),
                high("duplicate"),
                Diag {
                    suppressed: true,
                    ..high("silent")
                },
                high("reviewed"),
                high("rule-suppressed"),
            ],
        );
        let idx = Indexer::from_pool("_triage", &state.db_pool_for(&root).unwrap()).unwrap();
        idx.set_triage_state(
            &crate::server::models::compute_fingerprint(&high("reviewed")),
            "fixed",
            "",
            "set_state",
        )
        .unwrap();
        idx.add_suppression_rule("rule", "rule-suppressed", "suppressed", "")
            .unwrap();
        let app = build_router(state.clone());
        let (_, overview) = get_json(&app, "/api/overview").await;
        assert_eq!(overview["previous_scan_id"], "before");
        assert_eq!(overview["latest_scan_id"], "after");
        let (_, diff) = get_json(&app, "/api/scans/compare?left=before&right=after").await;
        assert_eq!(overview["new_since_last"], 5);
        assert_eq!(overview["fixed_since_last"], 2);
        assert_eq!(overview["new_since_last"], diff["summary"]["new_count"]);
        assert_eq!(overview["fixed_since_last"], diff["summary"]["fixed_count"]);
        let (_, queue) = get_json(&app, "/api/findings?severity=HIGH&status=open").await;
        assert_eq!(overview["open_by_severity"]["HIGH"], 3);
        assert_eq!(overview["open_by_severity"]["HIGH"], queue["total"]);
        let (_, trends) = get_json(&app, "/api/overview/trends").await;
        assert_eq!(trends[0]["total"], 3);
        assert_eq!(trends[1]["total"], 6);

        // A live job may finish before its scan record is written.
        let id = state
            .job_manager
            .start_scan(
                root.clone(),
                Config::default(),
                state.event_tx.clone(),
                None,
                state.database_dir.clone(),
            )
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while state.job_manager.get_job(&id).unwrap().status
                == crate::server::jobs::JobStatus::Running
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let (_, live) = get_json(&app, "/api/overview").await;
        assert_eq!(live["latest_scan_id"], id);
        assert_eq!(live["previous_scan_id"], "after");
        let (_, compare) =
            get_json(&app, &format!("/api/scans/compare?left=after&right={id}")).await;
        assert_eq!(live["fixed_since_last"], compare["summary"]["fixed_count"]);
        let (_, trends) = get_json(&app, "/api/overview/trends").await;
        assert_eq!(trends[2]["scan_id"], id);
        assert_eq!(trends.as_array().unwrap().len(), 3);

        // Another server process can persist a newer snapshot than this process's job.
        store_snapshot(
            &state,
            &root,
            "external",
            "2100-01-01",
            &[high("persisted")],
        );
        let (_, external) = get_json(&app, "/api/overview").await;
        let (_, queue) = get_json(&app, "/api/findings?status=open").await;
        assert_eq!(external["previous_scan_id"], id);
        assert_eq!(external["latest_scan_id"], "external");
        assert_eq!(queue["findings"][0]["scan_id"], external["latest_scan_id"]);
    }

    #[tokio::test]
    async fn scoped_triage_requires_an_unambiguous_project_and_matching_scan() {
        let dir = tempfile::tempdir().unwrap();
        let other = project_root(dir.path(), "second/app");
        let root = project_root(dir.path(), "first/app");
        let independent = project_root(dir.path(), "independent");
        let state = test_state(other.clone(), 9700);
        let project = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let row = finding("removed", "saved evidence");
        let fp = crate::server::models::compute_fingerprint(&row);
        store_snapshot(&state, &root, "old", "1", std::slice::from_ref(&row));
        store_snapshot(&state, &other, "other-run", "2", std::slice::from_ref(&row));
        let app = build_router(state.clone());
        let token = session_token(&state).await;
        let idx = Indexer::from_pool("_triage", &state.db_pool_for(&root).unwrap()).unwrap();
        for (uri, body) in [
            (
                "/api/triage",
                serde_json::json!({"target_id": project.id, "scan_id": "old", "fingerprints": [fp], "state": "fixed", "note": "reviewed"}),
            ),
            (
                "/api/triage/suppress",
                serde_json::json!({"target_id": project.id, "by": "rule", "value": "removed"}),
            ),
        ] {
            assert_eq!(
                post_json(&app, &token, uri, body).await,
                StatusCode::CONFLICT
            );
        }
        assert!(idx.get_triage_state(&fp).unwrap().is_none());
        assert!(idx.get_suppression_rules().unwrap().is_empty());
        let independent_target =
            remember_target(&state.database_dir, &independent, TargetTouch::Seen).unwrap();
        store_snapshot(&state, &independent, "independent-run", "4", &[row]);
        for (scan, requested, expected) in [
            ("missing", fp.as_str(), StatusCode::NOT_FOUND),
            (
                "independent-run",
                "missing-fingerprint",
                StatusCode::NOT_FOUND,
            ),
            ("independent-run", fp.as_str(), StatusCode::OK),
        ] {
            let body = serde_json::json!({"target_id": independent_target.id, "scan_id": scan, "fingerprints": [requested], "state": "investigating", "note": "reviewed"});
            assert_eq!(post_json(&app, &token, "/api/triage", body).await, expected);
        }
        let independent_db =
            Indexer::from_pool("_triage", &state.db_pool_for(&independent).unwrap()).unwrap();
        assert_eq!(
            independent_db.get_triage_state(&fp).unwrap().unwrap().1,
            "reviewed"
        );
        assert!(idx.get_triage_state(&fp).unwrap().is_none());
        assert_eq!(state.active_scan_root(), other);
    }

    #[tokio::test]
    async fn note_only_triage_keeps_status_and_records_the_current_decision() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let diag = Diag {
            path_validated: true,
            ..finding("review", "")
        };
        let fp = crate::server::models::compute_fingerprint(&diag);
        store_snapshot(&state, &root, "one", "1", std::slice::from_ref(&diag));
        let idx = Indexer::from_pool("_triage", &state.db_pool_for(&root).unwrap()).unwrap();
        let app = build_router(state.clone());
        let token = session_token(&state).await;
        let payload = |note: &str| serde_json::json!({"target_id": target.id, "scan_id": "one", "fingerprints": [fp], "note": note});
        let path = format!("/api/targets/{}/scans/one/findings/0", target.id);

        let mut bad_scope = payload("wrong scope");
        bad_scope["scan_id"] = "absent".into();
        assert_eq!(
            post_json(&app, &token, "/api/triage", bad_scope).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post_json(&app, &token, "/api/triage", payload("check again")).await,
            StatusCode::OK
        );
        let (_, detail) = get_json(&app, &path).await;
        assert_eq!(detail["status"], "validated");
        assert_eq!(detail["triage_note"], "check again");
        assert!(idx.get_triage_state(&fp).unwrap().is_none());

        // Adding and removing a rule still controls this finding after a note edit.
        let rule = idx
            .add_suppression_rule("rule", "review", "suppressed", "rule note")
            .unwrap();
        let (_, detail) = get_json(&app, &path).await;
        assert_eq!(detail["status"], "suppressed");
        assert_eq!(detail["triage_note"], "check again");
        assert_eq!(
            post_json(&app, &token, "/api/triage", payload("")).await,
            StatusCode::OK
        );
        let (audit, _) = idx.get_audit_log(Some(&fp), 10, 0).unwrap();
        let clear = audit.iter().find(|entry| entry.note.is_empty()).unwrap();
        assert_eq!(clear.action, "edit_note");
        assert_eq!(clear.previous_state, "suppressed");
        assert_eq!(clear.new_state, "suppressed");
        idx.delete_suppression_rule(rule).unwrap();
        let (_, detail) = get_json(&app, &path).await;
        assert_eq!(detail["status"], "validated");
        assert!(detail.get("triage_note").is_none());

        // A state decision committed after the editor loaded must survive its save.
        idx.set_triage_state(&fp, "accepted_risk", "reviewed", "set_state")
            .unwrap();
        assert_eq!(
            post_json(&app, &token, "/api/triage", payload("new context")).await,
            StatusCode::OK
        );
        let (status, note, _) = idx.get_triage_state(&fp).unwrap().unwrap();
        assert_eq!(
            (status.as_str(), note.as_str()),
            ("accepted_risk", "new context")
        );
        let (audit, _) = idx.get_audit_log(Some(&fp), 10, 0).unwrap();
        let edit = audit
            .iter()
            .find(|entry| entry.note == "new context")
            .unwrap();
        assert_eq!(edit.action, "edit_note");
        assert_eq!(edit.previous_state, "accepted_risk");
        assert_eq!(edit.new_state, "accepted_risk");
    }

    #[tokio::test]
    async fn mysql_plan_triage_exports_only_the_reviewed_site_when_it_is_absent() {
        use crate::server::models::{compute_fingerprint, compute_portable_fingerprint};
        use crate::server::triage_sync::{apply_triage_to_diags, load_triage_file_checked};

        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let app = build_router(state.clone());
        let token = session_token(&state).await;
        let table = serde_json::json!({
            "table": {"access_type":"ALL", "rows_examined_per_scan": 20_000, "filtered": 5},
        });
        let plan = serde_json::json!({"query_block": {"nested_loop": [table.clone(), table]}});
        let name = "orders.mysql-plan.json";
        let findings = {
            let mut cfg = state.config.write();
            cfg.server.triage_sync = false;
            cfg.advisory.database = true;
            crate::advisory::scan_artifact(&root.join(name), plan.to_string().as_bytes(), &cfg)
        };
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, findings[1].id);
        let fingerprint = compute_fingerprint(&findings[0]);
        assert_ne!(fingerprint, compute_fingerprint(&findings[1]));
        let previous = [findings[1].clone(), findings[0].clone()];
        store_snapshot(&state, &root, "previous", "0", &previous);
        let old_key =
            crate::server::models::legacy_advisory_fingerprint(&findings[0].id, &findings[0].path)
                .unwrap();
        let pool = state.db_pool_for(&root).unwrap();
        pool.get()
            .unwrap()
            .execute(
                "INSERT INTO scan_finding_fingerprints(scan_id, finding_index, fingerprint)
             VALUES ('previous', -1, ''), ('previous', 0, ?1), ('previous', 1, ?1)",
                [&old_key],
            )
            .unwrap();
        store_snapshot(&state, &root, "plan", "1", &findings);
        let decision = serde_json::json!({
            "target_id": target.id, "scan_id": "plan", "fingerprints": [fingerprint],
            "state": "fixed", "note": "index added",
        });
        assert_eq!(
            post_json(&app, &token, "/api/triage", decision).await,
            StatusCode::OK
        );
        for (i, expected) in ["fixed", "open"].into_iter().enumerate() {
            let (_, finding) = get_json(
                &app,
                &format!("/api/targets/{}/scans/plan/findings/{i}", target.id),
            )
            .await;
            assert_eq!(finding["triage_state"], expected);
        }
        let (_, history) = get_json(
            &app,
            &format!("/api/targets/{}/scans/plan/findings/0/history", target.id),
        )
        .await;
        assert_eq!(history[0]["scan_id"], "previous");
        assert_eq!(history[0]["finding_index"], 1);

        // A first manual export must work even when the latest scan omits the artifact.
        store_snapshot(&state, &root, "empty", "2", &[]);
        assert!(load_triage_file_checked(&root).unwrap().is_none());
        assert_eq!(
            post_json(&app, &token, "/api/triage/export", serde_json::json!({})).await,
            StatusCode::OK,
        );
        let file = load_triage_file_checked(&root).unwrap().unwrap();
        assert_eq!(file.decisions.len(), 1);
        assert_eq!(file.decisions[0].path, name);
        assert_eq!(file.decisions[0].rule_id, findings[0].id);
        assert_eq!(
            file.decisions[0].fingerprint,
            compute_portable_fingerprint(&findings[0], &root)
        );

        let other_root = dir.path().join("other");
        let mut reformatted = crate::advisory::scan_artifact(
            &other_root.join(name),
            serde_json::to_string_pretty(&plan).unwrap().as_bytes(),
            &state.config.read(),
        );
        assert_ne!(findings[0].line, reformatted[0].line);
        apply_triage_to_diags(&mut reformatted, &other_root, &file).unwrap();
        assert_eq!(reformatted[0].triage_state, "fixed");
        assert_eq!(reformatted[0].triage_note, "index added");
        assert_eq!(reformatted[1].triage_state, "open");

        let legacy =
            crate::server::models::legacy_advisory_fingerprint(&findings[0].id, name).unwrap();
        let mut file = file;
        file.decisions
            .push(crate::server::triage_sync::TriageDecision {
                fingerprint: legacy,
                state: "accepted_risk".into(),
                note: String::new(),
                rule_id: String::new(),
                path: String::new(),
            });
        apply_triage_to_diags(&mut reformatted, &other_root, &file).unwrap();
        assert_eq!(reformatted[0].triage_state, "fixed");
        assert_eq!(reformatted[1].triage_state, "accepted_risk");
    }

    #[tokio::test]
    async fn historical_performance_triage_survives_mode_switches_and_reopening() {
        use crate::patterns::FindingCategory;
        use crate::server::models::compute_fingerprint;
        use crate::server::triage_sync::{apply_triage_to_diags, load_triage_file_checked};

        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let app = build_router(state.clone());
        let token = session_token(&state).await;
        let site = |id: &str, line: usize, category| Diag {
            path: root.join("work.py").to_string_lossy().into_owned(),
            finding_id: format!("perf-{line}"),
            line,
            category,
            ..finding(id, "")
        };
        let earlier = site(
            "perf.python.http_missing_timeout",
            3,
            FindingCategory::Quality,
        );
        let old = site("perf.python.blocking_sleep", 5, FindingCategory::Quality);
        let current = site(
            "perf.python.blocking_sleep",
            7,
            FindingCategory::Performance,
        );
        let decision = |scan: &str, d: &Diag, status: &str, note: &str| {
            serde_json::json!({
                "target_id": target.id, "scan_id": scan, "fingerprints": [compute_fingerprint(d)],
                "state": status, "note": note,
            })
        };
        store_snapshot(&state, &root, "first", "1", std::slice::from_ref(&earlier));
        let body = decision("first", &earlier, "fixed", "previous review");
        assert_eq!(
            post_json(&app, &token, "/api/triage", body).await,
            StatusCode::OK
        );
        store_snapshot(&state, &root, "full", "2", std::slice::from_ref(&old));
        store_snapshot(&state, &root, "auto", "3", std::slice::from_ref(&current));
        for body in [
            decision("auto", &current, "investigating", "current review"),
            decision("full", &old, "accepted_risk", "historical review"),
            serde_json::json!({
                "target_id": target.id, "scan_id": "full",
                "fingerprints": [compute_fingerprint(&old)], "note": "updated",
            }),
        ] {
            assert_eq!(
                post_json(&app, &token, "/api/triage", body).await,
                StatusCode::OK
            );
        }
        let check_file = |expected: &str, note: &str| {
            let file = load_triage_file_checked(&root).unwrap().unwrap();
            assert_eq!(file.decisions.len(), 3);
            let mut diags = [earlier.clone(), old.clone(), current.clone()];
            let applied = apply_triage_to_diags(&mut diags, &root, &file).unwrap();
            assert_eq!(applied.decisions_applied, 3);
            assert_eq!(diags[0].triage_state, "fixed");
            assert_eq!(diags[0].triage_note, "previous review");
            assert_eq!(diags[1].triage_state, expected);
            assert_eq!(diags[1].triage_note, note);
            assert_eq!(diags[2].triage_state, "investigating");
            assert_eq!(diags[2].triage_note, "current review");
        };
        check_file("accepted_risk", "updated");
        let body = decision("full", &old, "open", "");
        assert_eq!(
            post_json(&app, &token, "/api/triage", body).await,
            StatusCode::OK
        );
        check_file("open", "");
        store_snapshot(&state, &root, "off", "4", &[]);
        assert_eq!(
            post_json(&app, &token, "/api/triage/export", serde_json::json!({})).await,
            StatusCode::OK
        );
        check_file("open", "");
    }

    #[tokio::test]
    async fn historical_triage_note_keeps_current_queue_and_scan_status() {
        let dir = tempfile::tempdir().unwrap();
        let root = project_root(dir.path(), "project");
        let state = test_state(root.clone(), 9700);
        let target = remember_target(&state.database_dir, &root, TargetTouch::Seen).unwrap();
        let old = finding("review", "");
        let fp = crate::server::models::compute_fingerprint(&old);
        store_snapshot(&state, &root, "old", "1", std::slice::from_ref(&old));
        let current = Diag {
            suppressed: true,
            ..old
        };
        store_snapshot(&state, &root, "new", "2", &[current]);
        let app = build_router(state.clone());
        let token = session_token(&state).await;
        let payload = |scan: &str| serde_json::json!({"target_id": target.id, "scan_id": scan, "fingerprints": [fp], "note": scan});

        assert_eq!(
            post_json(&app, &token, "/api/triage", payload("old")).await,
            StatusCode::OK
        );
        let (_, historical) = get_json(
            &app,
            &format!("/api/targets/{}/scans/old/findings/0", target.id),
        )
        .await;
        assert_eq!(historical["triage_state"], "open");
        let (_, queue) = get_json(&app, "/api/findings").await;
        assert_eq!(queue["findings"][0]["triage_state"], "suppressed");
        assert_eq!(queue["findings"][0]["triage_note"], "old");
        let (_, open) = get_json(&app, "/api/findings?status=open").await;
        assert_eq!(open["total"], 0);
        let (_, overview) = get_json(&app, "/api/overview").await;
        assert_eq!(overview["triage_coverage"], 1.0);

        assert_eq!(
            post_json(&app, &token, "/api/triage", payload("new")).await,
            StatusCode::OK
        );
        let idx = Indexer::from_pool("_triage", &state.db_pool_for(&root).unwrap()).unwrap();
        let (audit, _) = idx.get_audit_log(Some(&fp), 10, 0).unwrap();
        let edit = audit.iter().find(|entry| entry.note == "new").unwrap();
        assert_eq!(edit.previous_state, "suppressed");
        assert_eq!(edit.new_state, "suppressed");
    }

    #[tokio::test]
    async fn rejects_bad_host_headers() {
        let dir = tempfile::tempdir().unwrap();
        let app = build_router(test_state(dir.path().to_path_buf(), 9700));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .header("host", "evil.example:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn blocks_mutations_without_csrf_token() {
        let dir = tempfile::tempdir().unwrap();
        let app = build_router(test_state(dir.path().to_path_buf(), 9700));

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scans")
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn blocks_cross_origin_mutations_even_with_csrf_token() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path().to_path_buf(), 9700);
        let token = session_token(&state).await;
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scans")
                    .header("host", "localhost:9700")
                    .header("origin", "http://evil.example:9700")
                    .header("x-nyx-csrf", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rejects_traversal_in_file_route() {
        let dir = tempfile::tempdir().unwrap();
        let app = build_router(test_state(dir.path().to_path_buf(), 9700));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/files?path=..%2Fsecret.txt")
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn security_headers_present_on_response() {
        let dir = tempfile::tempdir().unwrap();
        let app = build_router(test_state(dir.path().to_path_buf(), 9700));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let headers = response.headers();
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY"),
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
        );
        assert_eq!(
            headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
        );
        let csp = headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("default-src 'self'"), "CSP was: {csp}");
        assert!(csp.contains("script-src 'self'"), "CSP was: {csp}");
    }

    /// Panic inside a thread that holds a write guard on the shared config lock.
    /// With `parking_lot::RwLock`, the lock must remain usable afterwards ,
    /// this is the poison-recovery contract we rely on in every route handler.
    #[tokio::test]
    async fn config_lock_survives_panic_in_write_guard() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path().to_path_buf(), 9700);

        let lock = Arc::clone(&state.config);
        let join = std::thread::spawn(move || {
            let _guard = lock.write();
            panic!("simulated handler panic while holding write lock");
        });
        assert!(join.join().is_err(), "worker thread was expected to panic");

        // A follow-up request that reads the config must still succeed.
        let app = build_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/config")
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explorer_tree_skips_symlink_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.rs");
        std::fs::write(&outside_file, "fn leaked() {}").unwrap();
        symlink(&outside_file, dir.path().join("escape.rs")).unwrap();

        let response = build_router(test_state(dir.path().to_path_buf(), 9700))
            .oneshot(
                Request::builder()
                    .uri("/api/explorer/tree")
                    .header("host", "localhost:9700")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = payload.as_array().unwrap();
        assert!(entries.iter().all(|entry| entry["name"] != "escape.rs"));
    }
}
