//! Opt-in analysis of database and infrastructure changes.

mod application;
mod cargo_build_review;
mod cargo_dependencies;
mod cargo_timings;
mod cargo_unused;
mod cloud_transfer;
mod cloud_utilization;
mod compose;
mod dockerfile;
mod index_usage;
mod json_location;
mod kubernetes;
mod openapi;
mod pg_workload;
mod postgres;
#[cfg(test)]
mod postgres_snapshot_tests;
mod query_loops;
mod query_plan;
mod rust_concurrency;
mod rust_memory;
pub(crate) mod sql_calls;
mod terraform;
mod terraform_nat_routing;
mod terraform_source;

use crate::commands::scan::{Diag, default_triage_state};
use crate::database::index::Indexer;
use crate::errors::NyxResult;
use crate::evidence::Confidence;
use crate::labels::RuleInfo;
use crate::patterns::{FindingCategory, Severity};
use crate::summary::{GlobalSummaries, PostgresQuerySite};
use crate::utils::Config;
use crate::utils::config::AdvisoryConfig;
use std::path::{Path, PathBuf};

pub(crate) const ARTIFACT_SIZE_LIMIT: &str = "advisory.artifact_size_limit";

const RULES: &[(&str, &str, &str)] = &[
    (
        ARTIFACT_SIZE_LIMIT,
        "Advisory artifact exceeds the scan size limit",
        "artifact",
    ),
    (
        "perf.python.blocking_sleep",
        "Blocking sleep in Python async execution",
        "python",
    ),
    (
        "perf.python.sync_http_in_async",
        "Synchronous HTTP call in Python async execution",
        "python",
    ),
    (
        "perf.python.http_missing_timeout",
        "Requests HTTP call has no timeout",
        "python",
    ),
    (
        "perf.python.http_client_per_iteration",
        "HTTP client is recreated inside a Python loop",
        "python",
    ),
    (
        "perf.python.http_repeated_request",
        "Python loop repeats an HTTP request with fixed inputs",
        "python",
    ),
    (
        "perf.python.eager_dict_default",
        "Dictionary default is computed before lookup",
        "python",
    ),
    (
        "perf.python.redundant_dict_lookup",
        "Python loop tests and reads the same dictionary key",
        "python",
    ),
    (
        "perf.python.http_json_double_encode",
        "HTTP client is given an already serialized JSON value",
        "python",
    ),
    (
        "perf.python.cached_deferred_result",
        "Python cache stores a coroutine or generator object",
        "python",
    ),
    (
        "perf.python.unbounded_cache",
        "Python function cache has no size limit",
        "python",
    ),
    (
        "perf.rust.await_holding_lock",
        "Rust task can suspend while holding a synchronous lock",
        "rust",
    ),
    (
        "perf.rust.blocking_in_async",
        "Blocking Rust operation runs in async code",
        "rust",
    ),
    (
        "perf.rust.redundant_buffer_clone",
        "Rust buffer is cloned for a read-only lookup",
        "rust",
    ),
    (
        "perf.rust.repeated_buffer_allocation",
        "Rust loop allocates a new scratch buffer",
        "rust",
    ),
    (
        "perf.rust.unbounded_vec_growth",
        "Rust loop grows a vector without a visible limit",
        "rust",
    ),
    (
        "perf.cargo.invalid_artifact",
        "Invalid Cargo metadata artifact",
        "cargo",
    ),
    (
        "perf.cargo.duplicate_dependency_version",
        "Cargo workspace package resolves multiple versions of a dependency",
        "cargo",
    ),
    (
        "perf.cargo.split_dependency_role",
        "Cargo dependency is used in application and build-time roles",
        "cargo",
    ),
    (
        "perf.cargo.build_review.invalid_artifact",
        "Invalid paired Cargo build review",
        "cargo",
    ),
    (
        "perf.cargo.build_review.wall_time_regression",
        "Paired cold Cargo builds took longer",
        "cargo",
    ),
    (
        "perf.cargo.timings.invalid_artifact",
        "Invalid Cargo build timings report",
        "cargo",
    ),
    (
        "perf.cargo.timings.duplicate_dependency_compile_time",
        "Multiple Cargo dependency versions incurred compilation time",
        "cargo",
    ),
    (
        "perf.cargo.timings.feature_variant_compile_time",
        "Cargo dependency compiled with multiple feature sets",
        "cargo",
    ),
    (
        "perf.cargo.timings.build_script_time",
        "Cargo build script consumed compilation or execution time",
        "cargo",
    ),
    (
        "perf.cargo.unused_dependency_invalid_artifact",
        "Invalid Cargo unused dependency evidence",
        "cargo",
    ),
    (
        "perf.cargo.unused_dependency",
        "Cargo dependency was unreferenced in observed compilations",
        "cargo",
    ),
    (
        "perf.django.query_in_loop",
        "Django query executed for each loop item",
        "python",
    ),
    (
        "postgres.duplicate-index",
        "Duplicate PostgreSQL index",
        "sql",
    ),
    (
        "postgres.composite-index",
        "Candidate composite PostgreSQL index",
        "sql",
    ),
    (
        "postgres.migration-lock",
        "PostgreSQL migration may block writes",
        "sql",
    ),
    (
        "postgres.migration-table-rewrite",
        "PostgreSQL migration may rewrite a table",
        "sql",
    ),
    (
        "postgres.migration-dropped-column",
        "PostgreSQL migration drops a column still referenced by a query",
        "sql",
    ),
    (
        "postgres.migration-transaction-statement",
        "PostgreSQL migration statement is forbidden in a transaction block",
        "sql",
    ),
    (
        "postgres.plan.invalid_artifact",
        "Invalid PostgreSQL query plan artifact",
        "sql",
    ),
    (
        "postgres.plan.row_estimate_error",
        "PostgreSQL row estimate differs from execution",
        "sql",
    ),
    (
        "postgres.plan.selective_filter",
        "PostgreSQL scan discards most rows",
        "sql",
    ),
    (
        "postgres.plan.sort_spill",
        "PostgreSQL sort used disk",
        "sql",
    ),
    (
        "postgres.plan.hash_batches",
        "PostgreSQL hash operation ran in multiple batches",
        "sql",
    ),
    (
        "postgres.workload.invalid_artifact",
        "Invalid PostgreSQL workload artifact",
        "sql",
    ),
    (
        "postgres.workload.execution_hotspot",
        "Statement accounts for a large share of observed PostgreSQL execution time",
        "sql",
    ),
    (
        "postgres.workload.temporary_io",
        "Statement writes substantial PostgreSQL temporary data",
        "sql",
    ),
    (
        "postgres.workload.repeated_planning",
        "PostgreSQL statement spends substantial time planning",
        "sql",
    ),
    (
        "postgres.workload.execution_regression",
        "Mean PostgreSQL statement execution time increased",
        "sql",
    ),
    (
        "postgres.index_usage.invalid_artifact",
        "Invalid PostgreSQL index usage artifact",
        "sql",
    ),
    (
        "postgres.index_usage.unused_index",
        "PostgreSQL index had no scans in the observed workload",
        "sql",
    ),
    (
        "terraform.reliability.invalid_plan",
        "Invalid Terraform plan artifact",
        "terraform",
    ),
    (
        "terraform.reliability.incomplete_plan",
        "Incomplete Terraform plan",
        "terraform",
    ),
    (
        "terraform.reliability.stateful_delete",
        "Terraform plan deletes a stateful resource",
        "terraform",
    ),
    (
        "terraform.reliability.stateful_replace",
        "Terraform plan replaces a stateful resource",
        "terraform",
    ),
    (
        "terraform.reliability.reduced_protection",
        "Terraform plan reduces data protection",
        "terraform",
    ),
    (
        "terraform.cost.capacity_change",
        "Terraform plan changes a resource cost driver",
        "terraform",
    ),
    (
        "terraform.reliability.rds_backups_disabled",
        "RDS automated backups are disabled",
        "terraform",
    ),
    (
        "terraform.reliability.dynamodb_pitr_disabled",
        "DynamoDB point-in-time recovery is disabled",
        "terraform",
    ),
    (
        "terraform.cost.ebs_gp2",
        "EBS volume is configured to use gp2",
        "terraform",
    ),
    (
        "cloud.aws.invalid_artifact",
        "Invalid AWS utilization artifact",
        "aws",
    ),
    (
        "cloud.aws.ec2_idle_candidate",
        "EC2 instance shows low observed utilization",
        "aws",
    ),
    (
        "cloud.aws.ebs_gp3_iops_headroom",
        "EBS volume shows provisioned IOPS headroom",
        "aws",
    ),
    (
        "cloud.aws.asg_min_capacity_review",
        "EC2 Auto Scaling group stays at its minimum with low CPU utilization",
        "aws",
    ),
    (
        "cloud.aws.asg_max_capacity_review",
        "EC2 Auto Scaling group sustains high CPU at its maximum",
        "aws",
    ),
    (
        "cloud.aws.nat_gateway_endpoint_candidate",
        "Observed AWS service traffic can be reviewed for a gateway endpoint route",
        "aws",
    ),
    (
        "terraform.cost.cross_az_nat_routing",
        "Terraform routes through a different Availability Zone despite a same-zone NAT gateway",
        "terraform",
    ),
    (
        "kubernetes.deployment.zero_rollout_budget",
        "Deployment rolling update has no rollout budget",
        "kubernetes",
    ),
    (
        "kubernetes.deployment.invalid_progress_deadline",
        "Deployment progress deadline does not exceed minimum ready time",
        "kubernetes",
    ),
    (
        "kubernetes.workload.selector_mismatch",
        "Workload selector does not match Pod template labels",
        "kubernetes",
    ),
    (
        "kubernetes.cronjob.manual_selector",
        "Kubernetes CronJob specifies a manual selector",
        "kubernetes",
    ),
    (
        "kubernetes.workload.missing_readiness_probe",
        "Workload container with ports has no readiness probe",
        "kubernetes",
    ),
    (
        "kubernetes.resources.request_exceeds_limit",
        "Kubernetes resource request exceeds limit",
        "kubernetes",
    ),
    (
        "docker.runtime.root_user",
        "Docker image defaults to the root user",
        "dockerfile",
    ),
    (
        "docker.runtime.shell_form",
        "Docker startup command uses shell form",
        "dockerfile",
    ),
    (
        "docker.build.dependency_cache",
        "Docker dependency install follows a full-context copy",
        "dockerfile",
    ),
    (
        "openapi.compat.invalid_artifact",
        "Invalid OpenAPI contract comparison",
        "openapi",
    ),
    (
        "openapi.compat.operation_removed",
        "OpenAPI operation removed",
        "openapi",
    ),
    (
        "openapi.compat.request_parameter_required",
        "OpenAPI request parameter became required",
        "openapi",
    ),
    (
        "openapi.compat.request_body_required",
        "OpenAPI request body became required",
        "openapi",
    ),
    (
        "openapi.compat.request_property_required",
        "OpenAPI request property became required",
        "openapi",
    ),
    (
        "openapi.compat.request_media_type_removed",
        "OpenAPI request media type removed",
        "openapi",
    ),
    (
        "openapi.compat.request_enum_narrowed",
        "OpenAPI request enum accepts fewer values",
        "openapi",
    ),
    (
        "openapi.compat.success_response_removed",
        "OpenAPI success response removed",
        "openapi",
    ),
    (
        "openapi.compat.response_media_type_removed",
        "OpenAPI success response media type removed",
        "openapi",
    ),
    (
        "openapi.consumer.invalid_case",
        "Invalid OpenAPI consumer case",
        "openapi",
    ),
    (
        "openapi.consumer.operation_removed",
        "OpenAPI operation used by a consumer was removed",
        "openapi",
    ),
    (
        "openapi.consumer.request_incompatible",
        "Proposed OpenAPI contract rejects a consumer request",
        "openapi",
    ),
    (
        "openapi.consumer.response_incompatible",
        "Proposed OpenAPI response no longer meets a consumer expectation",
        "openapi",
    ),
];

pub(crate) fn is_domain_rule(id: &str) -> bool {
    rule_title(id).is_some()
}

pub(crate) fn rule_title(id: &str) -> Option<&'static str> {
    RULES
        .iter()
        .find_map(|&(rule, title, _)| (rule == id).then_some(title))
}

pub(crate) fn rule_setting(id: &str) -> Option<&'static str> {
    RULES
        .iter()
        .find(|&&(rule, _, _)| rule == id)
        .map(|&(_, _, language)| {
            if id == ARTIFACT_SIZE_LIMIT {
                "advisory"
            } else if matches!(language, "terraform" | "kubernetes" | "dockerfile" | "aws") {
                "advisory.infrastructure"
            } else if id.starts_with("perf.python.")
                || id.starts_with("perf.rust.")
                || language == "cargo"
            {
                "advisory.performance"
            } else if language == "openapi" {
                "advisory.apis"
            } else {
                "advisory.database"
            }
        })
}

pub(crate) fn rule_catalog() -> impl Iterator<Item = RuleInfo> {
    RULES.iter().map(|&(id, title, language)| RuleInfo {
        required_setting: rule_setting(id),
        id: id.into(),
        title: title.into(),
        language: language.into(),
        kind: "advisory".into(),
        cap: String::new(),
        cap_bits: 0,
        matchers: Vec::new(),
        case_sensitive: false,
        is_custom: false,
        is_gated: false,
        is_class: false,
        emission_active: true,
        enabled: false,
    })
}

pub(crate) fn scan_source(
    root: tree_sitter::Node<'_>,
    bytes: &[u8],
    path: &Path,
    lang: &str,
    cfg: &Config,
) -> Vec<Diag> {
    if Severity::Low > cfg.scanner.min_severity {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if cfg.advisory.infrastructure
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_dockerfile)
    {
        findings.extend(dockerfile::scan(path, bytes));
    }
    if cfg.advisory.database {
        findings.extend(query_loops::scan(root, bytes, path, lang));
    }
    if cfg.advisory.performance {
        match lang {
            "python" => findings.extend(application::scan(root, bytes, path, lang)),
            "rust" => {
                findings.extend(rust_memory::scan(root, bytes, path, lang));
                findings.extend(rust_concurrency::scan(root, bytes, path, lang));
            }
            _ => {}
        }
    }
    enabled_findings(findings, cfg)
}

pub(crate) fn scan_artifact(path: &Path, bytes: &[u8], cfg: &Config) -> Vec<Diag> {
    if Severity::Low > cfg.scanner.min_severity {
        return Vec::new();
    }
    let Some(file) = path.file_name().and_then(|file| file.to_str()) else {
        return Vec::new();
    };
    if let Some(scan) = saved_artifact_scanner(file, &cfg.advisory) {
        return enabled_findings(scan(path, bytes), cfg);
    }
    if cfg.advisory.infrastructure && is_dockerfile(file) {
        return enabled_findings(dockerfile::scan(path, bytes), cfg);
    }
    if cfg.advisory.infrastructure
        && path.extension().is_some_and(|ext| {
            ["yaml", "yml", "json"]
                .iter()
                .any(|kind| ext.eq_ignore_ascii_case(kind))
        })
    {
        return enabled_findings(kubernetes::scan(path, bytes), cfg);
    }
    Vec::new()
}

type ArtifactScanner = fn(&Path, &[u8]) -> Vec<Diag>;

fn saved_artifact_scanner(file: &str, cfg: &AdvisoryConfig) -> Option<ArtifactScanner> {
    let domains: &[(bool, &[(&str, ArtifactScanner)])] = &[
        (
            cfg.infrastructure,
            &[
                (".tfplan.json", terraform::scan),
                (".aws-utilization.json", cloud_utilization::scan),
                (".aws-transfer.json", cloud_transfer::scan),
            ],
        ),
        (
            cfg.database,
            &[
                (".pg-plan.json", query_plan::scan),
                (".pg-workload.json", pg_workload::scan),
                (".pg-index-stats.json", index_usage::scan),
            ],
        ),
        (
            cfg.performance,
            &[
                (".cargo-metadata.json", cargo_dependencies::scan),
                (".cargo-build-review.json", cargo_build_review::scan),
                (".cargo-timings.html", cargo_timings::scan),
                (".cargo-unused.json", cargo_unused::scan),
            ],
        ),
        (cfg.apis, &[(".openapi-review.json", openapi::scan)]),
    ];
    domains
        .iter()
        .filter(|(enabled, _)| *enabled)
        .flat_map(|(_, scanners)| *scanners)
        .find_map(|(suffix, scan)| file.ends_with(suffix).then_some(*scan))
}

pub(crate) fn artifact_size_limit_diagnostic(
    path: &Path,
    file_bytes: u64,
    max_file_size_mb: u64,
    cfg: &AdvisoryConfig,
) -> Option<Diag> {
    saved_artifact_scanner(path.file_name()?.to_str()?, cfg)?;
    Some(diagnostic(
        path,
        1,
        1,
        ARTIFACT_SIZE_LIMIT,
        Confidence::High,
        format!(
            "Skipped advisory artifact of {file_bytes} bytes because it exceeds the {max_file_size_mb} MiB scan limit. Raise scanner.max_file_size_mb to review it."
        ),
    ))
}

fn is_dockerfile(filename: &str) -> bool {
    let filename = filename.to_ascii_lowercase();
    filename == "dockerfile"
        || filename == "containerfile"
        || (!filename.ends_with(".dockerignore")
            && (filename.starts_with("dockerfile.")
                || filename.starts_with("containerfile.")
                || filename.ends_with(".dockerfile")
                || filename.ends_with(".containerfile")))
}

pub(crate) struct PostgresSummarySnapshot<'a> {
    pub summaries: &'a GlobalSummaries,
    pub file_hash: &'a dyn Fn(&Path) -> Option<blake3::Hash>,
}

impl PostgresSummarySnapshot<'_> {
    fn matches(&self, path: &Path, hash: blake3::Hash) -> bool {
        let matches = (self.file_hash)(path) == Some(hash);
        if !matches {
            tracing::warn!(path = %path.display(), "could not verify PostgreSQL analysis input against pass 1");
        }
        matches
    }
}

pub(crate) fn add_project_advisories(
    findings: &mut Vec<Diag>,
    files: &[PathBuf],
    cfg: &Config,
    index: Option<&Indexer>,
    snapshot: Option<PostgresSummarySnapshot<'_>>,
) -> NyxResult<()> {
    findings.extend(scan_postgres(files, cfg, index, snapshot)?);
    if cfg.advisory.infrastructure && Severity::Low <= cfg.scanner.min_severity {
        findings.extend(enabled_findings(scan_terraform_source(files, index)?, cfg));
        // Runtime findings are cached by Dockerfile. Apply project platform
        // context to the assembled results on each scan.
        if findings
            .iter()
            .any(|finding| dockerfile::is_runtime_rule(&finding.id))
        {
            let wasi_builds = compose::wasi_only_dockerfiles(files);
            if !wasi_builds.is_empty() {
                findings.retain(|finding| {
                    !dockerfile::is_runtime_rule(&finding.id)
                        || !std::fs::canonicalize(&finding.path)
                            .is_ok_and(|path| wasi_builds.contains(&path))
                });
            }
        }
    }
    Ok(())
}

fn scan_terraform_source(files: &[PathBuf], index: Option<&Indexer>) -> NyxResult<Vec<Diag>> {
    let mut paths: Vec<_> = files
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    !name.starts_with('.') && (name.ends_with(".tf") || name.ends_with(".tf.json"))
                })
        })
        .collect();
    paths.sort_unstable();
    paths.dedup();
    if paths.is_empty() {
        return Ok(Vec::new());
    }

    let mut sources = Vec::with_capacity(paths.len());
    let mut fingerprint = blake3::Hasher::new();
    fingerprint.update(env!("NYX_SOURCE_ID").as_bytes());
    for path in paths {
        // Keep unreadable or non-UTF-8 files in the module inventory. Native
        // syntax parsing will mark that module incomplete.
        let source = match std::fs::read_to_string(path) {
            Ok(source) => source,
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "could not read Terraform source input");
                "\0".into()
            }
        };
        let label = path.as_os_str().as_encoded_bytes();
        fingerprint.update(&(label.len() as u64).to_le_bytes());
        fingerprint.update(label);
        fingerprint.update(blake3::hash(source.as_bytes()).as_bytes());
        sources.push((path.as_path(), source));
    }
    let fingerprint = fingerprint.finalize();
    cached_project_findings(index, "terraform-source", &fingerprint, || {
        let inputs: Vec<_> = sources
            .iter()
            .map(|(path, source)| (*path, source.as_str()))
            .collect();
        terraform_source::scan(&inputs)
    })
}

/// Run once per project because a query's advice depends on other SQL files.
/// Use the discovered paths so ignore rules and single-file scans stay in scope.
/// Validate SQL and application inputs against any pass-1 summary snapshot
/// before consulting the project cache.
fn scan_postgres(
    files: &[PathBuf],
    cfg: &Config,
    index: Option<&Indexer>,
    snapshot: Option<PostgresSummarySnapshot<'_>>,
) -> NyxResult<Vec<Diag>> {
    if !cfg.advisory.database || Severity::Low > cfg.scanner.min_severity {
        return Ok(Vec::new());
    }
    let mut paths: Vec<_> = files
        .iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"))
        })
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let mut sources = Vec::with_capacity(paths.len());
    let mut fingerprint = blake3::Hasher::new();
    fingerprint.update(env!("NYX_SOURCE_ID").as_bytes());
    for path in paths {
        match std::fs::read_to_string(path) {
            Ok(source) => {
                let hash = blake3::hash(source.as_bytes());
                if let Some(snapshot) = &snapshot
                    && !snapshot.matches(path, hash)
                {
                    return Ok(Vec::new());
                }
                let path = path.to_string_lossy();
                fingerprint.update(&(path.len() as u64).to_le_bytes());
                fingerprint.update(path.as_bytes());
                fingerprint.update(hash.as_bytes());
                sources.push((path, source));
            }
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "could not read PostgreSQL analysis input");
                // Incomplete inputs can conceal a migration that supplies an index.
                return Ok(Vec::new());
            }
        }
    }
    if sources.is_empty() {
        return Ok(Vec::new());
    }

    let mut query_calls = Vec::new();
    if let Some(snapshot) = &snapshot {
        // Rust is currently the only application language that exports
        // PostgreSQL query sites. Verify files with no previous sites as well,
        // since an edit can introduce a query into an existing file.
        for path in files
            .iter()
            .filter(|path| crate::utils::ext::lowercase_ext(path) == Some("rs"))
        {
            let bytes = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::warn!(%error, path = %path.display(), "could not read PostgreSQL analysis input");
                    return Ok(Vec::new());
                }
            };
            if !snapshot.matches(path, blake3::hash(&bytes)) {
                return Ok(Vec::new());
            }
        }
        query_calls = collect_sql_calls(snapshot.summaries, |path| {
            (snapshot.file_hash)(path).is_some()
        });
    }
    query_calls.sort_unstable();
    query_calls.dedup();
    let mut sites = Vec::with_capacity(query_calls.len());
    fingerprint.update(b"application-query-sites");
    for (path, query) in query_calls {
        fingerprint.update(&(path.len() as u64).to_le_bytes());
        fingerprint.update(path.as_bytes());
        fingerprint.update(&(query.line as u64).to_le_bytes());
        fingerprint.update(&(query.col as u64).to_le_bytes());
        fingerprint.update(blake3::hash(query.sql.as_bytes()).as_bytes());
        sites.push(postgres::QuerySite {
            path,
            line: query.line,
            sql: &query.sql,
        });
    }
    let fingerprint = fingerprint.finalize();
    let findings = cached_project_findings(index, "postgres", &fingerprint, || {
        let inputs: Vec<_> = sources
            .iter()
            .map(|(path, source)| (path.as_ref(), source.as_str()))
            .collect();
        postgres::analyze_with_queries(&inputs, &sites)
            .into_iter()
            .map(|finding| {
                let confidence = if finding.rule_id == "postgres.composite-index" {
                    Confidence::Medium
                } else {
                    Confidence::High
                };
                let mut diag = diagnostic(
                    Path::new(&finding.path),
                    finding.line,
                    1,
                    finding.rule_id,
                    confidence,
                    finding.message,
                );
                if let Some(suggestion) = finding.suggestion {
                    diag.labels.push(("Review".into(), suggestion));
                }
                diag
            })
            .collect()
    })?;
    Ok(enabled_findings(findings, cfg))
}

fn cached_project_findings(
    index: Option<&Indexer>,
    analyzer: &str,
    fingerprint: &blake3::Hash,
    analyze: impl FnOnce() -> Vec<Diag>,
) -> NyxResult<Vec<Diag>> {
    if let Some(index) = index
        && let Some(payload) = index.load_project_analysis(analyzer, fingerprint.as_bytes())?
        && let Ok(findings) = rmp_serde::from_slice(&payload)
    {
        return Ok(findings);
    }
    let findings = analyze();
    if let Some(index) = index {
        let payload = rmp_serde::to_vec_named(&findings)
            .map_err(|error| format!("could not serialize {analyzer} findings: {error}"))?;
        index.store_project_analysis(analyzer, fingerprint.as_bytes(), &payload)?;
    }
    Ok(findings)
}

fn collect_sql_calls(
    summaries: &GlobalSummaries,
    eligible: impl Fn(&Path) -> bool,
) -> Vec<(&str, &PostgresQuerySite)> {
    summaries
        .iter()
        .flat_map(|(_, summary)| {
            let eligible =
                !summary.postgres_queries.is_empty() && eligible(Path::new(&summary.file_path));
            summary
                .postgres_queries
                .iter()
                .filter_map(move |query| eligible.then_some((summary.file_path.as_str(), query)))
        })
        .collect()
}

fn enabled_findings(mut findings: Vec<Diag>, cfg: &Config) -> Vec<Diag> {
    findings.retain(|finding| !cfg.analysis.disabled_rules.contains(&finding.id));
    findings
}

fn diagnostic(
    path: &Path,
    line: usize,
    col: usize,
    id: &str,
    confidence: Confidence,
    message: impl Into<String>,
) -> Diag {
    Diag {
        path: path.to_string_lossy().into_owned(),
        line,
        col,
        severity: Severity::Low,
        id: id.into(),
        category: FindingCategory::Quality,
        path_validated: false,
        guard_kind: None,
        message: Some(message.into()),
        labels: Vec::new(),
        confidence: Some(confidence),
        evidence: None,
        rank_score: None,
        rank_reason: None,
        exposure: None,
        suppressed: false,
        suppression: None,
        triage_state: default_triage_state(),
        triage_note: String::new(),
        rollup: None,
        finding_id: String::new(),
        alternative_finding_ids: Vec::new(),
        stable_hash: 0,
    }
}
