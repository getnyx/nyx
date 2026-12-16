//! Source, project and saved-report advisories.

mod application;
pub(crate) use application::{PythonDatabase, PythonReadSites, PythonReads};
mod cargo_build_review;
mod cargo_dependencies;
mod cargo_timings;
mod cargo_unused;
mod cloud_transfer;
mod cloud_utilization;
mod compose;
mod dockerfile;
pub(crate) mod github_workflow;
mod index_usage;
mod json_location;
mod kubernetes;
mod mysql_analyze;
mod mysql_compare;
mod mysql_plan;
mod openapi;
mod pg_workload;
mod postgres;
#[cfg(test)]
mod postgres_snapshot_tests;
pub(crate) mod query_loops;
mod query_plan;
pub(crate) mod rust_concurrency;
pub(crate) mod rust_memory;
pub(crate) mod sql_calls;
mod sql_queries;
mod sqlite_plan;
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
use crate::utils::config::{AdvisoryConfig, AnalysisMode, PerformanceMode};
use std::path::{Path, PathBuf};

pub(crate) const ARTIFACT_SIZE_LIMIT: &str = "advisory.artifact_size_limit";

/// A rule's review domain is independent of its language and historical ID.
/// In particular, the Django query rule remains part of database review.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Review {
    AnyArtifact,
    Database,
    DatabaseCfg,
    Infrastructure,
    Apis,
    AutomaticPerformance,
    FullPerformance,
    FullPerformanceCfg,
}

impl Review {
    fn setting(self) -> &'static str {
        match self {
            Self::AnyArtifact => "advisory",
            Self::Database | Self::DatabaseCfg => "advisory.database",
            Self::Infrastructure => "advisory.infrastructure",
            Self::Apis => "advisory.apis",
            Self::AutomaticPerformance | Self::FullPerformance | Self::FullPerformanceCfg => {
                "advisory.performance"
            }
        }
    }

    fn enabled(self, cfg: &AdvisoryConfig) -> bool {
        match self {
            Self::AnyArtifact => {
                cfg.database
                    || cfg.infrastructure
                    || cfg.apis
                    || cfg.performance == PerformanceMode::Full
            }
            Self::Database | Self::DatabaseCfg => cfg.database,
            Self::Infrastructure => cfg.infrastructure,
            Self::Apis => cfg.apis,
            Self::AutomaticPerformance => cfg.performance != PerformanceMode::Off,
            Self::FullPerformance | Self::FullPerformanceCfg => {
                cfg.performance == PerformanceMode::Full
            }
        }
    }

    fn performance_tier(self) -> Option<&'static str> {
        match self {
            Self::AutomaticPerformance => Some("auto"),
            Self::FullPerformance | Self::FullPerformanceCfg => Some("full"),
            _ => None,
        }
    }
}

const RULES: &[(&str, &str, &str, Review)] = &[
    (
        ARTIFACT_SIZE_LIMIT,
        "Advisory artifact exceeds the scan size limit",
        "artifact",
        Review::AnyArtifact,
    ),
    (
        "perf.python.blocking_sleep",
        "Blocking sleep in Python async execution",
        "python",
        Review::AutomaticPerformance,
    ),
    (
        "perf.python.sync_http_in_async",
        "Synchronous HTTP call in Python async execution",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.http_missing_timeout",
        "Requests HTTP call has no timeout",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.http_client_per_iteration",
        "HTTP client is recreated inside a Python loop",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.http_repeated_request",
        "Python loop repeats an HTTP request with fixed inputs",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.sequential_await",
        "Python loop awaits file reads one at a time",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.python.http_request_in_loop",
        "Python loop issues an HTTP read for each item",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.python.eager_dict_default",
        "Dictionary default is computed before lookup",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.redundant_dict_lookup",
        "Python loop tests and reads the same dictionary key",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.http_json_double_encode",
        "HTTP client is given an already serialized JSON value",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.cached_deferred_result",
        "Python cache stores a coroutine or generator object",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.unbounded_cache",
        "Python function cache has no size limit",
        "python",
        Review::FullPerformance,
    ),
    (
        "perf.python.overlapping_recursion",
        "Python recursive calls revisit the same arguments",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.python.repeated_linear_search",
        "Python loop repeatedly scans an unchanged sequence",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.python.invariant_computation",
        "Python loop repeats a computation with unchanged inputs",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.python.repeated_allocation",
        "Python loop repeatedly allocates reusable storage",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.python.growing_concatenation",
        "Python loop repeatedly copies a growing sequence",
        "python",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.overlapping_recursion",
        "JavaScript recursive calls revisit the same arguments",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.repeated_linear_search",
        "JavaScript loop repeatedly scans an unchanged array",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.invariant_computation",
        "JavaScript loop repeats an array reduction with unchanged inputs",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.repeated_allocation",
        "JavaScript loop copies an array for a read",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.growing_concatenation",
        "JavaScript loop repeatedly copies a growing array",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.sequential_await",
        "JavaScript loop awaits file reads one at a time",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.http_request_in_loop",
        "JavaScript loop issues an HTTP read for each item",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.blocking_in_async",
        "JavaScript synchronous file operation can block the event loop",
        "javascript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.javascript.query_in_loop",
        "JavaScript loop executes a database read for each item",
        "javascript",
        Review::DatabaseCfg,
    ),
    (
        "perf.typescript.overlapping_recursion",
        "TypeScript recursive calls revisit the same arguments",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.repeated_linear_search",
        "TypeScript loop repeatedly scans an unchanged array",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.invariant_computation",
        "TypeScript loop repeats an array reduction with unchanged inputs",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.repeated_allocation",
        "TypeScript loop copies an array for a read",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.growing_concatenation",
        "TypeScript loop repeatedly copies a growing array",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.sequential_await",
        "TypeScript loop awaits file reads one at a time",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.http_request_in_loop",
        "TypeScript loop issues an HTTP read for each item",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.blocking_in_async",
        "TypeScript synchronous file operation can block the event loop",
        "typescript",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.typescript.query_in_loop",
        "TypeScript loop executes a database read for each item",
        "typescript",
        Review::DatabaseCfg,
    ),
    (
        "perf.go.repeated_linear_search",
        "Go loop repeatedly scans an unchanged slice",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.invariant_computation",
        "Go loop repeats an invariant calculation",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.repeated_allocation",
        "Go loop clones a slice for a read",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.growing_concatenation",
        "Go loop rebuilds a growing string",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.overlapping_recursion",
        "Go recursive calls revisit the same arguments",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.unbounded_goroutines",
        "Go loop starts one goroutine per item without a visible limit",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.sequential_read",
        "Go loop processes file reads one at a time",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.http_request_in_loop",
        "Go loop issues an HTTP read for each item",
        "go",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.go.query_in_loop",
        "Go loop executes a database read for each item",
        "go",
        Review::DatabaseCfg,
    ),
    (
        "perf.java.repeated_linear_search",
        "Java loop repeatedly scans a list or array",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.invariant_computation",
        "Java loop repeats an invariant calculation",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.repeated_allocation",
        "Java loop copies an input for a read",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.growing_concatenation",
        "Java loop rebuilds a growing string",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.overlapping_recursion",
        "Java recursive calls revisit the same arguments",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.unbounded_tasks",
        "Java loop submits a task per item without a visible limit",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.sequential_read",
        "Java loop processes file reads one at a time",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.http_request_in_loop",
        "Java loop issues an HTTP read for each item",
        "java",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.java.query_in_loop",
        "Java loop executes a database read for each item",
        "java",
        Review::DatabaseCfg,
    ),
    (
        "perf.php.repeated_linear_search",
        "PHP loop repeatedly scans an unchanged array",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.invariant_computation",
        "PHP loop repeats an array reduction with unchanged inputs",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.repeated_allocation",
        "PHP loop repeatedly copies an array for a read",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.growing_concatenation",
        "PHP loop repeatedly rebuilds a growing array",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.overlapping_recursion",
        "PHP recursive calls revisit the same arguments",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.sequential_read",
        "PHP loop processes file reads one at a time",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.http_request_in_loop",
        "PHP loop issues an HTTP read for each item",
        "php",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.php.query_in_loop",
        "PHP loop executes a database read for each item",
        "php",
        Review::DatabaseCfg,
    ),
    (
        "perf.ruby.repeated_linear_search",
        "Ruby loop repeatedly scans an unchanged array",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.invariant_computation",
        "Ruby loop repeats an array reduction with unchanged inputs",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.repeated_allocation",
        "Ruby loop repeatedly copies an array for a read",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.growing_concatenation",
        "Ruby loop repeatedly rebuilds a growing array",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.overlapping_recursion",
        "Ruby recursive calls revisit the same arguments",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.unbounded_threads",
        "Ruby loop starts a thread per item without a visible limit",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.sequential_read",
        "Ruby loop processes file reads one at a time",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.http_request_in_loop",
        "Ruby loop issues an HTTP read for each item",
        "ruby",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.ruby.query_in_loop",
        "Ruby loop executes a database read for each item",
        "ruby",
        Review::DatabaseCfg,
    ),
    (
        "perf.cpp.repeated_linear_search",
        "C++ loop repeatedly scans an unchanged container",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.invariant_computation",
        "C++ loop repeats a reduction over unchanged elements",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.repeated_allocation",
        "C++ loop copies a container for a read-only operation",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.growing_concatenation",
        "C++ loop rebuilds a growing string",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.unbounded_threads",
        "C++ loop starts a thread per item without a visible limit",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.overlapping_recursion",
        "C++ recursive calls revisit the same arguments",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.sequential_read",
        "C++ loop opens files for reading one at a time",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.http_request_in_loop",
        "C++ loop performs an HTTP read per item",
        "cpp",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cpp.query_in_loop",
        "C++ loop steps a SQLite lookup per item",
        "cpp",
        Review::DatabaseCfg,
    ),
    (
        "perf.c.repeated_linear_search",
        "C loop repeatedly scans an unchanged byte sequence",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.invariant_computation",
        "C loop recomputes an unchanged string length",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.repeated_allocation",
        "C loop repeatedly allocates temporary storage",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.growing_concatenation",
        "C loop rescans a growing string on each append",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.overlapping_recursion",
        "C recursive calls revisit the same arguments",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.unbounded_threads",
        "C loop attempts to start a thread per item without a visible limit",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.sequential_read",
        "C loop opens files for reading one at a time",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.http_request_in_loop",
        "C loop issues an HTTP read for each item",
        "c",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.c.query_in_loop",
        "C loop steps a SQLite query for each item",
        "c",
        Review::DatabaseCfg,
    ),
    (
        "perf.rust.await_holding_lock",
        "Rust task can suspend while holding a synchronous lock",
        "rust",
        Review::FullPerformance,
    ),
    (
        "perf.rust.blocking_in_async",
        "Blocking Rust operation runs in async code",
        "rust",
        Review::FullPerformance,
    ),
    (
        "perf.rust.redundant_buffer_clone",
        "Rust buffer is cloned for a read-only lookup",
        "rust",
        // Real-project validation produced too few independent sites to promote.
        Review::FullPerformance,
    ),
    (
        "perf.rust.repeated_buffer_allocation",
        "Rust loop allocates a new scratch buffer",
        "rust",
        Review::FullPerformance,
    ),
    (
        "perf.rust.unbounded_vec_growth",
        "Rust loop grows a vector without a visible limit",
        "rust",
        Review::FullPerformance,
    ),
    (
        "perf.rust.overlapping_recursion",
        "Rust recursive calls revisit the same arguments",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.rust.repeated_linear_search",
        "Rust loop repeatedly scans an unchanged sequence",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.rust.invariant_computation",
        "Rust loop repeats a computation with unchanged inputs",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.rust.repeated_allocation",
        "Rust loop repeatedly allocates reusable storage",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.rust.growing_concatenation",
        "Rust loop repeatedly copies a growing string",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.rust.sequential_await",
        "Rust loop awaits file reads one at a time",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.rust.http_request_in_loop",
        "Rust loop issues an HTTP read for each item",
        "rust",
        Review::FullPerformanceCfg,
    ),
    (
        "perf.cargo.invalid_artifact",
        "Invalid Cargo metadata artifact",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.duplicate_dependency_version",
        "Cargo workspace package resolves multiple versions of a dependency",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.split_dependency_role",
        "Cargo dependency is used in application and build-time roles",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.build_review.invalid_artifact",
        "Invalid paired Cargo build review",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.build_review.wall_time_regression",
        "Paired cold Cargo builds took longer",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.timings.invalid_artifact",
        "Invalid Cargo build timings report",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.timings.duplicate_dependency_compile_time",
        "Multiple Cargo dependency versions incurred compilation time",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.timings.feature_variant_compile_time",
        "Cargo dependency compiled with multiple feature sets",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.timings.build_script_time",
        "Cargo build script consumed compilation or execution time",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.unused_dependency_invalid_artifact",
        "Invalid Cargo unused dependency evidence",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.cargo.unused_dependency",
        "Cargo dependency was unreferenced in observed compilations",
        "cargo",
        Review::FullPerformance,
    ),
    (
        "perf.django.query_in_loop",
        "Django query executed for each loop item",
        "python",
        Review::Database,
    ),
    (
        "perf.python.query_in_loop",
        "Python loop executes a database read for each item",
        "python",
        Review::DatabaseCfg,
    ),
    (
        "perf.rust.query_in_loop",
        "Rust loop executes a database read for each item",
        "rust",
        Review::DatabaseCfg,
    ),
    (
        "postgres.duplicate-index",
        "Duplicate PostgreSQL index",
        "sql",
        Review::Database,
    ),
    (
        "postgres.composite-index",
        "Candidate composite PostgreSQL index",
        "sql",
        Review::Database,
    ),
    (
        "postgres.migration-lock",
        "PostgreSQL migration may block writes",
        "sql",
        Review::Database,
    ),
    (
        "postgres.migration-table-rewrite",
        "PostgreSQL migration may rewrite a table",
        "sql",
        Review::Database,
    ),
    (
        "postgres.migration-dropped-column",
        "PostgreSQL migration drops a column still referenced by a query",
        "sql",
        Review::Database,
    ),
    (
        "postgres.migration-transaction-statement",
        "PostgreSQL migration statement is forbidden in a transaction block",
        "sql",
        Review::Database,
    ),
    (
        sql_queries::OFFSET,
        "SQL pagination skips a large number of rows",
        "sql",
        Review::Database,
    ),
    (
        sql_queries::RANDOM,
        "SQL query orders rows randomly before limiting the result",
        "sql",
        Review::Database,
    ),
    (
        sqlite_plan::INVALID,
        "Invalid SQLite query plan artifact",
        "sql",
        Review::Database,
    ),
    (
        sqlite_plan::SORT,
        "SQLite plans a temporary B-tree",
        "sql",
        Review::Database,
    ),
    (
        sqlite_plan::AUTO_INDEX,
        "SQLite plans a statement-local automatic index",
        "sql",
        Review::Database,
    ),
    (
        mysql_analyze::INVALID,
        "Invalid MySQL execution timing report",
        "sql",
        Review::Database,
    ),
    (
        mysql_analyze::SLOW_SCAN,
        "Measured MySQL table scan time",
        "sql",
        Review::Database,
    ),
    (
        mysql_compare::INVALID,
        "Invalid MySQL query plan comparison",
        "sql",
        Review::Database,
    ),
    (
        mysql_compare::LOST,
        "MySQL switched from indexed access to a large full scan",
        "sql",
        Review::Database,
    ),
    (
        mysql_plan::CANDIDATE,
        "MySQL lists candidate indexes but plans a selective full scan",
        "sql",
        Review::Database,
    ),
    (
        mysql_plan::INVALID,
        "Invalid MySQL query plan artifact",
        "sql",
        Review::Database,
    ),
    (
        mysql_plan::FULL_SCAN,
        "MySQL estimates that few rows pass a full table scan",
        "sql",
        Review::Database,
    ),
    (
        "postgres.plan.invalid_artifact",
        "Invalid PostgreSQL query plan artifact",
        "sql",
        Review::Database,
    ),
    (
        "postgres.plan.row_estimate_error",
        "PostgreSQL row estimate differs from execution",
        "sql",
        Review::Database,
    ),
    (
        "postgres.plan.selective_filter",
        "PostgreSQL scan discards most rows",
        "sql",
        Review::Database,
    ),
    (
        "postgres.plan.sort_spill",
        "PostgreSQL sort used disk",
        "sql",
        Review::Database,
    ),
    (
        "postgres.plan.hash_batches",
        "PostgreSQL hash operation ran in multiple batches",
        "sql",
        Review::Database,
    ),
    (
        "postgres.workload.invalid_artifact",
        "Invalid PostgreSQL workload artifact",
        "sql",
        Review::Database,
    ),
    (
        "postgres.workload.execution_hotspot",
        "Statement accounts for a large share of observed PostgreSQL execution time",
        "sql",
        Review::Database,
    ),
    (
        "postgres.workload.temporary_io",
        "Statement writes substantial PostgreSQL temporary data",
        "sql",
        Review::Database,
    ),
    (
        "postgres.workload.repeated_planning",
        "PostgreSQL statement spends substantial time planning",
        "sql",
        Review::Database,
    ),
    (
        "postgres.workload.execution_regression",
        "Mean PostgreSQL statement execution time increased",
        "sql",
        Review::Database,
    ),
    (
        "postgres.index_usage.invalid_artifact",
        "Invalid PostgreSQL index usage artifact",
        "sql",
        Review::Database,
    ),
    (
        "postgres.index_usage.unused_index",
        "PostgreSQL index had no scans in the observed workload",
        "sql",
        Review::Database,
    ),
    (
        "terraform.reliability.invalid_plan",
        "Invalid Terraform plan artifact",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.reliability.incomplete_plan",
        "Incomplete Terraform plan",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.reliability.stateful_delete",
        "Terraform plan deletes a stateful resource",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.reliability.stateful_replace",
        "Terraform plan replaces a stateful resource",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.reliability.reduced_protection",
        "Terraform plan reduces data protection",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.cost.capacity_change",
        "Terraform plan changes a resource cost driver",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.reliability.rds_backups_disabled",
        "RDS automated backups are disabled",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.reliability.dynamodb_pitr_disabled",
        "DynamoDB point-in-time recovery is disabled",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "terraform.cost.ebs_gp2",
        "EBS volume is configured to use gp2",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "cloud.aws.invalid_artifact",
        "Invalid AWS utilization artifact",
        "aws",
        Review::Infrastructure,
    ),
    (
        "cloud.aws.ec2_idle_candidate",
        "EC2 instance shows low observed utilization",
        "aws",
        Review::Infrastructure,
    ),
    (
        "cloud.aws.ebs_gp3_iops_headroom",
        "EBS volume shows provisioned IOPS headroom",
        "aws",
        Review::Infrastructure,
    ),
    (
        "cloud.aws.asg_min_capacity_review",
        "EC2 Auto Scaling group stays at its minimum with low CPU utilization",
        "aws",
        Review::Infrastructure,
    ),
    (
        "cloud.aws.asg_max_capacity_review",
        "EC2 Auto Scaling group sustains high CPU at its maximum",
        "aws",
        Review::Infrastructure,
    ),
    (
        "cloud.aws.nat_gateway_endpoint_candidate",
        "Observed AWS service traffic can be reviewed for a gateway endpoint route",
        "aws",
        Review::Infrastructure,
    ),
    (
        "terraform.cost.cross_az_nat_routing",
        "Terraform routes through a different Availability Zone despite a same-zone NAT gateway",
        "terraform",
        Review::Infrastructure,
    ),
    (
        "kubernetes.deployment.zero_rollout_budget",
        "Deployment rolling update has no rollout budget",
        "kubernetes",
        Review::Infrastructure,
    ),
    (
        "kubernetes.deployment.invalid_progress_deadline",
        "Deployment progress deadline does not exceed minimum ready time",
        "kubernetes",
        Review::Infrastructure,
    ),
    (
        "kubernetes.workload.selector_mismatch",
        "Workload selector does not match Pod template labels",
        "kubernetes",
        Review::Infrastructure,
    ),
    (
        "kubernetes.cronjob.manual_selector",
        "Kubernetes CronJob specifies a manual selector",
        "kubernetes",
        Review::Infrastructure,
    ),
    (
        "kubernetes.workload.missing_readiness_probe",
        "Workload container with ports has no readiness probe",
        "kubernetes",
        Review::Infrastructure,
    ),
    (
        "kubernetes.resources.request_exceeds_limit",
        "Kubernetes resource request exceeds limit",
        "kubernetes",
        Review::Infrastructure,
    ),
    (
        dockerfile::ROOT_USER,
        "Docker image defaults to the root user",
        "dockerfile",
        Review::Infrastructure,
    ),
    (
        "docker.runtime.shell_form",
        "Docker startup command uses shell form",
        "dockerfile",
        Review::Infrastructure,
    ),
    (
        "docker.build.dependency_cache",
        "Docker dependency install follows a full-context copy",
        "dockerfile",
        Review::Infrastructure,
    ),
    (
        dockerfile::SECRET_VARIABLE,
        "Docker build uses a secret-bearing ARG or ENV",
        "dockerfile",
        Review::Infrastructure,
    ),
    (
        github_workflow::WRITE_ALL,
        "GitHub Actions token has unrestricted write permissions",
        "github-actions",
        Review::Infrastructure,
    ),
    (
        github_workflow::MUTABLE_REFERENCE,
        "GitHub Actions dependency uses a mutable reference",
        "github-actions",
        Review::Infrastructure,
    ),
    (
        github_workflow::UNTRUSTED_SCRIPT,
        "GitHub Actions script interpolates untrusted input",
        "github-actions",
        Review::Infrastructure,
    ),
    (
        github_workflow::UNTRUSTED_CHECKOUT,
        "Privileged GitHub Actions workflow checks out untrusted code",
        "github-actions",
        Review::Infrastructure,
    ),
    (
        "openapi.compat.invalid_artifact",
        "Invalid OpenAPI contract comparison",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.operation_removed",
        "OpenAPI operation removed",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.request_parameter_required",
        "OpenAPI request parameter became required",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.request_body_required",
        "OpenAPI request body became required",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.request_property_required",
        "OpenAPI request property became required",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.request_media_type_removed",
        "OpenAPI request media type removed",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.request_enum_narrowed",
        "OpenAPI request enum accepts fewer values",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.success_response_removed",
        "OpenAPI success response removed",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.compat.response_media_type_removed",
        "OpenAPI success response media type removed",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.consumer.invalid_case",
        "Invalid OpenAPI consumer case",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.consumer.operation_removed",
        "OpenAPI operation used by a consumer was removed",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.consumer.request_incompatible",
        "Proposed OpenAPI contract rejects a consumer request",
        "openapi",
        Review::Apis,
    ),
    (
        "openapi.consumer.response_incompatible",
        "Proposed OpenAPI response no longer meets a consumer expectation",
        "openapi",
        Review::Apis,
    ),
];

fn lookup(id: &str) -> Option<(&'static str, Review)> {
    static BY_ID: std::sync::LazyLock<std::collections::HashMap<&str, (&str, Review)>> =
        std::sync::LazyLock::new(|| {
            RULES
                .iter()
                .map(|&(id, title, _, review)| (id, (title, review)))
                .collect()
        });
    BY_ID.get(id).copied()
}

pub(crate) fn rule_domain(id: &str) -> Option<&'static str> {
    let setting = lookup(id)?.1.setting();
    Some(setting.strip_prefix("advisory.").unwrap_or(setting))
}

pub(crate) fn is_domain_rule(id: &str) -> bool {
    lookup(id).is_some()
}

pub(crate) fn is_performance_rule(id: &str) -> bool {
    lookup(id).is_some_and(|(_, review)| review.performance_tier().is_some())
}

pub(crate) fn rule_title(id: &str) -> Option<&'static str> {
    lookup(id).map(|(title, _)| title)
}

pub(crate) fn rule_availability(id: &str, cfg: &Config) -> Option<(bool, &'static str)> {
    let (_, review) = lookup(id)?;
    let enabled = review.enabled(&cfg.advisory);
    if enabled && review != Review::AnyArtifact {
        if cfg.scanner.mode == AnalysisMode::Ast
            && matches!(review, Review::FullPerformanceCfg | Review::DatabaseCfg)
        {
            return Some((false, "scanner.mode"));
        }
        if rule_severity(id) > cfg.scanner.min_severity {
            return Some((false, "scanner.min_severity"));
        }
    }
    Some((enabled, review.setting()))
}

pub(crate) fn automatic_rule_ids() -> impl Iterator<Item = &'static str> {
    RULES
        .iter()
        .filter_map(|&(id, _, _, review)| (review == Review::AutomaticPerformance).then_some(id))
}

pub(crate) fn cfg_performance_rule_ids(lang: &str) -> impl Iterator<Item = &'static str> {
    RULES.iter().filter_map(move |&(id, _, language, review)| {
        (review == Review::FullPerformanceCfg && language == lang).then_some(id)
    })
}

pub(crate) fn cfg_database_rule_ids() -> impl Iterator<Item = &'static str> {
    RULES
        .iter()
        .filter_map(|&(id, _, _, review)| matches!(review, Review::DatabaseCfg).then_some(id))
}

pub(crate) fn rule_catalog() -> impl Iterator<Item = RuleInfo> {
    RULES.iter().map(|&(id, title, language, review)| RuleInfo {
        required_setting: Some(review.setting()),
        performance_tier: review.performance_tier(),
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
    let mut findings = Vec::new();
    if cfg.advisory.infrastructure
        && Severity::Medium <= cfg.scanner.min_severity
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_dockerfile)
    {
        findings.extend(dockerfile::scan(path, bytes));
    }
    if Severity::Low > cfg.scanner.min_severity {
        return enabled_findings(findings, cfg);
    }
    if cfg.advisory.database {
        findings.extend(query_loops::scan(root, bytes, path, lang));
    }
    match (cfg.advisory.performance, lang) {
        (PerformanceMode::Auto, "python") => {
            for mut d in application::scan_auto(root, bytes, path, lang) {
                if d.confidence == Some(Confidence::High)
                    && matches!(lookup(&d.id), Some((_, Review::AutomaticPerformance)))
                {
                    d.category = FindingCategory::Performance;
                    findings.push(d);
                }
            }
        }
        (PerformanceMode::Full, "python") => {
            findings.extend(application::scan(root, bytes, path, lang))
        }
        (PerformanceMode::Full, "rust") => {
            findings.extend(rust_memory::scan(root, bytes, path, lang));
            findings.extend(rust_concurrency::scan(root, bytes, path, lang));
        }
        _ => {}
    }
    enabled_findings(findings, cfg)
}

pub(crate) fn scan_artifact(path: &Path, bytes: &[u8], cfg: &Config) -> Vec<Diag> {
    let Some(file) = path.file_name().and_then(|file| file.to_str()) else {
        return Vec::new();
    };
    if cfg.advisory.infrastructure {
        if github_workflow::is_workflow(path) {
            return enabled_findings(github_workflow::scan(path, bytes), cfg);
        }
        if Severity::Medium <= cfg.scanner.min_severity && is_dockerfile(file) {
            return enabled_findings(dockerfile::scan(path, bytes), cfg);
        }
    }
    if Severity::Low > cfg.scanner.min_severity {
        return Vec::new();
    }
    if let Some(scan) = saved_artifact_scanner(file, &cfg.advisory) {
        return enabled_findings(scan(path, bytes), cfg);
    }
    if cfg.advisory.database
        && let Some(engine) = sql_queries::Engine::for_path(path)
    {
        return enabled_findings(sql_queries::scan(path, engine, bytes), cfg);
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
                (".mysql-plan.json", mysql_plan::scan),
                (".mysql-plan-review.json", mysql_compare::scan),
                (".mysql-analyze.txt", mysql_analyze::scan),
                (".sqlite-plan.json", sqlite_plan::scan),
                (".pg-workload.json", pg_workload::scan),
                (".pg-index-stats.json", index_usage::scan),
            ],
        ),
        (
            cfg.performance == PerformanceMode::Full,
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

pub(crate) fn is_saved_report(path: &str) -> bool {
    saved_artifact_scanner(path, &AdvisoryConfig::ALL).is_some()
}

pub(crate) fn artifact_size_limit_diagnostic(
    path: &Path,
    file_bytes: u64,
    max_file_size_mb: u64,
    cfg: &AdvisoryConfig,
) -> Option<Diag> {
    let file = path.file_name()?.to_str()?;
    if saved_artifact_scanner(file, cfg).is_none()
        && !(cfg.infrastructure && (is_dockerfile(file) || github_workflow::is_workflow(path)))
    {
        return None;
    }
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
    if cfg.advisory.infrastructure {
        if Severity::Low <= cfg.scanner.min_severity {
            findings.extend(enabled_findings(scan_terraform_source(files, index)?, cfg));
        }
        if Severity::Medium <= cfg.scanner.min_severity {
            // Compose selections and dependency locks can change without
            // changing the cached Dockerfile or workflow.
            dockerfile::apply_compose_builds(findings, files, cfg);
            github_workflow::apply_dependency_locks(findings, files);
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
            sql_queries::Engine::for_path(path) == Some(sql_queries::Engine::Unspecified)
                && postgres::FileKind::of(&path.to_string_lossy()).is_some()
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

pub(crate) fn cached_project_findings(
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
    findings.retain(|finding| {
        finding.severity <= cfg.scanner.min_severity
            && !cfg.analysis.disabled_rules.contains(&finding.id)
    });
    findings
}

fn rule_severity(id: &str) -> Severity {
    match id {
        github_workflow::UNTRUSTED_CHECKOUT | github_workflow::UNTRUSTED_SCRIPT => Severity::High,
        dockerfile::ROOT_USER
        | dockerfile::SECRET_VARIABLE
        | github_workflow::WRITE_ALL
        | github_workflow::MUTABLE_REFERENCE => Severity::Medium,
        _ => Severity::Low,
    }
}

pub(crate) fn diagnostic(
    path: &Path,
    line: usize,
    col: usize,
    id: &str,
    confidence: Confidence,
    message: impl Into<String>,
) -> Diag {
    let severity = rule_severity(id);
    Diag {
        path: path.to_string_lossy().into_owned(),
        line,
        col,
        severity,
        id: id.into(),
        category: if severity == Severity::Low {
            FindingCategory::Quality
        } else {
            FindingCategory::Security
        },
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
