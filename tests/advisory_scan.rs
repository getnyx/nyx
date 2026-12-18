use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::labels::enumerate_builtin_rules;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::{AnalysisMode, PerformanceMode};
use std::collections::HashSet;
use std::fs;
use std::sync::LazyLock;

const QUERY_LOOP: &str = r#"from django.db import models

class Order(models.Model):
    pass

def order_count(customers):
    total = 0
    for customer in customers:
        total += Order.objects.filter(customer_id=customer.id).count()
    return total
"#;

const PLAN: &str = r#"[{"Plan":{
    "Node Type": "Sort",
    "Actual Loops": 1,
    "Sort Space Type": "Disk",
    "Sort Space Used": 1024,
    "Sort Key": ["private_export_expression"]
}}]"#;

const TERRAFORM_PLAN: &str = r#"{
    "format_version":"1.2",
    "resource_changes":[{
        "mode":"managed",
        "address":"aws_db_instance.orders",
        "type":"aws_db_instance",
        "change":{"actions":["delete","create"],"before":{"password":"private_export_value"},"before_sensitive":{"password":true},"after":{}}
    }]
}"#;

const MANIFEST: &str = r#"apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  containers:
    - name: worker
      image: worker:v1
      resources:
        requests:
          cpu: "1"
        limits:
          cpu: 800m
"#;

const BLOCKING: &str = "import time\n\nasync def job():\n    time.sleep(1)\n";

fn workload_snapshot(captured_at: &str, calls: u64, execution_ms: f64) -> serde_json::Value {
    serde_json::json!({
        "source_id": "private-database-node",
        "server_version_num": 170005,
        "dbid": 100,
        "block_size": 8192,
        "captured_at": captured_at,
        "postmaster_started_at": "2026-01-01T00:00:00Z",
        "stats_reset": null,
        "statements": [{
            "userid": 30,
            "queryid": "-9007199254741001",
            "toplevel": true,
            "stats_since": "2026-01-01T00:01:00Z",
            "calls": calls.to_string(),
            "total_exec_time": execution_ms,
            "query": "sensitive statement text",
        }]
    })
}

// Only the fixture-specific expectations select advisories. Parity covers every finding.
fn advisories(findings: &[Diag]) -> Vec<&Diag> {
    static IDS: LazyLock<HashSet<String>> = LazyLock::new(|| {
        enumerate_builtin_rules()
            .into_iter()
            .filter(|rule| rule.kind == "advisory")
            .map(|rule| rule.id)
            .collect()
    });
    findings.iter().filter(|d| IDS.contains(&d.id)).collect()
}

fn advisory_ids(findings: &[Diag]) -> Vec<&str> {
    let mut ids: Vec<_> = advisories(findings)
        .into_iter()
        .map(|d| d.id.as_str())
        .collect();
    ids.sort_unstable();
    ids
}

// Both scans share a fixture root. Normalize only result order, preserving duplicates
// and all serialized fields, including the order of steps within each evidence trace.
fn normalized(findings: &[Diag]) -> Vec<String> {
    let mut records: Vec<_> = findings
        .iter()
        .map(|d| serde_json::to_string(d).unwrap())
        .collect();
    records.sort_unstable();
    records
}

#[test]
fn parity_preserves_evidence_and_duplicate_findings_for_any_rule() {
    let original: Diag = serde_json::from_value(serde_json::json!({
        "id": "uncatalogued", "path": "job.py", "line": 1, "col": 0,
        "severity": "Low", "category": "Quality",
        "evidence": {"notes": ["original"]},
    }))
    .unwrap();
    let mut changed = original.clone();
    changed.evidence.as_mut().unwrap().notes[0] = "changed".into();
    let one = normalized(std::slice::from_ref(&original));
    assert_ne!(one, normalized(std::slice::from_ref(&changed)));
    assert_ne!(one, normalized(&[original.clone(), original.clone()]));
    assert_eq!(
        normalized(&[original.clone(), changed.clone()]),
        normalized(&[changed, original])
    );
}

#[test]
fn detects_dockerfile_variants_even_with_recognized_application_extensions() {
    let root = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let names = ["Dockerfile.ejs", "Dockerfile.py", "Dockerfile.worker"];
    for name in names {
        fs::write(
            root.path().join(name),
            "FROM scratch\nUSER 0\nCMD [\"/app\"]\n",
        )
        .unwrap();
    }
    fs::write(
        root.path().join("Dockerfile.dockerignore"),
        "FROM scratch\nUSER 0\nCMD [\"/app\"]\n",
    )
    .unwrap();

    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    for mode in [AnalysisMode::Ast, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let unindexed = scan_no_index(root.path(), &cfg).unwrap();
        let actual: Vec<_> = advisories(&unindexed)
            .into_iter()
            .map(|d| {
                (
                    d.id.as_str(),
                    std::path::Path::new(&d.path)
                        .file_name()
                        .unwrap()
                        .to_str()
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(actual, names.map(|name| ("docker.runtime.root_user", name)));
        for _ in 0..2 {
            let indexed =
                scan_with_index_parallel("docker-variants", pool.clone(), &cfg, false, root.path())
                    .unwrap();
            assert_eq!(normalized(&indexed), normalized(&unindexed));
        }
    }
}

#[test]
fn compose_wasi_builds_suppress_runtime_findings_and_refresh_on_compose_edits() {
    use std::path::Path;

    let source = tempfile::tempdir().unwrap();
    let root = source.path().canonicalize().unwrap();
    let dockerfiles = [
        "backend/Dockerfile.wasm",
        "exported/Dockerfile",
        "exported-mixed/Dockerfile",
        "implicit/Dockerfile",
        "linux/Dockerfile",
        "mixed/Dockerfile",
    ];
    let dockerfile = "FROM --platform=$BUILDPLATFORM node:24 AS build\n\
                      WORKDIR /src\n\
                      COPY . .\n\
                      RUN npm ci\n\
                      FROM scratch\n\
                      COPY --from=build /src/app.wasm /app.wasm\n\
                      USER 0\n\
                      CMD /app.wasm\n";
    for filename in dockerfiles {
        let path = root.join(filename);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, dockerfile).unwrap();
    }
    let compose_path = root.join("compose.yaml");
    let compose = r#"services:
  backend:
    platform: wasi/wasm
    build:
      context: ./backend
      dockerfile: Dockerfile.wasm
  exported:
    build:
      context: ./exported
      platforms: [wasi/wasm]
  exported-mixed:
    build:
      context: ./exported-mixed
      platforms: [wasi/wasm, linux/amd64]
  implicit:
    build: ./implicit
  linux:
    platform: linux/amd64
    build: ./linux
  mixed-wasi:
    platform: wasi/wasm
    build: ./mixed
  mixed-linux:
    platform: linux/amd64
    build: ./mixed
"#;
    let build_rule = ["docker.build.dependency_cache"];
    let all_rules = [
        "docker.build.dependency_cache",
        "docker.runtime.root_user",
        "docker.runtime.shell_form",
    ];

    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    for mode in [AnalysisMode::Ast, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let db = tempfile::tempdir().unwrap();
        let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
        let check = |wasi_only: &[&str]| {
            let indexed =
                scan_with_index_parallel("compose-wasi", pool.clone(), &cfg, false, &root).unwrap();
            let unindexed = scan_no_index(&root, &cfg).unwrap();
            let findings = advisories(&unindexed);
            assert_eq!(normalized(&indexed), normalized(&unindexed), "{mode:?}");

            let mut actual: Vec<_> = findings
                .into_iter()
                .map(|d| {
                    (
                        Path::new(&d.path).strip_prefix(&root).unwrap(),
                        d.id.as_str(),
                    )
                })
                .collect();
            let mut expected = Vec::new();
            for filename in dockerfiles {
                let rules = if wasi_only.contains(&filename) {
                    build_rule.as_slice()
                } else {
                    all_rules.as_slice()
                };
                expected.extend(rules.iter().map(|&rule| (Path::new(filename), rule)));
            }
            actual.sort_unstable();
            expected.sort_unstable();
            assert_eq!(actual, expected, "{mode:?}");
        };

        fs::write(&compose_path, compose).unwrap();
        let wasi_only = [dockerfiles[0], dockerfiles[1]];
        check(&wasi_only);
        check(&wasi_only);

        let direct =
            nyx_scanner::ast::run_rules_on_file(&root.join(dockerfiles[0]), &cfg, None, None)
                .unwrap();
        assert_eq!(
            advisories(&direct)
                .into_iter()
                .map(|d| d.id.as_str())
                .collect::<Vec<_>>(),
            all_rules,
            "{mode:?}"
        );

        fs::write(
            &compose_path,
            compose.replacen("platform: wasi/wasm", "platform: linux/amd64", 1),
        )
        .unwrap();
        check(&[dockerfiles[1]]);
        fs::write(&compose_path, compose).unwrap();
        check(&wasi_only);
        fs::remove_file(&compose_path).unwrap();
        check(&[]);
    }
}

#[test]
fn optional_domains_and_indexed_results_match_filesystem_results() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    fs::write(root.join("orders.py"), QUERY_LOOP).unwrap();
    fs::write(root.join("worker.py"), BLOCKING).unwrap();
    fs::write(root.join("orders.pg-plan.json"), PLAN).unwrap();
    fs::write(root.join("orders.tfplan.json"), TERRAFORM_PLAN).unwrap();
    fs::write(root.join("pod.yaml"), MANIFEST).unwrap();
    fs::write(
        root.join("Dockerfile.worker"),
        "FROM scratch\nUSER 0\nCMD [\"/app\"]\n",
    )
    .unwrap();
    // A generic JSON document is outside either artifact convention.
    fs::write(root.join("unrelated.json"), TERRAFORM_PLAN).unwrap();
    let mut cfg = Config::default();
    assert_eq!(
        advisory_ids(&scan_no_index(root, &cfg).unwrap()),
        ["perf.python.blocking_sleep"]
    );

    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    cfg.advisory.database = true;
    cfg.advisory.infrastructure = true;
    cfg.advisory.performance = PerformanceMode::Full;
    for mode in [AnalysisMode::Ast, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(
            advisory_ids(&unindexed),
            [
                "docker.runtime.root_user",
                "kubernetes.resources.request_exceeds_limit",
                "perf.django.query_in_loop",
                "perf.python.blocking_sleep",
                "postgres.plan.sort_spill",
                "terraform.reliability.stateful_replace",
            ],
            "{mode:?}"
        );
        for _ in 0..2 {
            let indexed =
                scan_with_index_parallel("advisories", pool.clone(), &cfg, false, root).unwrap();
            assert_eq!(normalized(&indexed), normalized(&unindexed), "{mode:?}");
            let output = serde_json::to_string(&indexed).unwrap();
            assert!(!output.contains("private_export_expression"));
            assert!(!output.contains("private_export_value"));
        }
    }

    // The previous indexed scan had all domains enabled.
    cfg.advisory.performance = PerformanceMode::Off;
    cfg.advisory.database = false;
    let indexed = scan_with_index_parallel("advisories", pool.clone(), &cfg, false, root).unwrap();
    let unindexed = scan_no_index(root, &cfg).unwrap();
    assert_eq!(normalized(&indexed), normalized(&unindexed));
    assert_eq!(advisories(&indexed).len(), 3);
    fs::write(
        root.join("pod.yaml"),
        MANIFEST.replace("cpu: 800m", "cpu: 1"),
    )
    .unwrap();
    fs::write(
        root.join("Dockerfile.worker"),
        "FROM scratch\nUSER 65532\nCMD [\"/app\"]\n",
    )
    .unwrap();
    let indexed = scan_with_index_parallel("advisories", pool.clone(), &cfg, false, root).unwrap();
    let unindexed = scan_no_index(root, &cfg).unwrap();
    assert_eq!(normalized(&indexed), normalized(&unindexed));
    assert_eq!(
        advisory_ids(&indexed),
        ["terraform.reliability.stateful_replace"]
    );
    cfg.advisory.infrastructure = false;
    let indexed = scan_with_index_parallel("advisories", pool, &cfg, false, root).unwrap();
    let unindexed = scan_no_index(root, &cfg).unwrap();
    assert_eq!(normalized(&indexed), normalized(&unindexed));
    assert!(advisories(&indexed).is_empty());
}

#[test]
fn disabled_advisory_rules_are_filtered_even_after_cache_reuse() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    fs::write(root.join("orders.pg-plan.json"), PLAN).unwrap();
    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let scan = |cfg: &Config| {
        let indexed = scan_with_index_parallel("disabled", pool.clone(), cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        indexed
    };
    assert_eq!(advisories(&scan(&cfg)).len(), 1);
    cfg.analysis
        .disabled_rules
        .push("postgres.plan.sort_spill".into());
    assert!(advisories(&scan(&cfg)).is_empty());
    assert!(advisories(&scan(&cfg)).is_empty());
    cfg.analysis.disabled_rules.clear();
    assert_eq!(advisories(&scan(&cfg)).len(), 1);
}

#[test]
fn imports_workload_and_index_measurements_and_refreshes_edited_artifacts() {
    use serde_json::json;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let workload_path = root.join("orders.pg-workload.json");
    let index_stats_path = root.join("orders.pg-index-stats.json");
    let baseline = workload_snapshot("2026-02-01T00:00:00Z", 100, 5_000.0);
    let before = workload_snapshot("2026-02-01T01:00:00Z", 150, 5_500.0);
    let mut regression = json!({
        "version": 1,
        "baseline": baseline,
        "before": before,
        "after": workload_snapshot("2026-02-01T02:00:00Z", 200, 7_500.0),
    });
    let mut indexes = json!({
        "version": 1,
        "observation": {
            "started_at": "2026-01-01T00:00:00Z",
            "ended_at": "2026-02-01T00:00:00Z",
            "representative": true,
            "all_read_nodes_observed": true,
        },
        "indexes": [{
            "schema": "sales", "table": "orders", "index": "orders_old_idx",
            "table_oid": 102, "index_oid": 103, "continuous": true,
            "valid": true, "ready": true, "live": true,
            "primary": false, "unique": false, "constraint_backing": false,
            "replica_identity": false, "partition_related": false,
            "idx_scan": 0, "size_bytes": 104857600,
            "n_tup_ins": 500, "n_tup_upd": 1000, "n_tup_hot_upd": 400,
        }],
    });
    let write_artifact = |path, value: &serde_json::Value| {
        fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap()
    };
    write_artifact(&workload_path, &regression);
    write_artifact(&index_stats_path, &indexes);

    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root, &cfg).unwrap()).is_empty());
    cfg.advisory.database = true;
    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("metrics-repo", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisory_ids(&indexed), expected);
        let json = serde_json::to_string(&indexed).unwrap();
        assert!(!json.contains("sensitive statement text"));
        assert!(!json.contains("private-database-node"));
    };
    let initial = [
        "postgres.index_usage.unused_index",
        "postgres.workload.execution_hotspot",
        "postgres.workload.execution_regression",
    ];
    check(&initial);
    check(&initial);
    #[cfg(unix)]
    {
        let home = tempfile::tempdir().unwrap();
        let output = assert_cmd::cargo::cargo_bin_cmd!("nyx")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_DATA_HOME", home.path().join(".data"))
            .env_remove("NO_COLOR")
            .env("CLICOLOR_FORCE", "1")
            .args([
                "scan",
                "--database",
                "--index",
                "off",
                "--no-verify",
                "--all",
            ])
            .arg(&workload_path)
            .assert()
            .success();
        let output = std::str::from_utf8(&output.get_output().stdout).unwrap();
        assert!(
            output.lines().any(|line| {
                line.contains("\x1b[31m") && line.contains("Mean execution time increased")
            }),
            "{output}"
        );
    }
    indexes["indexes"][0]["clustered"] = json!(true);
    write_artifact(&index_stats_path, &indexes);
    check(&initial[1..]);
    indexes["indexes"][0]["clustered"] = json!(false);
    write_artifact(&index_stats_path, &indexes);
    check(&initial);

    indexes["indexes"][0]["idx_scan"] = json!(5);
    write_artifact(&index_stats_path, &indexes);
    regression["after"]["statements"][0]["total_exec_time"] = json!(5_700.0);
    write_artifact(&workload_path, &regression);
    check(&[]);

    regression["baseline"]["statements"] = json!([]);
    regression["before"]["statements"][0]["stats_since"] = json!("2026-02-01T00:30:00Z");
    regression["before"]["statements"][0]["calls"] = json!("50");
    regression["before"]["statements"][0]["total_exec_time"] = json!(500.0);
    regression["after"]["statements"][0]["stats_since"] = json!("2026-02-01T00:30:00Z");
    regression["after"]["statements"][0]["calls"] = json!("100");
    regression["after"]["statements"][0]["total_exec_time"] = json!(2_500.0);
    write_artifact(&workload_path, &regression);
    check(&[
        "postgres.workload.execution_hotspot",
        "postgres.workload.execution_regression",
    ]);
}

#[test]
fn api_comparison_is_opt_in_and_preserves_operation_evidence() {
    use serde_json::json;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let artifact = root.join("service.openapi-review.json");
    let before = json!({
        "openapi": "3.1.0",
        "info": {"title": "Orders", "version": "1.0.0"},
        "paths": {
            "/orders": {
                "get": {"responses": {"200": {"description": "Success"}}}
            }
        }
    });
    let mut after = before.clone();
    after["paths"] = json!({});
    let write_comparison = |after: &serde_json::Value| {
        fs::write(
            &artifact,
            serde_json::to_string_pretty(&json!({
                "version": 1, "before": before, "after": after
            }))
            .unwrap(),
        )
        .unwrap();
    };
    write_comparison(&after);
    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root, &cfg).unwrap()).is_empty());
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    cfg.advisory.apis = true;
    let check = |expected: bool| {
        let indexed = scan_with_index_parallel("api", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisories(&indexed).len(), usize::from(expected));
        if expected {
            let item = indexed
                .iter()
                .find(|item| item.id == "openapi.compat.operation_removed")
                .unwrap();
            assert!(serde_json::to_string(item).unwrap().contains("/orders"));
        }
    };
    check(true);
    check(true);
    write_comparison(&before);
    check(false);
}

#[test]
fn api_consumer_findings_track_captured_requests_and_response_expectations() {
    use serde_json::{Value, json};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let artifact = root.join("catalog.openapi-review.json");
    let document = |path: &str, parameter: &str, limit, total_type: &str| {
        json!({
            "openapi": "3.1.0",
            "info": {"title": "Catalog", "version": "1.0.0"},
            "paths": {
                (path): {
                    "parameters": [
                        {"in": "path", "name": parameter, "required": true, "schema": {"type": "string"}},
                        {"in": "query", "name": "limit", "schema": {"type": "integer", "maximum": limit}},
                    ],
                    "get": {"responses": {"200": {"description": "Catalog entry", "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/Result"}}
                    }}}}
                }
            },
            "components": {"schemas": {"Result": {
                "type": "object", "required": ["id", "summary"], "properties": {
                    "id": {"type": "string"},
                    "summary": {"type": "object", "required": ["total"], "properties": {
                        "total": {"type": total_type}
                    }}
                }
            }}}
        })
    };
    let before = document("/catalog/{id}", "id", 100, "integer");
    let after = document("/catalog/{item}", "item", 50, "string");
    let mut consumers = json!([
        {
            "consumer":"partner-export", "case":"large-page", "path":"/catalog/{id}", "method":"GET",
            "request":{"path":{"id":"fixture-private-actual-value"}, "query":{"limit":80}},
            "response":{"status":200, "media_type":"application/json", "fields":[{"pointer":"/summary/total", "type":"integer"}]}
        },
        {
            "consumer":"storefront", "case":"small-page", "path":"/catalog/{id}", "method":"GET",
            "request":{"path":{"id":"another-private-value"}, "query":{"limit":10}},
            "response":{"status":200, "media_type":"application/json", "fields":[{"pointer":"/id", "type":"string"}]}
        },
        {
            "consumer":"stale-fixture", "case":"old-invalid-limit", "path":"/catalog/{id}", "method":"GET",
            "request":{"path":{"id":"unused"}, "query":{"limit":110}},
            "response":{"status":200, "media_type":"application/json", "fields":[{"pointer":"/summary/total", "type":"integer"}]}
        }
    ]);
    let write = |proposed: &Value, cases: &Value| {
        fs::write(
            &artifact,
            serde_json::to_vec_pretty(&json!({
                "version":1, "before":before, "after":proposed, "consumers":cases,
            }))
            .unwrap(),
        )
        .unwrap();
    };
    write(&after, &consumers);
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root, &cfg).unwrap()).is_empty());
    cfg.advisory.apis = true;
    let request = "openapi.consumer.request_incompatible";
    let response = "openapi.consumer.response_incompatible";
    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("api-consumers", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisory_ids(&indexed), expected);
        for finding in indexed
            .iter()
            .filter(|finding| expected.contains(&finding.id.as_str()))
        {
            assert!(finding.line > 1);
            assert!(
                finding
                    .labels
                    .iter()
                    .any(|(name, value)| name == "Consumer" && value == "partner-export")
            );
            assert!(
                finding
                    .labels
                    .iter()
                    .any(|(name, value)| name == "Case" && value == "large-page")
            );
        }
        let output = serde_json::to_string(&indexed).unwrap();
        assert!(!output.contains("fixture-private-actual-value"));
        assert!(!output.contains("another-private-value"));
        assert!(!output.contains("stale-fixture"));
    };
    check(&[request, response]);
    check(&[request, response]);
    consumers[0]["request"]["query"]["limit"] = json!(20);
    write(&after, &consumers);
    check(&[response]);
    write(
        &document("/catalog/{item}", "item", 50, "integer"),
        &consumers,
    );
    check(&[]);
}

#[test]
fn known_requests_timeout_changes_update_performance_findings() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let app = root.join("client.py");
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let check = |argument: &str, expected: bool| {
        fs::write(
            &app,
            format!(
                "from requests import get as fetch\n\ndef orders(url):\n    return fetch(url{argument})\n"
            ),
        ).unwrap();
        let indexed = scan_with_index_parallel("client", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(
            indexed
                .iter()
                .any(|item| item.id == "perf.python.http_missing_timeout"),
            expected
        );
    };
    check("", true);
    check(", timeout=None", true);
    check(", timeout=(1, 10)", false);
    check(", **options", false);
}

#[test]
fn python_workload_findings_follow_cache_and_http_source_edits() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let app = root.join("client.py");
    let bad = r#"from functools import cache
import httpx
import json

@cache
def lookup(key: str):
    return fetch(key)

def run(keys, endpoint, payload):
    memo = {}
    for key in keys:
        cached = memo[key] if key in memo else None
        memo.setdefault(key, build(key))
        httpx.get(endpoint)
    return httpx.post(endpoint, json=json.dumps(payload))
"#;
    let fixed = r#"from functools import lru_cache
import httpx

@lru_cache(maxsize=256)
def lookup(key: str):
    return fetch(key)

def run(keys, endpoint, payload):
    memo = {}
    with httpx.Client() as client:
        for key in keys:
            if key not in memo:
                memo[key] = build(key)
            client.get(endpoint)
        return client.post(endpoint, json=payload)
"#;
    fs::write(&app, bad).unwrap();
    assert!(advisories(&scan_no_index(root, &Config::default()).unwrap()).is_empty());

    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("python-work", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisory_ids(&indexed), expected);
    };
    let rules = [
        "perf.python.eager_dict_default",
        "perf.python.http_client_per_iteration",
        "perf.python.http_json_double_encode",
        "perf.python.redundant_dict_lookup",
        "perf.python.unbounded_cache",
    ];
    check(&rules);
    check(&rules);
    fs::write(&app, fixed).unwrap();
    check(&[]);
}

#[test]
fn rust_memory_and_lock_findings_reuse_the_index_across_source_edits() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let app = root.join("job.rs");
    let bad = r#"use std::{sync::Mutex, thread};
fn hold<T>(value: T) -> std::iter::Once<T> { std::iter::once(value) }
async fn worker(lock: &Mutex<u32>, payload: String) {
    let _ = payload.clone().len();
    for _ in 0..4 {
        let mut scratch = Vec::<u8>::with_capacity(128);
        scratch.push(1);
        consume(scratch.as_slice());
    }
    let guard = hold(lock.lock().unwrap());
    async {}.await;
    drop(guard);
    thread::sleep(std::time::Duration::from_millis(10));
}
fn accumulate() {
    let mut pending = Vec::<u64>::new();
    loop { pending.push(1); }
}
"#;
    let fixed = r#"use std::sync::Mutex;
fn hold<T>(value: T) -> std::iter::Once<T> { std::iter::once(value) }
async fn worker(lock: &Mutex<u32>, payload: String) {
    let _ = payload.len();
    let mut scratch = Vec::<u8>::with_capacity(128);
    for _ in 0..4 {
        scratch.clear();
        scratch.push(1);
        consume(scratch.as_slice());
    }
    let guard = hold(lock.lock().unwrap());
    drop(guard);
    async {}.await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
}
fn accumulate() {
    let mut pending = Vec::<u64>::new();
    loop {
        pending.push(1);
        pending.clear();
    }
}
"#;
    fs::write(&app, bad).unwrap();
    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    assert!(advisory_ids(&scan_no_index(root, &cfg).unwrap()).is_empty());
    cfg.advisory.performance = PerformanceMode::Full;
    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("rust-work", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisory_ids(&indexed), expected, "{indexed:?}");
    };
    let rules = [
        "perf.rust.await_holding_lock",
        "perf.rust.blocking_in_async",
        "perf.rust.redundant_buffer_clone",
        "perf.rust.repeated_buffer_allocation",
        "perf.rust.unbounded_vec_growth",
    ];
    check(&rules);
    check(&rules);
    fs::write(&app, fixed).unwrap();
    check(&[]);
}

#[test]
fn cloud_rules_use_observed_metrics_and_refresh_when_samples_change() {
    use serde_json::json;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let capture = root.join("jan.aws-utilization.json");
    let buckets = 14 * 24 * 12;
    let mut artifact = json!({
        "version": 1,
        "account_id": "123456789012",
        "region": "us-east-1",
        "observation": {
            "started_at": "2026-01-01T00:00:00Z",
            "ended_at": "2026-01-15T00:00:00Z",
        },
        "resources": [{
            "kind": "ec2_instance",
            "id": "i-0123456789abcdef0",
            "representative": true,
            "configuration_stable": true,
            "metrics_complete": true,
            "instance_type": "m7i.large",
            "continuously_running": true,
            "standalone": true,
            "accelerator_free": true,
            "monitoring_period_seconds": 300,
            "metrics": {
                "cpu_max_percent": vec![1.0; buckets],
                "network_in_sum_bytes": vec![100; buckets],
                "network_out_sum_bytes": vec![150; buckets],
            },
        }]
    });
    let write_capture = |artifact: &serde_json::Value| {
        fs::write(&capture, serde_json::to_vec_pretty(artifact).unwrap()).unwrap();
    };
    write_capture(&artifact);
    assert!(advisories(&scan_no_index(root, &Config::default()).unwrap()).is_empty());
    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    let check = |expected: bool| {
        let indexed = scan_with_index_parallel("cloud", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        let findings = advisories(&indexed);
        assert_eq!(findings.len(), usize::from(expected), "{findings:?}");
        if expected {
            assert_eq!(findings[0].id, "cloud.aws.ec2_idle_candidate");
            assert!(findings[0].line > 1);
        }
    };
    check(true);
    check(true);
    artifact["resources"][0]["metrics"]["cpu_max_percent"][100] = json!(null);
    write_capture(&artifact);
    check(false);
    artifact["resources"][0]["metrics"]["cpu_max_percent"][100] = json!(20);
    write_capture(&artifact);
    check(false);
}

#[test]
fn nat_routing_and_transfer_advisories_follow_saved_topology_and_evidence() {
    use serde_json::{Value, json};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let vpc = "vpc-0123456789abcdef0";
    let local = "nat-0123456789abcdef0";
    let distant = "nat-0123456789abcdef1";
    let workload = "subnet-0123456789abcdef0";
    let local_subnet = "subnet-0123456789abcdef1";
    let distant_subnet = "subnet-0123456789abcdef2";
    let private = "rtb-0123456789abcdef0";
    let public = "rtb-0123456789abcdef1";
    let igw = "igw-0123456789abcdef0";
    let resource = |kind: &str, name: &str, values: Value| {
        json!({
            "address": format!("{kind}.{name}"), "mode":"managed", "type":kind,
            "provider_name":"registry.terraform.io/hashicorp/aws", "values":values
        })
    };
    let subnet = |name, id, zone| {
        resource(
            "aws_subnet",
            name,
            json!({
                "id":id,"vpc_id":vpc,"availability_zone_id":zone
            }),
        )
    };
    let association = |name, id, route_table| {
        resource(
            "aws_route_table_association",
            name,
            json!({
                "subnet_id":id,"route_table_id":route_table
            }),
        )
    };
    let gateway = |name, id, subnet| {
        resource(
            "aws_nat_gateway",
            name,
            json!({
                "id":id,"subnet_id":subnet,"availability_mode":"zonal","connectivity_type":"public"
            }),
        )
    };
    let plan = |nat| {
        json!({
            "format_version":"1.2", "complete":true,
            "planned_values":{"root_module":{"resources":[
                subnet("workload",workload,"use1-az1"),
                subnet("local",local_subnet,"use1-az1"),
                subnet("distant",distant_subnet,"use1-az2"),
                association("workload",workload,private),
                association("local",local_subnet,public),
                association("distant",distant_subnet,public),
                gateway("local",local,local_subnet),
                gateway("distant",distant,distant_subnet),
                resource("aws_internet_gateway","edge",json!({"id":igw,"vpc_id":vpc})),
                resource("aws_route_table","workload",json!({
                    "id":private,"vpc_id":vpc,"route":[{"cidr_block":"0.0.0.0/0","nat_gateway_id":nat}]
                })),
                resource("aws_route_table","edge",json!({
                    "id":public,"vpc_id":vpc,"route":[{"cidr_block":"0.0.0.0/0","gateway_id":igw}]
                }))
            ]}},
            "resource_changes":[{"address":"aws_route_table_association.workload","mode":"managed","type":"aws_route_table_association","change":{"actions":["no-op"]}}]
        })
    };
    let mut transfer = json!({
        "kind":"cloud.aws.transfer","version":1,"account_id":"123456789012","region":"us-east-1",
        "observation":{"started_at":"2026-01-01T00:00:00Z","ended_at":"2026-01-15T00:00:00Z",
            "representative":true,"complete":true,"configuration_stable":true},
        "paths":[{"service":"s3","service_region":"us-east-1","vpc_id":vpc,
            "route_table_id":private,"nat_gateway_id":distant,"nat_interface_id":"eni-0123456789abcdef0",
            "endpoint":{"id":"vpce-0123456789abcdef0","vpc_id":vpc,"region":"us-east-1","service":"s3",
                "type":"gateway","state":"available","prefix_list_id":"pl-0123456789abcdef0","associated":false},
            "traffic":{"source":"aws_vpc_flow_logs","counting_point":"zonal_nat_workload_side",
                "evidence_ref":"traffic-capture","service_attribution_evidence_ref":"service-scope","complete":true,
                "days":vec![json!({"request_bytes":14_000_000_u64,"response_bytes":64_000_000_u64,
                    "skipped_records":0,"unattributed_records":0});14]},
            "eligibility":{"route_evidence_ref":"review-route","network_access_evidence_ref":"review-network",
                "service_access_evidence_ref":"review-service","route_coverage_verified":true,
                "network_access_verified":true,"service_access_verified":true}
        }]
    });
    let write = |name, artifact: &Value| {
        fs::write(
            root.join(name),
            serde_json::to_vec_pretty(artifact).unwrap(),
        )
        .unwrap();
    };
    write("network.tfplan.json", &plan(distant));
    write("network.aws-transfer.json", &transfer);

    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root, &cfg).unwrap()).is_empty());
    cfg.advisory.infrastructure = true;
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("nat-paths", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisory_ids(&indexed), expected);
        assert!(advisories(&indexed).iter().all(|d| d.line > 1));
    };
    let expected = [
        "cloud.aws.nat_gateway_endpoint_candidate",
        "terraform.cost.cross_az_nat_routing",
    ];
    check(&expected);
    check(&expected);
    transfer["paths"][0]["traffic"]["days"][0]["skipped_records"] = json!(1);
    write("network.aws-transfer.json", &transfer);
    check(&expected[1..]);
    write("network.tfplan.json", &plan(local));
    check(&[]);
}

#[test]
fn cargo_review_traces_reachable_duplicate_versions_without_exporting_local_ids() {
    use serde_json::{Value, json};

    let source = "registry+https://github.com/rust-lang/crates.io-index";
    let crate_id = "path+file:///private/synthetic-workspace#app@1.0.0";
    let dependency_version = |version: &str| format!("{source}#shared@{version}");
    let package =
        |id: &str, name: &str, version: &str, source: Option<&str>, dependencies: Vec<Value>| {
            json!({
                "id": id, "name": name, "version": version, "source": source,
                "dependencies": dependencies,
                "features": {},
                "targets": [{"kind": ["lib"], "name": name}],
            })
        };
    let dependency = |alias: &str, req: &str| {
        json!({
            "name": "shared", "rename": alias, "req": req, "optional": false,
            "uses_default_features": true, "features": [], "kind": null, "target": null,
        })
    };
    let packages = vec![
        package(
            crate_id,
            "app",
            "1.0.0",
            None,
            vec![dependency("legacy", "^1"), dependency("current", "^2")],
        ),
        package(
            &dependency_version("1.1.0"),
            "shared",
            "1.1.0",
            Some(source),
            vec![],
        ),
        package(
            &dependency_version("2.1.0"),
            "shared",
            "2.1.0",
            Some(source),
            vec![],
        ),
    ];
    let mut metadata = json!({
        "version": 1,
        "workspace_members": [crate_id],
        "packages": packages,
        "resolve": {"nodes": [
            {"id": crate_id, "deps": [
                {"name": "legacy", "pkg": dependency_version("1.1.0"), "dep_kinds": [{"kind": null, "target": null}]},
                {"name": "current", "pkg": dependency_version("2.1.0"), "dep_kinds": [{"kind": null, "target": null}]},
            ]},
            {"id": dependency_version("1.1.0"), "deps": []},
            {"id": dependency_version("2.1.0"), "deps": []},
        ]}
    });
    let root = tempfile::tempdir().unwrap();
    let artifact = root.path().join("build.cargo-metadata.json");
    let write_metadata = |value: &Value| {
        fs::write(&artifact, serde_json::to_string_pretty(value).unwrap()).unwrap();
    };
    write_metadata(&metadata);
    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root.path(), &cfg).unwrap()).is_empty());
    cfg.advisory.performance = PerformanceMode::Full;
    let scan = || {
        let indexed =
            scan_with_index_parallel("cargo-review", pool.clone(), &cfg, false, root.path())
                .unwrap();
        let unindexed = scan_no_index(root.path(), &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        indexed
    };
    for _ in 0..2 {
        let findings = scan();
        let finding = findings
            .iter()
            .find(|item| item.id == "perf.cargo.duplicate_dependency_version")
            .unwrap();
        let reported = serde_json::to_string(&finding).unwrap();
        assert!(reported.contains("shared@1.1.0"));
        assert!(reported.contains("shared@2.1.0"));
        assert!(!reported.contains("synthetic-workspace"));
        assert!(!reported.contains("github.com"));
    }
    metadata["resolve"]["nodes"][0]["deps"]
        .as_array_mut()
        .unwrap()
        .pop();
    write_metadata(&metadata);
    assert!(advisories(&scan()).is_empty());
}

#[test]
fn cargo_compiler_and_timing_captures_refresh_in_the_advisory_index() {
    use serde_json::{Value, json};

    let root = tempfile::tempdir().unwrap();
    let durations = |proposed_ms| {
        json!({
            "schema_version": 1,
            "workload": {
                "cargo": "1.97.1", "rustc": "1.97.1", "host": "aarch64-apple-darwin",
                "target": "aarch64-apple-darwin", "profile": "dev", "jobs": 4, "packages": [],
                "all_targets": false, "default_features": true, "all_features": false,
                "features": [], "cache": "cold_cargo",
            },
            "pairs": (0..4).map(|index| json!({
                "order": if index % 2 == 0 { "baseline_first" } else { "proposed_first" },
                "baseline_ms": 4_000, "proposed_ms": proposed_ms,
            })).collect::<Vec<_>>(),
        })
    };
    let timing = r#"<html>
<title>Cargo Build Timings — app 0.1.0</title>
<table class="my-table summary-table">
<tr><td>Targets:</td><td>app 0.1.0 (lib)</td></tr>
<tr><td>Profile:</td><td>dev</td></tr>
<tr><td>Fresh units:</td><td>0</td></tr>
<tr><td>Dirty units:</td><td>2</td></tr>
<tr><td>Total time:</td><td>3.0s</td></tr>
</table>
<script>
DURATION = 3;
const UNIT_DATA = [
  {"i":0,"name":"library","version":"1.0.0","mode":"todo","target":"","features":[],"start":0.1,"duration":1.5},
  {"i":1,"name":"library","version":"2.0.0","mode":"todo","target":"","features":[],"start":0.1,"duration":2.0}
];
const CONCURRENCY_DATA = [];
</script>
</html>"#;
    let target =
        json!({"name": "app", "kind": ["lib"], "src_path": "/workspace/src/lib.rs", "test": true});
    let profiles = [false, true];
    let artifacts = profiles.map(|test| {
        json!({
            "reason": "compiler-artifact", "fresh": false, "package_id": "app", "target": target,
            "manifest_path": "/workspace/Cargo.toml", "profile": { "test": test }, "features": [],
        })
    });
    let units = profiles.map(|test| {
        json!({
            "package_id": "app", "target": target, "features": [], "test": test,
            "externs": ["my_alias"], "unused": ["my_alias"],
        })
    });
    let role = json!({"kind": null, "target": null});
    let mut unused = json!({
        "schema_version": 1,
        "metadata": {
            "version": 1, "workspace_members": ["app"],
            "packages": [{
                "id": "app", "name": "app", "version": "0.1.0", "links": null,
                "manifest_path": "/workspace/Cargo.toml", "targets": [target], "features": {},
                "dependencies": [{
                    "name": "library", "rename": "my_alias", "optional": false, "features": [],
                    "uses_default_features": true, "kind": null, "target": null,
                }],
            }, {
                "id": "library", "name": "library", "version": "0.2.0", "links": null,
                "manifest_path": "/library/Cargo.toml", "targets": [], "features": {}, "dependencies": [],
            }],
            "resolve": {"nodes": [{
                "id": "app", "deps": [{"name": "my_alias", "pkg": "library", "dep_kinds": [role]}],
            }, {"id": "library", "deps": []}]},
        },
        "configurations": [{
            "name": "host", "target": "aarch64-apple-darwin", "default_features": true,
            "features": [], "all_features": false, "success": true, "artifacts": artifacts, "units": units,
        }],
    });
    let write_json = |name: &str, value: &Value| {
        fs::write(
            root.path().join(name),
            serde_json::to_vec_pretty(value).unwrap(),
        )
        .unwrap();
    };
    let write_timing = |html| fs::write(root.path().join("app.cargo-timings.html"), html).unwrap();
    write_timing(timing);
    fs::write(root.path().join("other-report.html"), timing).unwrap();
    write_json("app.cargo-build-review.json", &durations(5_000));
    write_json("app.cargo-unused.json", &unused);

    let db = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&db.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root.path(), &cfg).unwrap()).is_empty());
    cfg.advisory.performance = PerformanceMode::Full;
    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("cargo-captures", pool.clone(), &cfg, false, root.path())
                .unwrap();
        let filesystem = scan_no_index(root.path(), &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&filesystem));
        assert_eq!(advisory_ids(&indexed), expected);
    };
    let expected = [
        "perf.cargo.build_review.wall_time_regression",
        "perf.cargo.timings.duplicate_dependency_compile_time",
        "perf.cargo.unused_dependency",
    ];
    check(&expected);
    check(&expected);
    #[cfg(unix)]
    {
        let home = tempfile::tempdir().unwrap();
        let output = assert_cmd::cargo::cargo_bin_cmd!("nyx")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_DATA_HOME", home.path().join(".data"))
            .env_remove("NO_COLOR")
            .env("CLICOLOR_FORCE", "1")
            .args([
                "scan",
                "--performance",
                "--index",
                "off",
                "--no-verify",
                "--all",
            ])
            .arg(root.path().join("app.cargo-build-review.json"))
            .assert()
            .success();
        let output = std::str::from_utf8(&output.get_output().stdout).unwrap();
        assert!(
            output.lines().any(|line| {
                line.contains("\x1b[31m") && line.contains("proposed cold Cargo build added")
            }),
            "{output}"
        );
    }

    let single_version = timing.replace("2.0.0", "1.0.0");
    write_timing(&single_version);
    write_json("app.cargo-build-review.json", &durations(3_500));
    unused["configurations"][0]["units"][1]["unused"] = json!([]);
    write_json("app.cargo-unused.json", &unused);
    check(&[]);
}

#[test]
fn terraform_module_call_changes_evict_cached_child_findings() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let parent = root.join("main.tf");
    let versions = root.join("versions.tf");
    let module = root.join("service");
    fs::create_dir(&module).unwrap();
    let child = module.join("storage.tf");
    fs::write(
        &child,
        r#"
variable "retention" { type = number }
variable "blue_green_update" {
  type = object({ enabled = optional(bool) })
  default = null
}
resource "aws_db_instance" "orders" {
  backup_retention_period = var.blue_green_update != null ? coalesce(var.retention, 1) : var.retention
}"#,
    )
    .unwrap();
    let write_parent = |value: &str| {
        fs::write(
            &parent,
            format!("module \"service\" {{\n  source = \"./service\"\n  retention = {value}\n}}\n"),
        )
        .unwrap();
    };
    write_parent("0");
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    let check = |cfg: &Config, expected| {
        let indexed = scan_with_index_parallel("tf-repo", pool.clone(), cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        let found = advisories(&indexed);
        if expected {
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].id, "terraform.reliability.rds_backups_disabled");
            assert_eq!(found[0].path, child.to_str().unwrap());
            assert_eq!((found[0].line, found[0].col), (8, 3));
        } else {
            assert!(found.is_empty(), "{found:?}");
        }
    };
    for mode in [AnalysisMode::Full, AnalysisMode::Ast] {
        cfg.scanner.mode = mode;
        write_parent("0");
        check(&cfg, true);
        check(&cfg, true);
        write_parent(r#"coalesce("", 0)"#);
        check(&cfg, true);
        write_parent(r#"true ? 0 : "7""#);
        check(&cfg, true);
        write_parent("(true || null) ? 0 : 7");
        fs::write(&versions, r#"terraform { required_version = ">= 1.11" }"#).unwrap();
        check(&cfg, false);
        fs::write(&versions, r#"terraform { required_version = ">= 1.12" }"#).unwrap();
        check(&cfg, true);
        fs::remove_file(&versions).unwrap();
        check(&cfg, false);
        write_parent("true ? 7 : coalesce(null, null)");
        check(&cfg, false);
        write_parent("7");
        check(&cfg, false);
        write_parent("null");
        check(&cfg, false);
        write_parent("0");
        fs::write(module.join("storage_override.tf"), "").unwrap();
        check(&cfg, false);
        fs::remove_file(module.join("storage_override.tf")).unwrap();
        check(&cfg, true);
    }
}

#[test]
fn rust_sqlx_call_changes_invalidate_cross_file_migration_impact() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE orders (id bigint PRIMARY KEY, old_status text);",
    )
    .unwrap();
    fs::create_dir(root.join("migrations")).unwrap();
    let migration = root.join("migrations").join("001_drop_status.sql");
    fs::write(&migration, "ALTER TABLE orders DROP COLUMN old_status;").unwrap();
    let query = root.join("orders.rs");
    let write_query = |column: &str| {
        fs::write(
            &query,
            format!(
                "async fn fetch(pool: &sqlx::PgPool) {{\n    sqlx::query::<sqlx::Postgres>(\"SELECT {column} FROM orders\").fetch_all(pool).await;\n}}\n"
            ),
        )
        .unwrap();
    };
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let check = |expected| {
        let indexed =
            scan_with_index_parallel("sqlx-repo", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        let issue = indexed
            .iter()
            .find(|d| d.id == "postgres.migration-dropped-column");
        assert_eq!(issue.is_some(), expected, "{indexed:?}");
        if let Some(issue) = issue {
            assert_eq!(issue.path, migration.to_string_lossy());
            assert_eq!(issue.line, 1);
            assert!(issue.message.as_ref().unwrap().contains("orders.rs:2"));
        }
    };
    write_query("old_status");
    check(true);
    check(true);
    write_query("id");
    check(false);
    write_query("old_status");
    check(true);
    fs::remove_file(&query).unwrap();
    check(false);
}

#[cfg(unix)]
#[test]
fn a_rust_file_pass_one_cannot_read_keeps_schema_only_database_advice() {
    use std::os::unix::fs::PermissionsExt;
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE users (id bigint, age int);\nCREATE INDEX a ON users (age);\nCREATE INDEX b ON users (age);\n",
    )
    .unwrap();
    let locked = root.join("locked.rs");
    fs::write(&locked, "fn main() {}\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&locked).is_ok() {
        // Root reads the file anyway.
        return;
    }
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let found = scan_no_index(root, &cfg).unwrap();
    assert!(
        advisory_ids(&found).contains(&"postgres.duplicate-index"),
        "{found:?}"
    );
}

#[test]
fn changing_a_migration_invalidates_advice_on_an_unchanged_query() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    let migrations = root.join("migrations");
    fs::create_dir(&migrations).unwrap();
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE orders (id bigint PRIMARY KEY, customer_id bigint, created_at timestamp);",
    )
    .unwrap();
    fs::write(
        root.join("recent_orders.sql"),
        "SELECT id FROM orders WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 20;",
    )
    .unwrap();
    let migration = migrations.join("001_index.sql");
    fs::write(&migration, "").unwrap();
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.database = true;

    let check = |expected| {
        let indexed =
            scan_with_index_parallel("sql-repo", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(
            indexed.iter().any(|d| d.id == "postgres.composite-index"),
            expected,
            "{indexed:?}"
        );
    };
    check(true);
    check(true);
    fs::write(
        &migration,
        "CREATE INDEX orders_recent ON orders (customer_id, created_at DESC);",
    )
    .unwrap();
    check(false);
    fs::remove_file(&migration).unwrap();
    check(true);
}

#[test]
fn generated_constraint_changes_refresh_index_recommendations() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    let migrations = root.join("migrations");
    fs::create_dir(&migrations).unwrap();
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE posts (id bigint, age integer UNIQUE, name text);",
    )
    .unwrap();
    let query = root.join("posts.sql");
    fs::write(&query, "SELECT id FROM posts WHERE age = $1 ORDER BY name;").unwrap();
    let migration = migrations.join("001_post_age.sql");
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.database = true;

    for (sql, expected) in [
        ("", false),
        ("ALTER TABLE posts DROP CONSTRAINT posts_age_key;", true),
        (
            "ALTER TABLE posts DROP CONSTRAINT posts_age_key; ALTER TABLE posts ADD UNIQUE (age);",
            false,
        ),
    ] {
        fs::write(&migration, sql).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        let suggestion = unindexed
            .iter()
            .find(|d| d.id == "postgres.composite-index");
        assert_eq!(
            suggestion.map(|d| d.path.as_str()),
            expected.then(|| query.to_str().unwrap())
        );
        for _ in 0..2 {
            let indexed =
                scan_with_index_parallel("generated-key", pool.clone(), &cfg, false, root).unwrap();
            assert_eq!(normalized(&indexed), normalized(&unindexed));
        }
    }
}

#[test]
fn postgres_transaction_edits_refresh_schema_and_migration_findings() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let migration_dir = root.join("migrations");
    fs::create_dir(&migration_dir).unwrap();
    let migration = migration_dir.join("001_change_status.sql");
    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE orders (id bigint PRIMARY KEY, customer_id bigint, created_at timestamp, legacy_status text);",
    ).unwrap();
    fs::write(
        root.join("queries.sql"),
        "SELECT legacy_status FROM orders;\nSELECT id FROM orders WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 20;",
    ).unwrap();
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.database = true;
    let candidate = "postgres.composite-index";
    let dropped = "postgres.migration-dropped-column";
    let forbidden = "postgres.migration-transaction-statement";

    let check = |expected: &[&str]| {
        let indexed =
            scan_with_index_parallel("pg-migration-tx", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        let mut relevant: Vec<_> = indexed
            .iter()
            .filter(|finding| [candidate, dropped, forbidden].contains(&finding.id.as_str()))
            .collect();
        relevant.sort_by_key(|finding| finding.id.as_str());
        assert_eq!(
            relevant
                .iter()
                .map(|finding| finding.id.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        if let Some(issue) = relevant.iter().find(|finding| finding.id == forbidden) {
            assert_eq!(issue.path, migration.to_string_lossy());
            assert_eq!(issue.line, 3);
            assert!(
                issue
                    .message
                    .as_deref()
                    .unwrap()
                    .contains("CREATE INDEX CONCURRENTLY")
            );
        }
    };
    fs::write(&migration, "BEGIN;\nSAVEPOINT stage;\nALTER TABLE orders DROP COLUMN legacy_status;\nROLLBACK TO SAVEPOINT stage;\nCOMMIT;\n").unwrap();
    check(&[candidate]);
    check(&[candidate]);

    fs::write(&migration, "BEGIN;\nSAVEPOINT stage;\nALTER TABLE orders DROP COLUMN legacy_status;\nRELEASE SAVEPOINT stage;\nCOMMIT;\n").unwrap();
    check(&[candidate, dropped]);

    fs::write(&migration, "BEGIN;\nALTER TABLE orders DROP COLUMN legacy_status;\nCREATE INDEX CONCURRENTLY orders_recent ON orders (customer_id, created_at DESC);\nCOMMIT;\n").unwrap();
    check(&[candidate, forbidden]);
    check(&[candidate, forbidden]);

    fs::write(
        &migration,
        "CREATE INDEX CONCURRENTLY orders_recent ON orders (customer_id, created_at DESC);\n",
    )
    .unwrap();
    check(&[]);
}

#[test]
fn postgres_plan_cache_distinguishes_blocking_sort_from_streaming_limit() {
    use serde_json::{Value, json};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let artifact = root.join("orders.pg-plan.json");
    let mut scan = json!({
        "Node Type":"Seq Scan", "Parent Relationship":"Outer", "Plan Rows":50_000, "Actual Rows":100, "Actual Loops":1
    });
    let mut plan = json!([{"Query Identifier":-2001,"Plan":{
        "Node Type":"Limit", "Plan Rows":10, "Actual Rows":10, "Actual Loops":1, "Plans":[{
            "Node Type":"Sort", "Parent Relationship":"Outer", "Sort Method":"top-N heapsort",
            "Sort Space Type":"Memory", "Sort Space Used":26, "Plan Rows":50_000,
            "Actual Rows":10, "Actual Loops":1, "Plans":[scan.clone()]
        }]
    }}]);
    let write =
        |value: &Value| fs::write(&artifact, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    write(&plan);
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    assert!(advisories(&scan_no_index(root, &cfg).unwrap()).is_empty());
    cfg.advisory.database = true;
    let check = |estimate_error| {
        let indexed =
            scan_with_index_parallel("pg-limit-plan", pool.clone(), &cfg, false, root).unwrap();
        let unindexed = scan_no_index(root, &cfg).unwrap();
        assert_eq!(normalized(&indexed), normalized(&unindexed));
        assert_eq!(advisories(&indexed).len(), usize::from(estimate_error));
        if estimate_error {
            let finding = indexed
                .iter()
                .find(|finding| finding.id == "postgres.plan.row_estimate_error")
                .unwrap();
            assert!(finding.labels.iter().any(|(name, value)| {
                name == "JSON pointer" && value == "/0/Plan/Plans/0/Plans/0"
            }));
        }
    };
    check(true);
    check(true);
    scan["Actual Rows"] = json!(10);
    plan[0]["Plan"]["Plans"][0] = scan;
    write(&plan);
    check(false);
}

#[cfg(unix)]
#[test]
fn explicitly_selected_review_appears_in_json_and_sarif() {
    let home = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let artifact = source.path().join("orders.pg-plan.json");
    fs::write(&artifact, PLAN).unwrap();
    for format in ["json", "sarif"] {
        let output = assert_cmd::cargo::cargo_bin_cmd!("nyx")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_DATA_HOME", home.path().join(".data"))
            .args([
                "scan",
                "--no-verify",
                "--database",
                "--index",
                "off",
                "--format",
                format,
            ])
            .arg(&artifact)
            .assert()
            .success();
        let value: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        let id = if format == "json" {
            &value["findings"][0]["id"]
        } else {
            &value["runs"][0]["results"][0]["ruleId"]
        };
        assert_eq!(id, "postgres.plan.sort_spill");
        assert!(!value.to_string().contains("private_export_expression"));
    }
    let output = assert_cmd::cargo::cargo_bin!("nyx");
    let result = assert_cmd::Command::new(output)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("XDG_DATA_HOME", home.path().join(".data"))
        .args(["scan", "--all-domains", "--explain-engine"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let explanation = String::from_utf8(result.stdout).unwrap();
    assert!(
        explanation
            .lines()
            .any(|line| line.contains("Performance review") && line.contains("full"))
    );
    for name in ["Database review", "Infrastructure review", "API review"] {
        assert!(
            explanation
                .lines()
                .any(|line| line.contains(name) && line.contains("on"))
        );
    }
}
