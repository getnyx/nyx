use nyx_scanner::commands::scan::scan_with_index_parallel;
use nyx_scanner::database::index::Indexer;
use nyx_scanner::patterns::Severity;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::{Config, config::AnalysisMode};
use std::fs::File;

const SIZE_LIMIT: &str = "advisory.artifact_size_limit";
const ONE_MIB: u64 = 1_048_576;

#[test]
fn reports_oversized_artifacts_in_the_selected_domain() {
    let root = tempfile::tempdir().unwrap();
    let database = tempfile::tempdir().unwrap();
    let openapi = root.path().join("api.openapi-review.json");
    for file in [
        "api.openapi-review.json",
        "ignored.openapi-review.json",
        "dependencies.cargo-metadata.json",
        "large.rs",
    ] {
        File::create(root.path().join(file))
            .unwrap()
            .set_len(ONE_MIB + 1)
            .unwrap();
    }

    let mut cfg = Config::default();
    cfg.advisory.apis = true;
    cfg.scanner.max_file_size_mb = Some(1);
    cfg.scanner.min_severity = Severity::Medium;
    cfg.scanner.excluded_files = vec!["ignored.openapi-review.json".into()];

    for (name, mode) in [("ast", AnalysisMode::Ast), ("full", AnalysisMode::Full)] {
        cfg.scanner.mode = mode;
        let pool = Indexer::init(&database.path().join(format!("{name}.db"))).unwrap();
        for scope in [root.path(), openapi.as_path()] {
            let unindexed = scan_no_index(scope, &cfg).unwrap();
            let indexed = scan_with_index_parallel(name, pool.clone(), &cfg, false, scope).unwrap();
            for findings in [unindexed, indexed] {
                assert_eq!(findings.len(), 1, "{findings:?}");
                let finding = &findings[0];
                assert_eq!(finding.id, SIZE_LIMIT);
                assert_eq!(finding.path, openapi.to_string_lossy());
                let message = finding.message.as_deref().unwrap();
                assert!(message.contains("1 MiB"));
                assert!(message.contains("scanner.max_file_size_mb"));
            }
        }
    }
}

#[test]
fn a_named_artifact_at_the_limit_is_analyzed() {
    let root = tempfile::tempdir().unwrap();
    let openapi = root.path().join("api.openapi-review.json");
    let review = r#"{
        "version": 1,
        "before": {
            "openapi": "3.0.3",
            "info": {"title": "Example", "version": "1"},
            "paths": {"/example": {"get": {"responses": {"200": {"description": "OK"}}}}}
        },
        "after": {
            "openapi": "3.0.3",
            "info": {"title": "Example", "version": "2"},
            "paths": {}
        }
    }"#;
    let mut bytes = review.as_bytes().to_vec();
    bytes.resize(ONE_MIB as usize, b' ');
    std::fs::write(&openapi, bytes).unwrap();

    let mut cfg = Config::default();
    cfg.advisory.apis = true;
    cfg.scanner.max_file_size_mb = Some(1);

    let findings = scan_no_index(&openapi, &cfg).unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, "openapi.compat.operation_removed");
}
