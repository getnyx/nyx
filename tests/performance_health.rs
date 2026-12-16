use nyx_scanner::commands::scan::scan_with_index_parallel;
use nyx_scanner::database::index::Indexer;
use nyx_scanner::patterns::FindingCategory;
use nyx_scanner::server::health::score_scan;
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::PerformanceMode;

#[test]
fn only_full_performance_review_affects_dashboard_health() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    // Twenty quality advisories cost one full point on the dashboard.
    let body = "    time.sleep(1)\n".repeat(20);
    std::fs::write(
        root.join("worker.py"),
        format!("import time\n\nasync def job():\n{body}"),
    )
    .unwrap();

    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let default = Config::default();
    let mut review = default.clone();
    review.advisory.performance = PerformanceMode::Full;
    let mut disabled = default.clone();
    disabled.advisory.performance = PerformanceMode::Off;

    // Reuse the index both within a mode and when switching back to defaults.
    for (cfg, count, score) in [
        (&default, 20, 100),
        (&review, 20, 99),
        (&disabled, 0, 100),
        (&default, 20, 100),
    ] {
        for _ in 0..2 {
            let findings =
                scan_with_index_parallel("health", pool.clone(), cfg, false, root).unwrap();
            assert_eq!(findings.len(), count);
            for finding in &findings {
                assert_eq!(finding.id, "perf.python.blocking_sleep");
                assert_eq!(
                    finding.category,
                    if cfg.advisory.performance == PerformanceMode::Full {
                        FindingCategory::Quality
                    } else {
                        FindingCategory::Performance
                    }
                );
            }

            let health = score_scan(&findings, Some(1), root);
            assert_eq!(health.score, score);
            assert_eq!(health.grade, "A");
            let components: Vec<_> = health
                .components
                .iter()
                .map(|c| (c.label.as_str(), c.adjustment, c.score))
                .collect();
            let mut expected = vec![("Finding density", 0, 100)];
            if cfg.advisory.performance == PerformanceMode::Full {
                expected.push(("Quality advisories", -1, 99));
            }
            assert_eq!(components, expected);
        }
    }
}
