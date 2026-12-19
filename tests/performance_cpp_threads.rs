//! Count creation attempts when each range element starts one std::thread.
use nyx_scanner::{
    ast::run_rules_on_bytes,
    commands::scan::Diag,
    performance::{AsyncPattern, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

const THREADS: &str = "perf.cpp.unbounded_threads";
const START: &str = "jobs.emplace_back(worker, row);";
const JOIN: &str = "for (auto& job : jobs) job.join();";
const SPAWN: &str = r#"#include <thread>
#include <vector>
void worker(int);
void spawn(const std::vector<int>& rows) {
    std::vector<std::thread> jobs;
    for (int row : rows) {
        jobs.emplace_back(worker, row);
    }
    for (auto& job : jobs) job.join();
}
"#;

fn scan(src: &str, config: &Config) -> Vec<Diag> {
    run_rules_on_bytes(src.as_bytes(), Path::new("jobs.cpp"), config, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == THREADS)
        .collect()
}

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    cfg
}

#[test]
fn one_attempt_per_input_including_nested_thread_construction() {
    for code in [
        SPAWN.to_owned(),
        SPAWN.replace(START, "jobs.push_back(std::thread(worker, row));"),
        SPAWN
            .replace("void worker(int);", "static void worker(int n) {}")
            .replace("int row", "const auto& row")
            .replace(JOIN, "for (std::thread& t : jobs) { t.join(); }"),
    ] {
        let hits = scan(&code, &full());
        let [hit] = hits.as_slice() else {
            panic!("{code} {hits:?}")
        };
        let work = hit.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(
            (hit.line, work.loop_span.line, work.operation_span.line),
            (7, 6, 7)
        );
        assert_eq!(work.async_pattern, Some(AsyncPattern::ThreadLaunch));
        assert_eq!(work.work_unit.as_deref(), Some("thread creation attempts"));
        assert_eq!(work.iteration_bound.as_deref(), Some("rows.size()"));
        assert_eq!(work.work_bound.as_deref(), Some("rows.size()"));
        assert_eq!(work.bound_kind, WorkBoundKind::Input);
    }
}

#[test]
fn require_a_visible_worker_and_a_separate_join_over_the_same_handles() {
    for src in [
        SPAWN.replace("#include <thread>", ""),
        SPAWN.replace("#include <vector>", "#include \"local.h\""),
        format!("#define worker redirect\n{SPAWN}"),
        SPAWN.replace("void worker(int);", ""),
        SPAWN.replace("void worker(int);", "void worker(long);"),
        SPAWN.replace("void worker(int);", "void worker(int); void worker(long);"),
        SPAWN.replace("void worker(int);", "void (*worker)(int);"),
        SPAWN.replace(START, "worker(row);"),
        SPAWN.replace(START, "jobs.emplace_back(worker, 42);"),
        SPAWN.replace(START, "jobs.emplace_back(worker, prepare(row));"),
        SPAWN.replace("std::vector<std::thread>", "std::vector<Task>"),
        SPAWN.replace(START, "jobs.push_back(Task(worker, row));"),
        SPAWN.replace("job.join()", "job.detach()"),
        SPAWN.replace("job.join()", "other.join()"),
        SPAWN.replace("job : jobs", "job : other"),
        SPAWN.replace(JOIN, ""),
    ] {
        assert!(scan(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn skip_paced_bounded_and_partial_launches() {
    for src in [
        SPAWN.replace("rows", "batch"),
        SPAWN.replace("rows", "workers"),
        SPAWN.replace("spawn", "create_pool"),
        SPAWN.replace("for (int", "if (rows.size() > 32) return; for (int"),
        SPAWN.replace(START, &format!("wait_for_slot(); {START}")),
        SPAWN.replace(START, &format!("if (ready(row)) {START}")),
        SPAWN.replace(START, &format!("{START} break;")),
        SPAWN
            .replace(JOIN, "")
            .replace(START, &format!("{START} jobs.back().join();")),
        SPAWN.replace(
            START,
            &format!("{START} if (jobs.size() == 4) {{ {JOIN} jobs.clear(); }}"),
        ),
    ] {
        assert!(scan(&src, &full()).is_empty(), "{src}");
    }
}

#[test]
fn only_full_review_enables_the_rule_and_suppression_still_applies() {
    assert!(scan(SPAWN, &Config::default()).is_empty());
    let mut cfg = full();
    cfg.advisory.performance = PerformanceMode::Off;
    cfg.advisory.database = true;
    assert!(scan(SPAWN, &cfg).is_empty());
    let mut cfg = full();
    cfg.analysis.disabled_rules.push(THREADS.into());
    assert!(scan(SPAWN, &cfg).is_empty());
}

#[cfg(unix)]
#[test]
fn indexed_replay_keeps_one_site_and_clears_it_after_an_immediate_join() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use serde_json::Value;
    use std::fs;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let root = home.join("app");
    fs::create_dir(&root).unwrap();
    let jobs = root.join("jobs.cpp");
    fs::write(
        &jobs,
        SPAWN.replace(START, "jobs.push_back(std::thread(worker, row));"),
    )
    .unwrap();
    let review = |index: &str, flag: &str| {
        let output = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--all",
                "--quiet",
                "--no-verify",
                "--format",
                "json",
                "--index",
                index,
                flag,
            ])
            .arg(&root)
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["id"] == THREADS)
            .cloned()
            .collect::<Vec<_>>()
    };
    let expected = review("off", "--performance");
    assert_eq!(expected.len(), 1);
    assert_eq!(review("rebuild", "--performance"), expected);
    assert_eq!(review("auto", "--performance"), expected);
    assert!(review("auto", "--no-performance").is_empty());
    assert_eq!(review("auto", "--performance"), expected);
    fs::write(
        &jobs,
        SPAWN
            .replace(JOIN, "")
            .replace(START, &format!("{START} jobs.back().join();")),
    )
    .unwrap();
    assert!(review("auto", "--performance").is_empty());
}
