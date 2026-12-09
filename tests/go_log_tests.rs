use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::{collections::BTreeSet, path::Path};

fn config() -> Config {
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    config.scanner.verify = false;
    config.scanner.read_vcsignore = false;
    config.scanner.include_nonprod = true;
    config
}

fn file_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

/// Lines marked `// record` write request text that can contain CR or LF to
/// a plain-text log. Every other log call quotes, encodes or removes the
/// line breaks, discards the record, or writes no request text.
#[test]
fn go_standard_logger_reports_only_unescaped_request_records() {
    let dir = Path::new(env!("NYX_TEST_DATA_ROOT")).join("tests/fixtures/log_records/go");
    let mut expected = BTreeSet::new();
    let mut log_lines = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let file = entry.unwrap().path();
        let source = std::fs::read_to_string(&file).unwrap();
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        for (idx, line) in source.lines().enumerate() {
            if line.trim_end().ends_with("// record") {
                expected.insert((name.clone(), idx + 1));
            }
            if line.contains("log.") || line.contains("os.Std") || line.contains("Logger.") {
                log_lines.insert((name.clone(), idx + 1));
            }
        }
    }
    let findings = nyx_scanner::scan_no_index(&dir, &config()).unwrap();
    // A log call alone is not an unguarded sink or an error fallthrough.
    let structural: Vec<_> = findings
        .iter()
        .filter(|d| {
            matches!(
                d.id.as_str(),
                "cfg-unguarded-sink" | "cfg-error-fallthrough"
            )
        })
        .filter(|d| log_lines.contains(&(file_name(&d.path), d.line)))
        .map(|d| (file_name(&d.path), d.line, d.id.clone()))
        .collect();
    assert!(structural.is_empty(), "{structural:?}");
    // Literal values carry no record text, so a dead `return nil` after a
    // fatal log call is not a disabled sanitizer.
    let dead_sanitizers: Vec<_> = findings
        .iter()
        .filter(|d| d.id == "cfg-unreachable-sanitizer")
        .map(|d| (file_name(&d.path), d.line))
        .collect();
    assert!(dead_sanitizers.is_empty(), "{dead_sanitizers:?}");
    let found: BTreeSet<_> = findings
        .iter()
        .filter(|d| d.id.starts_with("taint-log-injection"))
        .map(|d| (file_name(&d.path), d.line))
        .collect();
    assert_eq!(found, expected);
}
