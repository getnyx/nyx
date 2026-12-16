use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::{AnalysisMode, PerformanceMode};
use std::fs;
use std::path::Path;

const REPEATED: &str = "perf.python.http_repeated_request";
const STABLE_CLIENTS: &str = r#"import httpx
import json
import requests

def requests_session(items):
    results = []
    with requests.Session() as session:
        for item in items:
            response = session.get("https://example.test/catalog", timeout=3)
            results.append((item, response.status_code))
    return results

async def httpx_async_client(items):
    results = []
    async with httpx.AsyncClient() as client:
        for item in items:
            response = await client.head("https://example.test/catalog")
            results.append((item, response.status_code))
    return results

def fresh_clients(urls, payload):
    for url in urls:
        requests.get(url)
    return requests.post("https://example.test/catalog", timeout=3, json=json.dumps(payload))
"#;

const IN_LOOP: &str = r#"import httpx

def statuses(urls):
    results = []
    client = httpx.Client()
    for url in urls:
        response = client.get("https://example.test/private_url_marker", params={"scope": "private_argument_marker"})
        results.append((url, response.status_code))
    client.close()
    return results
"#;

const HOISTED: &str = r#"import httpx

def statuses(urls):
    results = []
    client = httpx.Client()
    response = client.get("https://example.test/private_url_marker", params={"scope": "private_argument_marker"})
    for url in urls:
        results.append((url, response.status_code))
    client.close()
    return results
"#;

fn http_findings(mut findings: Vec<Diag>) -> Vec<Diag> {
    findings.retain(|item| item.id.starts_with("perf.python.http_"));
    findings.sort_by(|a, b| (&a.path, a.line, &a.id).cmp(&(&b.path, b.line, &b.id)));
    findings
}

#[test]
fn context_managed_requests_follow_timeout_and_reachability_edits() {
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("requests.py");
    let index = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    let initial = r#"import requests

async def check(url):
    with requests.Session() as session:
        False and session.get(url)
        session.head(url)
"#;
    let edited = initial
        .replace("False and", "True and")
        .replace("session.head(url)", "session.head(url, timeout=3)");
    for mode in [AnalysisMode::Ast, AnalysisMode::Full] {
        cfg.scanner.mode = mode;
        for (contents, line) in [(initial, 6), (edited.as_str(), 5)] {
            fs::write(&path, contents).unwrap();
            let expected = http_findings(scan_no_index(source.path(), &cfg).unwrap());
            assert_eq!(expected.len(), 1);
            assert_eq!(expected[0].id, "perf.python.http_missing_timeout");
            assert_eq!(expected[0].line, line);
            for _ in 0..2 {
                let indexed = http_findings(
                    scan_with_index_parallel(
                        "http-control",
                        pool.clone(),
                        &cfg,
                        false,
                        source.path(),
                    )
                    .unwrap(),
                );
                assert_eq!(
                    serde_json::to_value(indexed).unwrap(),
                    serde_json::to_value(&expected).unwrap()
                );
            }
        }
    }
}

#[test]
fn repeated_http_requests_follow_source_edits_in_warm_indexes() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    fs::write(root.join("clients.py"), STABLE_CLIENTS).unwrap();
    let edited = root.join("edited.py");
    let stable = [
        ("clients.py", 9, REPEATED),
        ("clients.py", 17, REPEATED),
        ("clients.py", 23, "perf.python.http_client_per_iteration"),
        ("clients.py", 23, "perf.python.http_missing_timeout"),
        ("clients.py", 24, "perf.python.http_json_double_encode"),
    ];
    let mut with_repeated = stable.to_vec();
    with_repeated.push(("edited.py", 7, REPEATED));

    for mode in [AnalysisMode::Ast, AnalysisMode::Full] {
        fs::write(&edited, IN_LOOP).unwrap();
        let index = tempfile::tempdir().unwrap();
        let pool = Indexer::init(&index.path().join("scan.db")).unwrap();
        let mut cfg = Config::default();
        cfg.scanner.mode = mode;
        let check = |cfg: &Config, expected: &[(&str, usize, &str)]| {
            let indexed = http_findings(
                scan_with_index_parallel("http-repetition", pool.clone(), cfg, false, root)
                    .unwrap(),
            );
            let unindexed = http_findings(scan_no_index(root, cfg).unwrap());
            let output = serde_json::to_value(&indexed).unwrap();
            assert_eq!(
                output,
                serde_json::to_value(&unindexed).unwrap(),
                "{mode:?}"
            );
            let actual: Vec<_> = indexed
                .iter()
                .map(|item| {
                    let file = Path::new(&item.path).file_name().unwrap().to_str().unwrap();
                    (file, item.line, item.id.as_str())
                })
                .collect();
            assert_eq!(actual, expected, "{mode:?}");
            let output = output.to_string();
            assert!(!output.contains("private_url_marker"));
            assert!(!output.contains("private_argument_marker"));
        };

        check(&cfg, &[]);
        cfg.advisory.performance = PerformanceMode::Full;
        check(&cfg, &with_repeated);
        check(&cfg, &with_repeated);
        // A change from a fixed request to a per-item URL or query
        // parameter moves it to the structural rule in full scans.
        let mut with_per_item = stable.to_vec();
        if mode == AnalysisMode::Full {
            with_per_item.push(("edited.py", 7, "perf.python.http_request_in_loop"));
        }

        fs::write(
            &edited,
            IN_LOOP.replace(r#""https://example.test/private_url_marker""#, "url"),
        )
        .unwrap();
        check(&cfg, &with_per_item);
        fs::write(&edited, IN_LOOP).unwrap();
        check(&cfg, &with_repeated);

        fs::write(
            &edited,
            IN_LOOP.replace(r#""private_argument_marker""#, "url"),
        )
        .unwrap();
        check(&cfg, &with_per_item);
        fs::write(&edited, IN_LOOP).unwrap();
        check(&cfg, &with_repeated);

        fs::write(&edited, HOISTED).unwrap();
        check(&cfg, &stable);

        cfg.advisory.performance = PerformanceMode::Off;
        check(&cfg, &[]);
    }
}
