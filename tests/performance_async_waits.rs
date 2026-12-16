//! Full-review sequential waits, including evidence shared with per-item HTTP.
#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

const PY_FILE: &str = "perf.python.sequential_await";
const RS_FILE: &str = "perf.rust.sequential_await";
const PY_HTTP: &str = "perf.python.http_request_in_loop";
const RS_HTTP: &str = "perf.rust.http_request_in_loop";
const FULL: &[&str] = &["--performance"];

struct Project(TempDir);

impl Project {
    fn new() -> Self {
        let project = Self(tempfile::tempdir().unwrap());
        fs::create_dir_all(project.0.path().join("app/src")).unwrap();
        project
    }

    fn write(&self, path: &str, code: &str) {
        fs::write(self.0.path().join("app").join(path), code).unwrap();
    }

    fn scan(&self, index: &str, flags: &[&str]) -> Vec<Value> {
        let home = self.0.path();
        let output = cargo_bin_cmd!("nyx")
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("NO_COLOR", "1")
            .env_remove("NYX_INCREMENTAL_VERIFY")
            .env_remove("RUST_LOG")
            .args([
                "scan",
                "--no-verify",
                "--quiet",
                "--format",
                "json",
                "--all",
                "--index",
                index,
            ])
            .args(flags)
            .arg(home.join("app"))
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
        let mut reads: Vec<Value> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| {
                matches!(
                    d["id"].as_str(),
                    Some(PY_FILE | RS_FILE | PY_HTTP | RS_HTTP)
                )
            })
            .cloned()
            .collect();
        reads.sort_by_key(|d| (d["id"].to_string(), d["line"].as_u64()));
        reads
    }
}

fn work(finding: &Value) -> &Value {
    &finding["evidence"]["performance"]
}

#[test]
fn file_reads_follow_the_awaited_path_and_recheck_changed_helpers() {
    let app = Project::new();
    app.write(
        "reports.py",
        r#"import asyncio
from pathlib import Path
from helpers import read_one

async def sizes(paths: list[Path]):
    return [await asyncio.to_thread(Path.read_bytes, path) for path in paths]

async def pages(paths: list[Path]):
    results = []
    for path in paths:
        results.append(await read_one(path))
    return results
"#,
    );
    let python = r#"from asyncio import sleep, to_thread
from pathlib import Path

async def read_one(path: Path):
    return await to_thread(path.read_text)
"#;
    app.write("helpers.py", python);
    app.write(
        "src/lib.rs",
        r#"mod helpers;
async fn contents(paths: &[&str]) {
    let mut results = Vec::new();
    for &path in paths {
        results.push(tokio::fs::read(path).await);
    }
}
async fn names(paths: &[&str]) {
    for &path in paths {
        let _ = helpers::read_one(path).await;
    }
}
"#,
    );
    let rust = r#"pub async fn read_one(path: &str) -> std::io::Result<String> {
    tokio::fs::read_to_string(path).await
}
"#;
    app.write("src/helpers.rs", rust);
    for flags in [
        &[][..],
        &["--no-performance", "--database"],
        &["--performance", "--mode", "ast"],
    ] {
        assert!(app.scan("auto", flags).is_empty(), "{flags:?}");
    }
    let clean = app.scan("off", FULL);
    let expected = [
        (PY_FILE, 6, 6, None),
        (PY_FILE, 11, 10, Some(5)),
        (RS_FILE, 5, 4, None),
        (RS_FILE, 10, 9, Some(2)),
    ];
    assert_eq!(clean.len(), expected.len(), "{clean:?}");
    for (d, (id, line, header, helper)) in clean.iter().zip(expected) {
        let proof = work(d);
        assert_eq!(d["id"], id);
        assert_eq!(d["line"], line);
        assert_eq!(proof["loop_span"]["line"], header);
        assert_eq!(proof["async_pattern"], "sequential_await");
        assert_eq!(proof["work_unit"], "file reads");
        assert_eq!(proof["work_bound"], "len(paths)");
        assert_eq!(proof["operation_span"]["line"], helper.unwrap_or(line));
        if helper.is_some() {
            let trace = proof["trace"].as_array().unwrap();
            assert_eq!(trace.len(), 2);
            assert_eq!(trace[0]["span"]["line"], line);
            assert_eq!(trace[1]["function"], "read_one");
            assert_eq!(trace[1]["span"], proof["operation_span"]);
        }
    }
    assert_eq!(app.scan("rebuild", FULL), clean);
    assert_eq!(app.scan("auto", FULL), clean);

    // A change in the helper alone can invalidate independence.
    app.write(
        "helpers.py",
        &python.replace("return await", "await sleep(1)\n    return await"),
    );
    app.write(
        "src/helpers.rs",
        &rust.replace(
            "tokio::fs",
            "tokio::time::sleep(std::time::Duration::from_secs(1)).await;\n    tokio::fs",
        ),
    );
    let edited = app.scan("auto", FULL);
    assert_eq!(edited, [clean[0].clone(), clean[2].clone()]);
    assert_eq!(app.scan("off", FULL), edited);
}

#[test]
fn http_waits_share_one_finding_and_exclude_paced_or_stateful_requests() {
    let app = Project::new();
    app.write(
        "reports.py",
        r#"import asyncio
import httpx
async def pages(urls: list[str], client: httpx.AsyncClient):
    for url in urls:
        response = await client.get(url)
async def limited(urls: list[str], client: httpx.AsyncClient):
    for url in urls:
        await asyncio.sleep(1)
        response = await client.get(url)
async def session(urls: list[str], client: httpx.AsyncClient):
    for url in urls:
        await client.get(url, params={"p": client.cookies})
async def cookies(urls: list[str], client: httpx.AsyncClient, jar):
    for url in urls:
        await client.get(url, cookies=jar)
async def headers(urls: list[str], client: httpx.AsyncClient):
    for url in urls:
        await client.get(url, headers=client.headers)
async def options(urls: list[str], client: httpx.AsyncClient):
    for url in urls:
        await client.get(url, timeout=client.timeout)
"#,
    );
    app.write(
        "src/lib.rs",
        r#"async fn page(url: &str) {
    let _ = reqwest::get(url).await;
}
async fn pages(urls: &[&str]) {
    for &url in urls { page(url).await; }
}
async fn limited(urls: &[&str], gate: &tokio::sync::Semaphore) {
    for &url in urls {
        let _permit = gate.acquire().await;
        page(url).await;
    }
}
async fn direct(urls: &[&str], client: &reqwest::Client) {
    for &url in urls {
        let _ = client.get(url).send().await;
    }
}
async fn computed(urls: &[&str], client: &reqwest::Client, state: &State) {
    for &url in urls {
        let _ = client.get(url).query(&state.get(url)).send().await;
    }
}
"#,
    );
    let findings = app.scan("off", FULL);
    let expected = [
        (PY_HTTP, 5, true),
        (PY_HTTP, 9, false),
        (PY_HTTP, 12, false),
        (PY_HTTP, 15, false),
        (PY_HTTP, 18, false),
        (PY_HTTP, 21, false),
        (RS_HTTP, 5, true),
        (RS_HTTP, 10, false),
        (RS_HTTP, 15, true),
        (RS_HTTP, 20, false),
    ];
    assert_eq!(findings.len(), expected.len(), "{findings:?}");
    for (d, (id, line, independent)) in findings.iter().zip(expected) {
        let proof = work(d);
        assert_eq!(d["id"], id);
        assert_eq!(d["line"], line);
        assert_eq!(proof["work_unit"], "HTTP requests");
        assert_eq!(proof["work_bound"], "len(urls)");
        assert_eq!(
            proof["async_pattern"].as_str(),
            independent.then_some("sequential_await")
        );
    }
    assert_eq!(app.scan("auto", FULL), findings);
    assert!(app.scan("auto", &[]).is_empty());
}

#[test]
fn resolves_aliased_path_constructors_and_guards_in_signatures() {
    let app = Project::new();
    app.write(
        "reports.py",
        r#"from asyncio import to_thread as worker
from pathlib import Path as P
async def contents(paths: list[str]):
    data = [await worker(P(path).read_bytes) for path in paths]
    return data
async def options(paths: list[str], choose_encoding):
    for path in paths:
        await worker(P(path).read_text, encoding=choose_encoding())
"#,
    );
    app.write(
        "src/lib.rs",
        r#"use tokio::sync::{OwnedSemaphorePermit as Slot, OwnedMutexGuard as Lease};
use reqwest::Client as Http;
async fn limited(paths: &[&str], _slot: Slot) {
    for &path in paths { let _ = tokio::fs::read(path).await; }
}
async fn guarded(paths: &[&str], _held: Option<Lease<()>>) {
    for &path in paths { let _ = tokio::fs::read(path).await; }
}
async fn owned(paths: &[&str], _held: tokio::sync::OwnedMutexGuard<()>) {
    for &path in paths { let _ = tokio::fs::read(path).await; }
}
async fn pages(urls: &[&str], client: &Http) {
    for &url in urls { let _ = client.get(url).send().await; }
}
"#,
    );
    let reads = app.scan("off", FULL);
    assert_eq!(reads.len(), 2, "{reads:?}");
    assert_eq!(reads[0]["id"], PY_FILE);
    assert_eq!(reads[0]["line"], 4);
    assert_eq!(reads[1]["id"], RS_HTTP);
    assert_eq!(reads[1]["line"], 13);
    for read in &reads {
        assert_eq!(work(read)["async_pattern"], "sequential_await");
    }
    assert_eq!(app.scan("auto", FULL), reads);
}

#[test]
fn skips_shared_state_lazy_drivers_early_exits_and_unrelated_or_unpolled_work() {
    let app = Project::new();
    app.write(
        "reports.py",
        r#"import asyncio
from pathlib import Path
async def shared(paths: list[Path], results):
    for path in paths:
        results.append(await asyncio.to_thread(Path.read_bytes, path))
async def locked(paths: list[Path], lock):
    async with lock:
        for path in paths:
            await asyncio.to_thread(Path.read_bytes, path)
async def lazy(paths: list[Path]):
    return (await asyncio.to_thread(Path.read_bytes, path) for path in paths)
async def fixed(paths: list[Path], other: Path):
    for path in paths:
        await asyncio.to_thread(Path.read_bytes, other)
async def unawaited(paths: list[Path]):
    for path in paths:
        asyncio.to_thread(Path.read_bytes, path)
async def carried(paths: list[Path], encoding):
    for path in paths:
        encoding = await asyncio.to_thread(Path.read_text, path, encoding)
async def writes(paths: list[Path]):
    for path in paths:
        await asyncio.to_thread(Path.write_bytes, path, b"data")
"#,
    );
    app.write(
        "src/lib.rs",
        r#"async fn shared(paths: &[&str], out: &mut Vec<std::io::Result<Vec<u8>>>) {
    for path in paths { out.push(tokio::fs::read(path).await); }
}
async fn ordered(paths: &[&str]) -> std::io::Result<()> {
    for path in paths { let _ = tokio::fs::read(path).await?; }
    Ok(())
}
async fn guarded(paths: &[&str], enabled: bool) {
    for path in paths { if enabled { let _ = tokio::fs::read(path).await; } }
}
async fn lazy(paths: &[&str]) {
    for path in paths { let _ = tokio::fs::read(path); }
}
async fn stream(paths: impl Iterator<Item=String>) {
    for path in paths { let _ = tokio::fs::read(path).await; }
}
async fn fixed(paths: &[&str], other: &str) {
    for path in paths { let _ = tokio::fs::read(other).await; }
}
async fn writes(paths: &[&str]) {
    for path in paths { let _ = tokio::fs::write(path, b"data").await; }
}
"#,
    );
    let findings = app.scan("off", FULL);
    assert!(findings.is_empty(), "{findings:?}");
}
