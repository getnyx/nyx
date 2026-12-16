//! A performance decision belongs to a source site across automatic and full runs.
use nyx_scanner::commands::scan::{Diag, compute_stable_hash};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::server::models::{
    compute_fingerprint, compute_portable_fingerprint, finding_from_diag, overlay_triage_states,
};
use nyx_scanner::server::triage_sync::{
    TriageFile, apply_triage_to_diags, export_triage, import_triage,
};
use serde_json::json;
use std::path::Path;

const SLEEP: &str = "perf.python.blocking_sleep";

// Reproduce the persisted format independently of the current implementation.
fn file_key(id: &str, path: &str) -> String {
    blake3::hash(format!("{id}\0{path}\0\0\0").as_bytes())
        .to_hex()
        .to_string()
}

fn site(path: &Path, line: usize, col: usize) -> Diag {
    serde_json::from_value(json!({
        "id": SLEEP, "category": "Performance", "severity": "Low",
        "path": path.join("work.py"), "line": line, "col": col,
    }))
    .unwrap()
}

#[test]
fn location_fallback_includes_column_and_only_changes_performance_rules() {
    let root = Path::new("/project");
    let mut first = site(root, 10, 1);
    let mut second = site(root, 10, 18);
    for id in [
        SLEEP,
        "perf.python.http_missing_timeout",
        "perf.rust.redundant_buffer_clone",
    ] {
        first.id = id.into();
        second.id = id.into();
        second.category = nyx_scanner::patterns::FindingCategory::Quality;
        assert_ne!(compute_fingerprint(&first), compute_fingerprint(&second));
        assert_ne!(
            compute_portable_fingerprint(&first, root),
            compute_portable_fingerprint(&second, root)
        );
    }
    for id in ["perf.django.query_in_loop", "rs.quality.unwrap"] {
        first.id = id.into();
        second.id = id.into();
        assert_eq!(compute_fingerprint(&first), file_key(id, &first.path));
        assert_eq!(compute_fingerprint(&first), compute_fingerprint(&second));
    }
}

#[test]
fn windows_performance_keys_import_at_each_scope_and_export_with_forward_slashes() {
    let tmp = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&tmp.path().join("windows.sqlite")).unwrap();
    let root = Path::new("/project");
    let mut findings = [1, 2, 3].map(|line| {
        let mut d = site(&root.join("src"), line, 1);
        d.finding_id = format!("perf-{line}");
        d
    });
    // The old Windows export used the literal string left after removing the root.
    let key = |path: &str, suffix: &str| {
        blake3::hash(format!("{SLEEP}\0{path}\0{suffix}").as_bytes())
            .to_hex()
            .to_string()
    };
    let windows = r"\src\work.py";
    let portable = "src/work.py";
    let location = format!("location\0{}:1", findings[1].line);
    let file: TriageFile = serde_json::from_value(json!({
        "decisions": [{
            "fingerprint": key(windows, "site\0perf-1"), "state": "investigating"
        }],
        "suppression_rules": [{
            "by": "fingerprint", "value": key(windows, &location), "note": "position"
        }],
        "notes": { (file_key(SLEEP, windows)): "legacy" }
    }))
    .unwrap();
    assert_eq!(import_triage(&pool, &findings, root, &file).unwrap(), 1);
    let exported = export_triage(&pool, &findings, root).unwrap();
    assert_eq!(exported.decisions[0].path, portable);
    assert_eq!(
        exported.decisions[0].fingerprint,
        key(portable, "site\0perf-1")
    );
    assert_eq!(
        exported.suppression_rules[0].value,
        key(portable, &location)
    );
    assert_eq!(exported.notes[&file_key(SLEEP, portable)], "legacy");
    apply_triage_to_diags(&mut findings, root, &file).unwrap();
    assert_eq!(findings[0].triage_state, "investigating");
    assert_eq!(findings[1].triage_state, "suppressed");
    assert_eq!(findings[1].triage_note, "position");
    assert_eq!(findings[2].triage_note, "legacy");
}

#[test]
fn decisions_from_pre_site_snapshots_only_match_the_original_location() {
    let tmp = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&tmp.path().join("legacy.sqlite")).unwrap();
    let root = Path::new("/project");
    let older = [site(root, 10, 1), site(root, 10, 18), site(root, 15, 1)];
    let mut current = older.clone();
    for (i, d) in current.iter_mut().enumerate() {
        d.finding_id = format!("perf-site-{i}");
    }
    let [first, second, third] = older
        .each_ref()
        .map(|d| compute_portable_fingerprint(d, root));
    let direct = compute_portable_fingerprint(&current[2], root);
    let file: TriageFile = serde_json::from_value(json!({
        "decisions": [
            {"fingerprint": first, "state": "investigating", "note": "position"},
            {"fingerprint": third, "state": "suppressed"},
            {"fingerprint": direct, "state": "open", "note": "site"}
        ],
        "suppression_rules": [{"by": "fingerprint", "value": second}],
        "notes": { (second.clone()): "position note" }
    }))
    .unwrap();
    assert_eq!(import_triage(&pool, &current, root, &file).unwrap(), 3);
    let idx = Indexer::from_pool("_triage", &pool).unwrap();
    let mut views: Vec<_> = current
        .iter()
        .enumerate()
        .map(|(i, d)| finding_from_diag(i, d))
        .collect();
    overlay_triage_states(
        &mut views,
        &idx.get_all_triage_states().unwrap(),
        &idx.get_suppression_rules().unwrap(),
    );
    assert_eq!(views[0].status, "investigating");
    assert_eq!(views[1].status, "suppressed");
    assert_eq!(views[2].status, "open");
    let export = export_triage(&pool, &current, root).unwrap();
    assert_eq!(export.notes, file.notes);
    assert_eq!(export.suppression_rules[0].value, second);
    let mut moved = current[0].clone();
    moved.line += 1;
    let mut next = current.to_vec();
    next.push(moved);
    apply_triage_to_diags(&mut next, root, &export).unwrap();
    assert_eq!(next[0].triage_note, "position");
    assert_eq!(next[1].triage_state, "suppressed");
    assert_eq!(next[1].triage_note, "position note");
    assert_eq!(next[2].triage_state, "open");
    assert_eq!(next[2].triage_note, "site");
    assert_eq!(next[3].triage_state, "open");
}

#[test]
fn sync_preserves_file_decisions_and_more_specific_site_overrides_across_checkouts() {
    let tmp = tempfile::tempdir().unwrap();
    let pool = Indexer::init(&tmp.path().join("one.sqlite")).unwrap();
    let root = Path::new("/project");
    let findings = [site(root, 10, 1), site(root, 15, 1)];
    let old = file_key(SLEEP, "work.py");
    let first = compute_portable_fingerprint(&findings[0], root);
    let file: TriageFile = serde_json::from_value(json!({
        "decisions": [
            {"fingerprint": first, "state": "open", "note": "recheck"},
            {"fingerprint": old, "state": "accepted_risk", "note": "legacy"}
        ]
    }))
    .unwrap();
    assert_eq!(import_triage(&pool, &findings, root, &file).unwrap(), 2);
    let idx = Indexer::from_pool("_triage", &pool).unwrap();
    assert!(
        idx.get_triage_state(&file_key(SLEEP, &findings[0].path))
            .unwrap()
            .is_some()
    );
    let states = idx.get_all_triage_states().unwrap();
    let mut views = [
        finding_from_diag(0, &findings[0]),
        finding_from_diag(1, &findings[1]),
    ];
    overlay_triage_states(&mut views, &states, &[]);
    assert_eq!(views[0].status, "open");
    assert_eq!(views[1].status, "accepted_risk");

    let export = export_triage(&pool, &findings, root).unwrap();
    assert_eq!(export.decisions.len(), 2);
    assert!(export.decisions.iter().any(|d| d.fingerprint == old));
    let other = Path::new("/other");
    let mut next = [site(other, 10, 1), site(other, 15, 1), site(other, 20, 1)];
    let summary = apply_triage_to_diags(&mut next, other, &export).unwrap();
    assert_eq!(summary.inactive_findings, 2);
    assert_eq!(
        next.each_ref().map(|d| d.triage_note.as_str()),
        ["recheck", "legacy", "legacy"]
    );
}

#[test]
fn legacy_local_and_portable_suppressions_apply_to_every_site_and_notes_round_trip() {
    let root = Path::new("/project");
    let findings = [site(root, 10, 1), site(root, 15, 1)];
    let portable = file_key(SLEEP, "work.py");
    let local = file_key(SLEEP, &findings[0].path);
    for fp in [&portable, &local] {
        let tmp = tempfile::tempdir().unwrap();
        let pool = Indexer::init(&tmp.path().join("triage.sqlite")).unwrap();
        let file: TriageFile = serde_json::from_value(json!({
            "suppression_rules": [{"by": "fingerprint", "value": fp}],
            "notes": { (portable.clone()): "prior note" }
        }))
        .unwrap();
        let mut diags = findings.clone();
        let summary = apply_triage_to_diags(&mut diags, root, &file).unwrap();
        assert_eq!(summary.suppression_rules_applied, 2);
        assert!(diags.iter().all(|d| d.triage_note == "prior note"));
        import_triage(&pool, &findings, root, &file).unwrap();
        let idx = Indexer::from_pool("_triage", &pool).unwrap();
        let rules = idx.get_suppression_rules().unwrap();
        assert_eq!(rules[0].match_value, local);
        let mut views = [
            finding_from_diag(0, &findings[0]),
            finding_from_diag(1, &findings[1]),
        ];
        overlay_triage_states(&mut views, &Default::default(), &rules);
        assert!(views.iter().all(|v| v.status == "suppressed"));
        let export = export_triage(&pool, &findings, root).unwrap();
        assert_eq!(export.suppression_rules[0].value, portable);
        assert_eq!(export.notes, file.notes);
    }
}

#[cfg(unix)]
#[test]
fn cli_triages_one_of_three_repeated_calls_in_both_modes() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use std::fs;

    let home = tempfile::tempdir().unwrap();
    let root = home.path().canonicalize().unwrap().join("project");
    fs::create_dir(&root).unwrap();
    let source = "import time\nasync def first():\n    time.sleep(1); time.sleep(1)\nasync def second():\n    time.sleep(1)\n";
    fs::write(root.join("work.py"), source).unwrap();
    let scan = |full: bool| {
        let mut cmd = cargo_bin_cmd!("nyx");
        cmd.env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_DATA_HOME", home.path().join("data"))
            .args([
                "scan",
                "--all",
                "--no-verify",
                "--quiet",
                "--format",
                "json",
            ]);
        if full {
            cmd.arg("--performance");
        }
        let result = cmd.arg(&root).assert().success();
        let report: serde_json::Value =
            serde_json::from_slice(&result.get_output().stdout).unwrap();
        let key = if full {
            "findings"
        } else {
            "performance_advisories"
        };
        let mut sites: Vec<Diag> = serde_json::from_value(report[key].clone()).unwrap();
        sites.retain(|d| d.id == SLEEP);
        sites.sort_by_key(|d| (d.line, d.col));
        sites
    };
    let initial = scan(false);
    assert_eq!(initial.len(), 3);
    let selected = &initial[1];
    assert!(!selected.finding_id.is_empty());
    assert_eq!(selected.stable_hash, compute_stable_hash(selected));
    assert_eq!(selected.line, initial[0].line);
    for other in [&initial[0], &initial[2]] {
        assert_ne!(compute_fingerprint(selected), compute_fingerprint(other));
    }
    let fp = compute_portable_fingerprint(selected, &root);
    fs::create_dir_all(root.join(".nyx")).unwrap();
    fs::write(
        root.join(".nyx/triage.json"),
        json!({
            "decisions": [{"fingerprint": fp, "state": "suppressed"}]
        })
        .to_string(),
    )
    .unwrap();
    for full in [false, true] {
        let remaining = scan(full);
        assert_eq!(
            remaining.iter().map(|d| d.stable_hash).collect::<Vec<_>>(),
            [initial[0].stable_hash, initial[2].stable_hash]
        );
    }
    fs::write(
        root.join("work.py"),
        format!("def unrelated():\n    pass\n\n{source}"),
    )
    .unwrap();
    let moved = scan(false);
    assert_eq!(moved.len(), 2);
    assert_eq!(
        compute_fingerprint(&moved[0]),
        compute_fingerprint(&initial[0])
    );
}
