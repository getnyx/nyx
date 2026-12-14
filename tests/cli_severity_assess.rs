use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn fixture(root: &TempDir) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let scan = root.path().join("scan.json");
    let facts = root.path().join("evidence.json");
    let model = root.path().join("model.json");
    let document = json!({"findings": [
        {"finding_id":"raise","stable_hash":101,"path":"a.rs","line":4,"severity":"Low","confidence":"Medium"},
        {"finding_id":"lower","stable_hash":102,"path":"b.rs","line":5,"severity":"Medium","confidence":"Low"},
        {"finding_id":"high","path":"c.rs","line":6,"severity":"High","confidence":"High"},
        {"stable_hash": 12345678901234567890u64, "path":"d.rs","line":7,"severity":"Low"},
        {"finding_id":"suppressed","path":"e.rs","line":8,"severity":"Low","suppressed":true},
        {"finding_id":"fixed","path":"e.rs","line":8,"severity":"Low","triage_state":"fixed"},
    ],"chains":[{"ignored":"scan chain data"}]});
    let bytes = serde_json::to_vec(&document).unwrap();
    fs::write(&scan, &bytes).unwrap();
    let context = json!({"component":"catalog","trust_boundary":"team"});
    let evidence = json!({
        "schema_version":1,
        "scan_blake3":blake3::hash(&bytes).to_hex().to_string(),
        "findings": {
            "raise":{"context":context,"affected_scope_confirmed":true,
                     "reviewed_severity":"Medium","references":["review-note-a"]},
            "lower":{"context":context,"mitigation_confirmed":true,
                     "reviewed_severity":"Low","references":["review-note-b"]},
            "high":{"mitigation_confirmed":true,"references":["review-note-c"]},
        },
        "groups":[{
            "finding_ids":["raise","lower"],
            "combined_impact_confirmed":true,
            "reviewed_severity":"Critical",
            "references":["group-adjudication"]
        }]
    });
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    let weights = json!({
        "schema_version":1,
        "finding":{"layers":[{"weights":[[0,0,0,0,0,0],[0,0,8,0,0,0],[0,0,0,8,0,0]],"bias":[0,0,0]}]},
        "group":{
            "architecture":"deep_sets",
            "encoder":{"layers":[{"weights":[[0,0,0,0,0,0]],"bias":[1]}]},
            "classifier":{"layers":[{"weights":[[0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0]],"bias":[0,0,8]}]}
        }
    });
    fs::write(&model, serde_json::to_vec(&weights).unwrap()).unwrap();
    (scan, facts, model)
}

#[test]
fn automatically_adjusts_standalones_and_rolls_up_exact_confirmed_critical_group() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let before = fs::read(&scan).unwrap();
    let result = cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--evidence")
        .arg(&facts)
        .arg("--model")
        .arg(&model)
        .assert()
        .success();
    let assessment: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    let findings = assessment["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 4);
    let tier = |id: &str| {
        findings.iter().find(|row| row["finding_id"] == id).unwrap()["effective_severity"].clone()
    };
    assert_eq!(tier("raise"), "Medium");
    assert_eq!(tier("lower"), "Low");
    assert_eq!(tier("high"), "High");
    assert_eq!(tier("stable-ab54a98ceb1f0ad2"), "Low");
    assert_eq!(
        assessment["critical_groups"][0]["finding_ids"],
        json!(["lower", "raise"])
    );
    assert_eq!(
        assessment["critical_groups"][0]["effective_severity"],
        "Critical"
    );
    assert_eq!(assessment["critical_groups"][0]["model_corroborated"], true);
    assert_eq!(fs::read(&scan).unwrap(), before);
}

#[test]
fn digest_and_reviewed_examples_match_the_assessment_contract() {
    let root = TempDir::new().unwrap();
    let (scan, facts, _) = fixture(&root);
    let digest = cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--digest")
        .assert()
        .success();
    assert_eq!(
        digest.get_output().stdout,
        format!("{}\n", blake3::hash(&fs::read(&scan).unwrap()).to_hex()).as_bytes()
    );
    let result = cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--evidence")
        .arg(&facts)
        .arg("--training-family")
        .arg("incident-family-a")
        .assert()
        .success();
    let examples: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(examples["incident_family"], "incident-family-a");
    assert_eq!(examples["finding"].as_array().unwrap().len(), 2);
    assert_eq!(examples["finding"][0]["label"], 2);
    assert_eq!(examples["finding"][1]["label"], 1);
    assert_eq!(examples["group"][0]["label"], 2);
}

#[test]
fn refuses_evidence_for_a_different_scan() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut bytes = fs::read(&scan).unwrap();
    bytes.push(b'\n');
    fs::write(&scan, bytes).unwrap();
    cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--evidence")
        .arg(&facts)
        .arg("--model")
        .arg(&model)
        .assert()
        .failure()
        .stderr(predicates::str::contains("does not match the scan BLAKE3"));
}

#[test]
fn keeps_unconfirmed_group_out_of_critical_assessment() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut evidence: Value = serde_json::from_slice(&fs::read(&facts).unwrap()).unwrap();
    evidence["groups"][0]["combined_impact_confirmed"] = json!(false);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    let result = cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--evidence")
        .arg(&facts)
        .arg("--model")
        .arg(&model)
        .assert()
        .success();
    let assessment: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(assessment["critical_groups"], json!([]));
}

#[test]
fn rejects_duplicate_evidence_records() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let evidence = fs::read_to_string(&facts).unwrap();
    let with_duplicate = evidence.replacen("\"raise\":", "\"raise\":{},\"raise\":", 1);
    fs::write(&facts, with_duplicate).unwrap();
    cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--evidence")
        .arg(&facts)
        .arg("--model")
        .arg(&model)
        .assert()
        .failure()
        .stderr(predicates::str::contains("duplicate evidence"));
}

#[test]
fn a_biased_model_needs_evidence_and_abstentions_preserve_critical_adjudication() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut weights: Value = serde_json::from_slice(&fs::read(&model).unwrap()).unwrap();
    weights.as_object_mut().unwrap().remove("group");
    weights["finding"]["layers"][0]["bias"] = json!([0, 20, 0]);
    fs::write(&model, serde_json::to_vec(&weights).unwrap()).unwrap();
    let result = cargo_bin_cmd!("nyx")
        .arg("severity-assess")
        .arg("--input")
        .arg(&scan)
        .arg("--evidence")
        .arg(&facts)
        .arg("--model")
        .arg(&model)
        .assert()
        .success();
    let assessment: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    let findings = assessment["findings"].as_array().unwrap();
    let tier = |id: &str| {
        findings.iter().find(|row| row["finding_id"] == id).unwrap()["effective_severity"].clone()
    };
    assert_eq!(tier("stable-ab54a98ceb1f0ad2"), "Low");
    assert_eq!(tier("lower"), "Medium");
    let groups = assessment["critical_groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["finding_ids"], json!(["lower", "raise"]));
    assert_eq!(groups[0]["effective_severity"], "Critical");
    assert_eq!(groups[0]["model_corroborated"], false);
    assert_eq!(
        assessment["model_blake3"],
        blake3::hash(&fs::read(&model).unwrap())
            .to_hex()
            .to_string()
    );
}

const RAISE_ALIAS: &str = "stable-0000000000000065";
const LOWER_ALIAS: &str = "stable-0000000000000066";

fn assessment_command(scan: &Path, facts: &Path, model: &Path) -> assert_cmd::Command {
    let mut command = cargo_bin_cmd!("nyx");
    command
        .arg("severity-assess")
        .arg("--input")
        .arg(scan)
        .arg("--evidence")
        .arg(facts)
        .arg("--model")
        .arg(model);
    command
}

fn rewrite_scan(scan: &Path, document: &Value, evidence: &mut Value) {
    let bytes = serde_json::to_vec(document).unwrap();
    evidence["scan_blake3"] = json!(blake3::hash(&bytes).to_hex().to_string());
    fs::write(scan, bytes).unwrap();
}

#[test]
fn repeated_native_ids_use_distinct_stable_ids_and_require_unambiguous_evidence() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut document: Value = serde_json::from_slice(&fs::read(&scan).unwrap()).unwrap();
    let mut evidence: Value = serde_json::from_slice(&fs::read(&facts).unwrap()).unwrap();
    document["findings"][0]["finding_id"] = json!("repeated");
    document["findings"][1]["finding_id"] = json!("repeated");
    rewrite_scan(&scan, &document, &mut evidence);

    let records = evidence["findings"].as_object_mut().unwrap();
    let raise = records.remove("raise").unwrap();
    let lower = records.remove("lower").unwrap();
    records.insert(RAISE_ALIAS.to_owned(), raise.clone());
    records.insert(LOWER_ALIAS.to_owned(), lower);
    evidence["groups"][0]["finding_ids"] = json!([LOWER_ALIAS, RAISE_ALIAS]);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();

    let result = assessment_command(&scan, &facts, &model).assert().success();
    let report: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|row| {
            row["finding_id"] == RAISE_ALIAS && row["effective_severity"] == "Medium"
        })
    );
    assert!(
        findings
            .iter()
            .any(|row| { row["finding_id"] == LOWER_ALIAS && row["effective_severity"] == "Low" })
    );
    assert_eq!(
        report["critical_groups"][0]["finding_ids"],
        json!([RAISE_ALIAS, LOWER_ALIAS])
    );
    assert_eq!(
        report["critical_groups"][0]["effective_severity"],
        "Critical"
    );

    evidence["findings"]["repeated"] = raise;
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "finding evidence refers to ambiguous finding \"repeated\"",
        ));

    evidence["findings"]
        .as_object_mut()
        .unwrap()
        .remove("repeated");
    evidence["groups"][0]["finding_ids"][0] = json!("repeated");
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "group refers to ambiguous finding \"repeated\"",
        ));
}

#[test]
fn accepts_unique_stable_aliases_and_normalizes_evidence_and_groups() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut evidence: Value = serde_json::from_slice(&fs::read(&facts).unwrap()).unwrap();
    let records = evidence["findings"].as_object_mut().unwrap();
    let lower = records.remove("lower").unwrap();
    records.insert(LOWER_ALIAS.to_owned(), lower.clone());
    evidence["groups"][0]["finding_ids"] = json!(["lower", RAISE_ALIAS]);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();

    let result = assessment_command(&scan, &facts, &model).assert().success();
    let report: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| { row["finding_id"] == "lower" && row["effective_severity"] == "Low" })
    );
    assert_eq!(
        report["critical_groups"][0]["finding_ids"],
        json!(["lower", "raise"])
    );

    evidence["findings"]["lower"] = lower;
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "duplicate evidence for \"lower\"",
        ));

    evidence["findings"]
        .as_object_mut()
        .unwrap()
        .remove("lower");
    let mut equivalent_group = evidence["groups"][0].clone();
    equivalent_group["finding_ids"] = json!(["raise", LOWER_ALIAS]);
    evidence["groups"]
        .as_array_mut()
        .unwrap()
        .push(equivalent_group);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains("duplicated group"));

    evidence["groups"].as_array_mut().unwrap().pop();
    evidence["groups"][0]["finding_ids"] = json!(["lower", LOWER_ALIAS]);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains("two to four distinct findings"));
}

#[test]
fn colliding_stable_hashes_require_unique_native_ids() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut document: Value = serde_json::from_slice(&fs::read(&scan).unwrap()).unwrap();
    let mut evidence: Value = serde_json::from_slice(&fs::read(&facts).unwrap()).unwrap();
    document["findings"][1]["stable_hash"] = json!(101);
    rewrite_scan(&scan, &document, &mut evidence);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model).assert().success();

    evidence["groups"][0]["finding_ids"][0] = json!(RAISE_ALIAS);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "group refers to ambiguous finding",
        ));

    document["findings"][1]["finding_id"] = json!("raise");
    rewrite_scan(&scan, &document, &mut evidence);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
    assessment_command(&scan, &facts, &model)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "finding at a.rs:4 has no unique identity",
        ));
}

#[test]
fn suppressed_rows_make_shared_ids_ambiguous_without_entering_the_assessment() {
    let root = TempDir::new().unwrap();
    let (scan, facts, model) = fixture(&root);
    let mut document: Value = serde_json::from_slice(&fs::read(&scan).unwrap()).unwrap();
    let mut evidence: Value = serde_json::from_slice(&fs::read(&facts).unwrap()).unwrap();
    document["findings"][4]["finding_id"] = json!("raise");
    document["findings"][4]["stable_hash"] = json!(103);
    rewrite_scan(&scan, &document, &mut evidence);

    let records = evidence["findings"].as_object_mut().unwrap();
    let raise = records.remove("raise").unwrap();
    records.insert(RAISE_ALIAS.to_owned(), raise);
    evidence["groups"][0]["finding_ids"][0] = json!(RAISE_ALIAS);
    fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();

    let result = assessment_command(&scan, &facts, &model).assert().success();
    let report: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    let ids: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["finding_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["high", "lower", RAISE_ALIAS, "stable-ab54a98ceb1f0ad2"]
    );
    assert_eq!(
        report["critical_groups"][0]["finding_ids"],
        json!(["lower", RAISE_ALIAS])
    );

    for (key, message) in [
        ("raise", "group refers to ambiguous finding"),
        (
            "stable-0000000000000067",
            "group refers to unknown or suppressed finding",
        ),
    ] {
        evidence["groups"][0]["finding_ids"][0] = json!(key);
        fs::write(&facts, serde_json::to_vec(&evidence).unwrap()).unwrap();
        assessment_command(&scan, &facts, &model)
            .assert()
            .failure()
            .stderr(predicates::str::contains(message));
    }
}
