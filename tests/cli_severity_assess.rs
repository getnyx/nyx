use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::{Value, json};
use std::fs;
use tempfile::TempDir;

fn fixture(root: &TempDir) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let scan = root.path().join("scan.json");
    let facts = root.path().join("evidence.json");
    let model = root.path().join("model.json");
    let document = json!({"findings": [
        {"finding_id":"raise","path":"a.rs","line":4,"severity":"Low","confidence":"Medium"},
        {"finding_id":"lower","path":"b.rs","line":5,"severity":"Medium","confidence":"Low"},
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
