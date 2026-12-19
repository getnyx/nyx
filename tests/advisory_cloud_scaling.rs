use assert_cmd::{Command, cargo::cargo_bin_cmd};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

const MIN_CAPACITY: &str = "cloud.aws.asg_min_capacity_review";
const MAX_CAPACITY: &str = "cloud.aws.asg_max_capacity_review";
const MINUTES: usize = 14 * 24 * 60;
const MINUTES_PER_BUCKET: usize = 5;
const CPU_BUCKETS: usize = MINUTES / MINUTES_PER_BUCKET;

fn nyx(home: &Path) -> Command {
    let mut command = cargo_bin_cmd!("nyx");
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("NO_COLOR", "1");
    command
}

fn group(id: &str, min: u32, max: u32, size: u32, average_cpu: f64, peak_cpu: f64) -> Value {
    json!({
        "kind": "autoscaling_group",
        "id": id,
        "representative": true,
        "configuration_stable": true,
        "metrics_complete": true,
        "homogeneous_instance_capacity": true,
        "cpu_in_service_only": true,
        "min_size": min,
        "max_size": max,
        "monitoring_period_seconds": 300,
        "metrics": {
            "group_min_size": vec![min; MINUTES],
            "group_max_size": vec![max; MINUTES],
            "group_desired_capacity": vec![size; MINUTES],
            "group_in_service_instances": vec![size; MINUTES],
            "cpu_average_percent": vec![average_cpu; CPU_BUCKETS],
            "cpu_max_percent": vec![peak_cpu; CPU_BUCKETS],
            "cpu_sample_count": vec![size; CPU_BUCKETS],
        },
    })
}

fn observation() -> Value {
    let floor = group("report-workers", 3, 8, 3, 4.0, 6.0);
    let mut ceiling = group("web-frontends", 2, 6, 4, 32.0, 47.0);
    let pressure = 500..514;
    let pressure_minutes = pressure.start * MINUTES_PER_BUCKET..pressure.end * MINUTES_PER_BUCKET;
    let metrics = &mut ceiling["metrics"];
    for name in ["group_desired_capacity", "group_in_service_instances"] {
        metrics[name].as_array_mut().unwrap()[pressure_minutes.clone()].fill(json!(6));
    }
    for (name, value) in [
        ("cpu_average_percent", json!(88.0)),
        ("cpu_max_percent", json!(95.0)),
        ("cpu_sample_count", json!(6)),
    ] {
        metrics[name].as_array_mut().unwrap()[pressure.clone()].fill(value);
    }

    json!({
        "version": 1,
        "account_id": "123456789012",
        "region": "us-east-1",
        "observation": {
            "started_at": "2026-01-01T00:00:00Z",
            "ended_at": "2026-01-15T00:00:00Z",
        },
        "resources": [floor, ceiling],
    })
}

#[test]
fn scaling_findings_refresh_in_indexed_and_filesystem_cli_scans() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let capture = project.path().join("jan.aws-utilization.json");
    let mut artifact = observation();
    let write_capture = |artifact: &Value| {
        fs::write(&capture, serde_json::to_vec_pretty(artifact).unwrap()).unwrap();
    };
    let scan = |index, flags: &[&str]| {
        let scan = nyx(home.path())
            .arg("scan")
            .arg(project.path())
            .args([
                "--format",
                "json",
                "--quiet",
                "--no-verify",
                "--all",
                "--index",
                index,
            ])
            .args(flags)
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&scan.get_output().stdout).unwrap();
        let mut findings: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["id"].as_str().unwrap().starts_with("cloud.aws."))
            .map(|finding| {
                let id = finding["id"].as_str().unwrap().to_owned();
                let path = finding["path"].as_str().unwrap().to_owned();
                let line = finding["line"].as_u64().unwrap();
                let message = finding["message"].as_str().unwrap().to_owned();
                (id, path, line, message)
            })
            .collect();
        findings.sort_unstable();
        findings
    };
    let check = |flags: &[&str], expected: &[&str]| {
        let indexed = scan("auto", flags);
        assert_eq!(indexed, scan("off", flags));
        let rules: Vec<_> = indexed.iter().map(|(id, ..)| id.as_str()).collect();
        assert_eq!(rules, expected);
        for (id, path, line, message) in indexed {
            assert!(path.ends_with("jan.aws-utilization.json"), "{path}");
            assert!(line > 1);
            let evidence = match id.as_str() {
                MIN_CAPACITY => "minimum of 3 in-service instances",
                MAX_CAPACITY => "70 consecutive minutes",
                _ => unreachable!(),
            };
            assert!(message.contains(evidence), "{message}");
        }
    };

    write_capture(&artifact);
    check(&[], &[]);
    check(&["--infrastructure"], &[MAX_CAPACITY, MIN_CAPACITY]);

    let config_path = nyx(home.path()).args(["config", "path"]).assert().success();
    let config_dir = std::str::from_utf8(&config_path.get_output().stdout)
        .unwrap()
        .trim();
    let local_config = Path::new(config_dir).join("nyx.local");
    fs::write(&local_config, "[advisory]\ninfrastructure = true\n").unwrap();
    check(&[], &[MAX_CAPACITY, MIN_CAPACITY]);

    artifact["resources"][0]["metrics"]["cpu_sample_count"][100] = json!(2);
    write_capture(&artifact);
    check(&[], &[MAX_CAPACITY]);

    artifact["resources"][1]["max_size"] = json!(7);
    write_capture(&artifact);
    check(&[], &[]);

    artifact["resources"][0]["metrics"]["cpu_sample_count"][100] = json!(3);
    artifact["resources"][1]["max_size"] = json!(6);
    write_capture(&artifact);
    check(&[], &[MAX_CAPACITY, MIN_CAPACITY]);

    fs::write(&local_config, "[advisory]\ninfrastructure = false\n").unwrap();
    check(&[], &[]);
}
