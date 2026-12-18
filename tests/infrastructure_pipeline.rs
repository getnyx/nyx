use nyx_scanner::commands::incremental::last_pass2_stats;
use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::patterns::{FindingCategory, Severity};
use nyx_scanner::scan_no_index;
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::AnalysisMode;
use std::{fs, path::Path};

const USER: &str = "docker.runtime.root_user";
const PERMISSIONS: &str = "github.actions.write_all";

fn write(root: &Path, relative: &str, source: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, source).unwrap();
}

fn findings(rows: &[Diag]) -> Vec<(&str, usize, Severity, FindingCategory, bool)> {
    let mut out = rows
        .iter()
        .map(|row| {
            (
                row.id.as_str(),
                row.line,
                row.severity,
                row.category,
                row.suppressed,
            )
        })
        .collect::<Vec<_>>();
    out.sort_by_key(|row| (row.0, row.1));
    out
}

#[test]
fn toggling_infrastructure_reuses_source_units_and_refreshes_indexed_artifacts() {
    let root = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap();
    let workflow = ".github/workflows/verify.yml";
    let jobs = "jobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n";
    write(
        &project,
        "app.js",
        "const crypto = require('crypto');\nfunction hashPassword(password) { return crypto.createHash('md5').update(password).digest('hex'); }\n",
    );
    write(
        &project,
        "worker.py",
        "import time\n\nasync def background():\n    time.sleep(0.1)\n",
    );
    write(&project, "Dockerfile", "FROM alpine:3.22\nUSER 0\n");
    write(
        &project,
        workflow,
        &format!("name: Verify\non: push\npermissions: write-all\n{jobs}"),
    );
    let pool = Indexer::init(&db.path().join("pipeline.sqlite")).unwrap();
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    cfg.performance.worker_threads = Some(2);

    let mut source_units = 0;
    for (iteration, infra) in [false, false, true, true, false, true]
        .into_iter()
        .enumerate()
    {
        cfg.advisory.infrastructure = infra;
        let indexed =
            scan_with_index_parallel("mixed", pool.clone(), &cfg, false, &project).unwrap();
        let stats = last_pass2_stats();
        let clean = scan_no_index(&project, &cfg).unwrap();
        assert_eq!(findings(&indexed), findings(&clean));
        assert!(indexed.iter().any(|d| d.id == "js.crypto.weak_hash"));
        assert!(indexed.iter().any(|d| d.id == "perf.python.blocking_sleep"));
        assert_eq!(indexed.iter().any(|d| d.id == PERMISSIONS), infra);
        assert_eq!(indexed.iter().any(|d| d.id == USER), infra);
        if iteration == 0 {
            source_units = stats.units_analysed;
            assert!(source_units >= 2);
        } else {
            assert!(
                stats.units_reused >= source_units,
                "iteration {iteration}: {stats:?}"
            );
        }
        let index = Indexer::from_pool("mixed", &pool).unwrap();
        let docker = index
            .get_issues_from_file(&project.join("Dockerfile"))
            .unwrap();
        let python = index
            .get_issues_from_file(&project.join("worker.py"))
            .unwrap();
        assert!(
            python.iter().any(|d| d.id == "perf.python.blocking_sleep"
                && d.category == FindingCategory::Performance)
        );
        if infra {
            assert!(
                docker
                    .iter()
                    .any(|d| d.id == USER && d.category == FindingCategory::Security)
            );
        } else {
            assert!(docker.is_empty());
        }
    }

    write(
        &project,
        workflow,
        &format!("name: Verify\non: push\npermissions: read-all\n{jobs}"),
    );
    let indexed = scan_with_index_parallel("mixed", pool.clone(), &cfg, false, &project).unwrap();
    assert!(indexed.iter().all(|d| d.id != PERMISSIONS));
    let idx = Indexer::from_pool("mixed", &pool).unwrap();
    assert!(
        idx.get_issues_from_file(&project.join(workflow))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn infrastructure_applies_yaml_and_docker_comments_and_nonproduction_severity() {
    let root = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap();
    write(
        &project,
        "Dockerfile",
        "FROM alpine:3.22\n# nyx:ignore-next-line docker.runtime.root_user\nUSER 0\n",
    );
    write(
        &project,
        "examples/Dockerfile",
        "FROM alpine:3.22\nUSER 0\n",
    );
    write(
        &project,
        ".github/workflows/verify.yml",
        "name: Verify\non: push\npermissions: write-all # nyx:ignore github.actions.write_all\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    );
    let pool = Indexer::init(&db.path().join("policy.sqlite")).unwrap();
    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    cfg.scanner.mode = AnalysisMode::Ast;
    for keep in [false, true] {
        cfg.scanner.include_nonprod = keep;
        let expected = if keep {
            Severity::Medium
        } else {
            Severity::Low
        };
        let clean = scan_no_index(&project, &cfg).unwrap();
        let indexed =
            scan_with_index_parallel("policy", pool.clone(), &cfg, false, &project).unwrap();
        assert_eq!(findings(&indexed), findings(&clean));
        assert!(
            clean
                .iter()
                .any(|d| d.id == USER && d.line == 3 && d.suppressed)
        );
        assert!(clean.iter().any(|d| d.id == PERMISSIONS && d.suppressed));
        assert!(
            clean
                .iter()
                .any(|d| d.id == USER && d.line == 2 && d.severity == expected && !d.suppressed)
        );
    }
}

#[test]
fn kubernetes_and_terraform_findings_honor_inline_directives() {
    const RULES: [&str; 3] = [
        "kubernetes.workload.missing_readiness_probe",
        "terraform.cost.ebs_gp2",
        "terraform.reliability.rds_backups_disabled",
    ];
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap();
    let mut cfg = Config::default();
    cfg.advisory.infrastructure = true;
    for suppressed in [false, true] {
        let on = |directive: &'static str| if suppressed { directive } else { "" };
        write(
            &project,
            "deploy.yaml",
            &format!(
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n  \
                 selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        \
                 app: web\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.27\n          \
                 ports:\n{}            - containerPort: 80\n",
                on(
                    "            # nyx:ignore-next-line kubernetes.workload.missing_readiness_probe\n"
                )
            ),
        );
        write(
            &project,
            "main.tf",
            &format!(
                "resource \"aws_db_instance\" \"orders\" {{\n  backup_retention_period = 0{}\n}}\n\
                 resource \"aws_ebs_volume\" \"data\" {{\n  availability_zone = \"us-east-1a\"\n  size = 100\n\
                 {}  type = \"gp2\"\n}}\n",
                on(" # nyx:ignore terraform.reliability.rds_backups_disabled"),
                on("  // nyx:ignore-next-line terraform.cost.ebs_gp2\n")
            ),
        );
        let rows = scan_no_index(&project, &cfg).unwrap();
        let found: Vec<_> = findings(&rows)
            .into_iter()
            .map(|row| (row.0, row.4))
            .collect();
        assert_eq!(found, RULES.map(|rule| (rule, suppressed)), "{rows:?}");
    }
}
