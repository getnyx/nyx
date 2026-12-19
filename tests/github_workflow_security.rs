use std::fmt::Write;
use std::{fs, path::Path};

use nyx_scanner::commands::scan::Diag;
use nyx_scanner::scan_no_index;
use nyx_scanner::server::models::compute_portable_fingerprint;
use nyx_scanner::server::triage_sync::{TriageFile, apply_triage_to_diags};
use nyx_scanner::utils::Config;
use nyx_scanner::utils::config::PerformanceMode;
use serde_json::json;

const MUTABLE: &str = "github.actions.mutable_reference";
const CHECKOUT: &str = "github.actions.untrusted_checkout";
const SHELL: &str = "github.actions.untrusted_script";
const WORKFLOW: &str = ".github/workflows/review.yml";
const STEPS: &str = "name: Review\non: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n";

fn findings(root: &Path, source: &str, rule: &str) -> Vec<Diag> {
    let workflow = root.join(WORKFLOW);
    fs::create_dir_all(workflow.parent().unwrap()).unwrap();
    fs::write(workflow, source).unwrap();
    let mut config = Config::default();
    config.advisory.infrastructure = true;
    config.advisory.performance = PerformanceMode::Off;
    let mut diags = scan_no_index(root, &config).unwrap();
    diags.retain(|diag| diag.id == rule);
    diags.sort_by_key(|diag| (diag.line, diag.col));
    diags
}

#[test]
fn accepted_dependencies_survive_step_edits_without_accepting_replacements() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let other = "      - uses: example/prepare@v2\n";
    let previous = "      - uses: example/publish@v1\n        with:\n          mode: review\n";
    let reflowed = "      - {with: {mode: 'review'}, uses: 'example/publish@v1'}\n";
    let added = "      - uses: example/publish@v2\n";
    let initial = findings(root, &format!("{STEPS}{other}{previous}"), MUTABLE);
    assert_eq!(initial.len(), 2);
    let accepted = &initial[1];
    let fingerprint = compute_portable_fingerprint(accepted, root);
    let legacy = compute_portable_fingerprint(
        &Diag {
            finding_id: "job/build/step/position/1".into(),
            ..accepted.clone()
        },
        root,
    );
    let triage: TriageFile = serde_json::from_value(json!({
        "decisions": [
            {"fingerprint": fingerprint, "state": "accepted_risk"},
            {"fingerprint": legacy, "state": "accepted_risk"}
        ]
    }))
    .unwrap();

    let triaged = |steps: String| {
        let mut diags = findings(root, &format!("{STEPS}{steps}"), MUTABLE);
        apply_triage_to_diags(&mut diags, root, &triage).unwrap();
        diags
    };
    let inserted = triaged(format!("{other}{added}{reflowed}"));
    assert_eq!(inserted.len(), 3);
    assert_ne!(inserted[1].triage_state, "accepted_risk");
    assert_eq!(inserted[2].triage_state, "accepted_risk");
    assert_eq!(
        compute_portable_fingerprint(&inserted[2], root),
        fingerprint
    );

    let removed = triaged(reflowed.into());
    assert_eq!(removed.len(), 1);
    assert_eq!(compute_portable_fingerprint(&removed[0], root), fingerprint);
    assert_eq!(removed[0].triage_state, "accepted_risk");

    let replaced = triaged(format!("{other}{added}"));
    assert_eq!(replaced.len(), 2);
    assert!(replaced.iter().all(|d| d.triage_state != "accepted_risk"));
}

#[test]
fn aliases_report_distinct_action_uses() {
    let dir = tempfile::tempdir().unwrap();
    let source = format!(
        "{STEPS}      - &shared\n        uses: example/prepare@v1\n      - *shared\n      - *shared\n"
    );
    let diags = findings(dir.path(), &source, MUTABLE);
    assert_eq!(diags.iter().map(|d| d.line).collect::<Vec<_>>(), [8, 9, 10]);
    assert_ne!(diags[0].finding_id, diags[1].finding_id);
    assert_ne!(diags[1].finding_id, diags[2].finding_id);
}

#[test]
fn only_expressions_that_return_untrusted_values_reach_workflow_sinks() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = STEPS.to_owned();
    let shell = [
        ("github['event'].pull_request.title", true),
        (
            "format('{{title}} {0}', github.event.pull_request.title)",
            true,
        ),
        ("github.event.pull_request.title || 'untitled'", true),
        (
            "github.event.pull_request.title && 'present' || 'missing'",
            false,
        ),
        (
            "contains(github.event.pull_request.title, 'review') && github.event.pull_request.title || 'untitled'",
            true,
        ),
        ("contains(github.event.pull_request.title, 'review')", false),
        ("!(github.event.pull_request.title == 'review')", false),
        (
            "format('{0}', startsWith(github.event.pull_request.title, 'review'))",
            false,
        ),
        ("format('{{0}}', github.event.pull_request.title)", false),
        ("join(github.event.commits.*.message, ', ')", true),
        ("fromJSON(toJSON((github.event.pull_request).title))", true),
        (
            "case(github.event.pull_request.title, 'present', 'missing')",
            false,
        ),
        (
            "case(github.event_name == 'pull_request_target', github.event.pull_request.title, 'untitled')",
            true,
        ),
        ("true || github.event.pull_request.title", false),
    ];
    let checkout = [
        ("ref", "github.event.pull_request.merge_commit_sha", true),
        (
            "ref",
            "format('{0}', github.event.pull_request.head.sha)",
            true,
        ),
        (
            "ref",
            "github.event.pull_request.merge_commit_sha || github.sha",
            true,
        ),
        (
            "ref",
            "github.event.pull_request.merge_commit_sha != ''",
            false,
        ),
        ("ref", "github.event.pull_request.base.sha", false),
        (
            "repository",
            "github.event.pull_request.head.repo.full_name || github.repository",
            true,
        ),
        (
            "repository",
            "github.event.pull_request.head.repo.full_name == github.repository",
            false,
        ),
    ];
    for (index, (expr, _)) in shell.iter().enumerate() {
        writeln!(
            source,
            "      - id: shell_{index}\n        run: |-\n          echo \"${{{{ {expr} }}}}\""
        )
        .unwrap();
    }
    for (index, (key, expr, _)) in checkout.iter().enumerate() {
        writeln!(
            source,
            "      - id: checkout_{index}\n        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          {key}: ${{{{ {expr} }}}}"
        )
        .unwrap();
    }
    for (rule, prefix, expected) in [
        (SHELL, "shell", shell.map(|(_, hit)| hit).to_vec()),
        (
            CHECKOUT,
            "checkout",
            checkout.map(|(_, _, hit)| hit).to_vec(),
        ),
    ] {
        assert_eq!(
            findings(dir.path(), &source, rule)
                .into_iter()
                .map(|d| d.finding_id)
                .collect::<Vec<_>>(),
            expected
                .into_iter()
                .enumerate()
                .filter(|(_, hit)| *hit)
                .map(|(index, _)| format!("job/build/step/id/{prefix}_{index}"))
                .collect::<Vec<_>>()
        );
    }
}
