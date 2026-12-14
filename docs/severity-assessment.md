# Neural severity assessment

`nyx severity-assess` applies a local model to a frozen Nyx JSON scan and a
reviewed evidence file. The assessment report includes the stock severity and
model-assisted severity for each active finding, plus independently confirmed
Critical rollups. Treat the model-assisted tiers as suggestions for review.
Evaluate the fit on held-out real repository families before using them in
an automated triage workflow.

```sh
nyx scan --format json --all --index off . > scan.json
nyx severity-assess --input scan.json --digest
nyx severity-assess --input scan.json --evidence evidence.json --model model.json > assessment.json
```

The threshold defaults to 0.8 and can be set with `--threshold`. A model-supported
standalone direction changes at most one severity tier. Promotions need
existing evidence supporting affected scope, corroboration, or a reviewed
higher severity, and are capped at High. A demotion needs a documented mitigation, and an
existing High or Critical rating also needs a reviewed lower severity.
Adjudicated findings retain the direction recorded in the evidence.

## Evidence file

Bind the evidence file to the exact scan bytes with the digest printed by
`--digest`. Finding evidence keys and group member IDs may use an unambiguous
`finding_id` or nonzero `stable_hash` written as `stable-` followed by 16
lowercase hexadecimal digits. An ID must identify one row in the frozen scan,
including rows excluded from the assessment. The assessment uses the unique
native ID when available and falls back to the unique stable hash. Every
active finding must have an unambiguous ID. Use only one alias per finding in
the evidence map or within a group. References identify records from the
independent evidence review.

```json
{
  "schema_version": 1,
  "scan_blake3": "<digest printed by --digest>",
  "findings": {
    "finding-a": {
      "context": {"component":"catalog","trust_boundary":"operations"},
      "affected_scope_confirmed": true,
      "corroborated": true,
      "reviewed_severity": "High",
      "references": ["review-report#finding-a"]
    },
    "finding-b": {
      "context": {"component":"catalog","trust_boundary":"operations"},
      "reviewed_severity": "Medium",
      "references": ["review-report#finding-b"]
    }
  },
  "groups": [{
    "finding_ids": ["finding-a", "finding-b"],
    "combined_impact_confirmed": true,
    "reviewed_severity": "Critical",
    "references": ["review-report#combined-impact"]
  }]
}
```

A group is an unordered set of two to four active findings with at least two
shared context fields. The supported fields are component, trust boundary,
affected data, and category. The model reads compact numeric summaries and
shared context. A Critical rollup requires the exact set's existing
adjudication to confirm Critical combined impact above every member's stock
and reviewed severity. Every eligible reviewed Critical group appears in
`critical_groups`. Its `model_corroborated` field records whether the model
supports the adjudication at the selected threshold. The report also includes
the input, evidence, and model digests.

## Fit a local model from reviewed scans

Export one file per scan and identify the incident family. Related repositories,
repeated snapshots, and incident reports should share a family across exports.

```sh
nyx severity-assess --input scan.json --evidence evidence.json \
  --training-family incident-family-01 > incident-01.json
python3 scripts/train_severity_review_model.py \
  --train train-01.json train-02.json \
  --validation validation-01.json validation-02.json \
  --output model.json --diagnostics model-diagnostics.json
```

The CPU trainer uses PyTorch. It compares a linear head and deeper dense heads
for standalone severity, and Deep Sets and a shared-context GNN for group
severity. It selects settings on validation families and reports per-class
support. Each head requires examples for every output class in both
partitions. Validation diagnostics include score-only decisions at the
configured threshold. Evidence conditions are applied when Nyx evaluates an
assessment. Keep an untouched repository-family holdout for evaluation before
using the fit in a triage workflow.

Assessments change priority among existing findings. Evaluate the underlying
scanner's recall using independent detection labels and score severity changes
using separately reviewed before-and-after severity labels.
