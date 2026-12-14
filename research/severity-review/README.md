# Offline severity review research

This experiment evaluates review priorities for standalone promotions, standalone
demotions, and unordered groups with combined impact. The benchmark uses fictional
catalog, QA, reporting, and scheduling records. The static-review rubric determines
severity from distinct outstanding units in one outcome and observation window.

```sh
python3 wide_benchmark.py /tmp/severity-review-fixtures
python3 review_severity.py /tmp/severity-review-fixtures/static-evidence.json /tmp/severity-review-fixtures/review-groups.json /tmp/severity-review-fixtures/reviews.json
```

The fixture generator pins the metadata, static evidence, candidate review sets,
and connected incident-family partitions. Evidence-backed final severities come
from a separate, deterministic reviewer. Each proposed group contains two to
four findings and shares at least two context fields.

An initial 120-family sweep supported further testing of a logistic promotion
ranker and group models based on Deep Sets and boosted trees. Severe demotion
errors and overlapping groups were material. The research compares queues under
equal per-snapshot review budgets and reports those errors explicitly.
