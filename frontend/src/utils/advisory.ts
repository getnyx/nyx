import { advisoryLabels } from './performanceMode';

const domains = new Map<string, string>(
  Object.entries({
    ...advisoryLabels,
    performance: 'Performance',
    advisory: 'Artifact limits',
  }),
);

export function domainName(domain: string) {
  return domains.get(domain) ?? domain;
}

const subjectLabels = new Set([
  'Resource',
  'Resource ID',
  'Query ID',
  'Plan node',
  'Statement',
  'Consumer',
  'Case',
]);

// Several resources or consumer cases can share a diagnostic and a line
// in a compact report. Surface the subject beside the file in those rows.
export function advisorySubject(labels: [string, string][]) {
  return labels
    .filter(([key]) => subjectLabels.has(key))
    .map(([key, value]) => (key === 'Query ID' ? `Query ${value}` : value))
    .join(' · ');
}

// File names accepted by the advisory scanners. A report may be a single
// JSON line, so a working-tree preview could include the entire capture.
const reports = new Map([
  ['.sqlite-plan.json', 'SQLite query plan'],
  ['.mysql-plan.json', 'MySQL query plan'],
  ['.mysql-plan-review.json', 'MySQL plan comparison'],
  ['.mysql-analyze.txt', 'MySQL execution timings'],
  ['.pg-plan.json', 'PostgreSQL query plan'],
  ['.pg-workload.json', 'PostgreSQL workload'],
  ['.pg-index-stats.json', 'PostgreSQL index usage'],
  ['.tfplan.json', 'Terraform plan'],
  ['.aws-utilization.json', 'AWS utilization'],
  ['.aws-transfer.json', 'AWS transfer'],
  ['.openapi-review.json', 'OpenAPI comparison'],
  ['.cargo-metadata.json', 'Cargo metadata'],
  ['.cargo-build-review.json', 'Cargo build comparison'],
  ['.cargo-timings.html', 'Cargo timings'],
  ['.cargo-unused.json', 'Cargo unused dependencies'],
]);

export function savedReportName(path: string) {
  for (const [suffix, name] of reports) {
    if (path.endsWith(suffix)) return name;
  }
}

export function measuredRegression(rule: string) {
  return (
    rule === 'postgres.workload.execution_regression' ||
    rule === 'perf.cargo.build_review.wall_time_regression'
  );
}
