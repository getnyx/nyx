import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it } from 'vitest';
import { findingPath, scopedFindingRoute } from '@/api/queries/findings';
import type { Evidence, FindingView, SpanEvidence } from '@/api/types';
import { findingToMarkdown } from '@/utils/findingMarkdown';
import { FindingDetailPage } from '@/pages/FindingDetailPage';

const finding: FindingView = {
  target_id: 'project',
  scan_id: 'review',
  scan_root: '/repo',
  index: 0,
  fingerprint: 'stable',
  path: '/repo/handler.ts',
  line: 8,
  col: 3,
  rule_id: 'taint-flow',
  category: 'Data flow',
  severity: 'Medium',
  triage_state: 'open',
  status: 'open',
  suppressed: false,
  path_validated: true,
  labels: [],
  related_findings: [],
};

const evidence: Evidence = {
  flow_steps: [],
  guards: [],
  sanitizers: [],
  notes: [],
  confidence_limiters: [],
};
const source: SpanEvidence = {
  kind: 'source',
  path: '/repo/handler.ts',
  line: 4,
  col: 5,
  snippet: 'req.body.path',
};
const sink: SpanEvidence = {
  kind: 'sink',
  path: finding.path,
  line: finding.line,
  col: finding.col,
};

function openFinding(report: Partial<FindingView>) {
  const detail = { ...finding, ...report };
  const path = findingPath(detail.index, detail);
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  client.setQueryData(['findings', 'detail', path], detail);
  client.setQueryData(['finding-history', path], []);
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={scopedFindingRoute} element={<FindingDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return detail;
}

it('offers an async alternative without a runtime verification prompt for automatic advisories', () => {
  openFinding({
    category: 'Performance',
    rule_id: 'perf.python.blocking_sleep',
    message:
      '`time.sleep` can block the event loop. For an async delay, use `await asyncio.sleep(...)`.',
    path_validated: false,
  });
  expect(screen.getByText(/await asyncio.sleep/)).toBeVisible();
  expect(screen.queryByText('Runtime verification')).not.toBeInTheDocument();
});

it.each([
  [
    'database',
    'sqlite.plan.automatic_index',
    'sqlite-plan.json',
    'SQLite query plan',
    'Plan node',
    '41',
  ],
  [
    'database',
    'mysql.plan.selective_full_scan',
    'mysql-plan.json',
    'MySQL query plan',
    'JSON pointer',
    '/query_block/table',
  ],
  [
    'database',
    'mysql.plan.lost_index_access',
    'mysql-plan-review.json',
    'MySQL plan comparison',
    'JSON pointer',
    '/after/query_block/table',
  ],
  [
    'database',
    'mysql.analyze.slow_table_scan',
    'mysql-analyze.txt',
    'MySQL execution timings',
    'Scan time per loop',
    '350 ms',
  ],
  [
    'database',
    'postgres.plan.sort_spill',
    'pg-plan.json',
    'PostgreSQL query plan',
    'Query ID',
    '143527',
  ],
  [
    'infrastructure',
    'terraform.cost.capacity_change',
    'tfplan.json',
    'Terraform plan',
    'Resource',
    'aws_db_instance.store',
  ],
  [
    'apis',
    'openapi.consumer.operation_removed',
    'openapi-review.json',
    'OpenAPI comparison',
    'Consumer',
    'dashboard',
  ],
  [
    'performance',
    'perf.cargo.duplicate_dependency_version',
    'cargo-metadata.json',
    'Cargo metadata',
    'Dependency path',
    'web → serde',
  ],
])(
  'shows %s report evidence without copying the raw capture',
  (domain, rule, suffix, name, label, value) => {
    const detail = openFinding({
      category: 'Quality',
      advisory_domain: domain,
      rule_id: rule,
      path: '/repo/build.' + suffix,
      labels: [
        [label, value],
        ['Review', 'Check this change.'],
      ],
      code_context: {
        lines: ['{"private":"raw capture"}'],
        start_line: 8,
        highlight_line: 8,
      },
    });
    expect(screen.getByText(name)).toBeVisible();
    expect(screen.getByRole('link', { name: rule })).toHaveAttribute(
      'href',
      `/rules/${rule}?advisory_domain=${domain}`,
    );
    const facts = within(
      screen.getByRole('region', { name: 'Advisory evidence' }),
    );
    expect(facts.getByText(label).nextElementSibling).toHaveTextContent(value);
    expect(screen.getByText('Check this change.')).toBeVisible();
    expect(screen.queryByText('Runtime verification')).not.toBeInTheDocument();
    expect(screen.getByTitle('Open saved report')).toBeVisible();
    const markdown = findingToMarkdown(detail);
    expect(markdown).toContain(value);
    expect(markdown).toContain(name);
    expect(markdown).toContain('Check this change.');
    expect(markdown).not.toContain('raw capture');
  },
);

it('navigates from a Rust await to the recorded guard origin in the same file', async () => {
  const detail = openFinding({
    category: 'Quality',
    advisory_domain: 'performance',
    rule_id: 'perf.rust.await_holding_lock',
    path: '/repo/src/store.rs',
    lock_origin_line: 5,
  });
  const lock = within(screen.getByRole('region', { name: 'Lock lifetime' }));
  expect(lock.getByText('Await').nextElementSibling).toHaveTextContent(
    'src/store.rs:8:3',
  );
  expect(lock.getByText('Guard origin').nextElementSibling).toHaveTextContent(
    'src/store.rs:5',
  );
  expect(findingToMarkdown(detail)).toContain(
    'Guard origin**: `/repo/src/store.rs:5`',
  );
  await userEvent
    .setup()
    .click(lock.getByRole('button', { name: 'src/store.rs:5' }));
  expect(
    screen.getByRole('dialog', { name: 'src/store.rs:5:1' }),
  ).toBeVisible();
});

it.each([
  'postgres.workload.execution_regression',
  'perf.cargo.build_review.wall_time_regression',
])('marks the recorded regression for %s', (rule_id) => {
  openFinding({ rule_id, message: 'Elapsed time increased.' });
  expect(screen.getByRole('heading', { level: 1 })).toHaveClass(
    'measured-regression',
  );
});

it.each([
  ['const bytes = await fs.promises.readFile(file)', 'fs.promises.readFile'],
  ['res.json({ data })', 'res.json'],
])('identifies the recorded operation in %s', (snippet, operation) => {
  openFinding({
    message: 'Input reaches a sink',
    evidence: { ...evidence, source, sink: { ...sink, snippet } },
  });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
    'Request body path reaches ' + operation,
  );
  const fix = screen.queryByRole('heading', { name: 'How to fix' });
  if (operation === 'fs.promises.readFile') {
    expect(fix).toBeVisible();
    expect(screen.getByText(/resolved file is inside/)).toBeVisible();
  } else {
    expect(fix).toBeNull();
  }
});

it('keeps a multiline scanner diagnostic when no trace is recorded', () => {
  openFinding({
    message: 'Unsupported argument type\nExpected a string.\nFound a number.',
  });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
    /^Unsupported argument type$/,
  );
  expect(screen.getByText('Expected a string. Found a number.')).toBeVisible();
  expect(screen.queryByRole('region', { name: 'Recorded flow' })).toBeNull();
});

it('shows the recorded authentication transition and sink when the source is absent', () => {
  openFinding({
    rule_id: 'state-unauthed-access',
    message: 'Sensitive operation `loadProfile` reached without authentication',
    evidence: {
      ...evidence,
      sink: { ...sink, snippet: 'loadProfile()' },
      state: {
        machine: 'auth',
        subject: 'request',
        from_state: 'unauthed',
        to_state: 'sensitive_operation',
      },
    },
  });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
    'No authentication check recorded before loadProfile',
  );
  const recorded = within(
    screen.getByRole('region', { name: 'Authentication' }),
  );
  expect(recorded.getByText('Unauthenticated')).toBeVisible();
  expect(recorded.getByText('Sensitive operation')).toBeVisible();
  expect(
    recorded.getByRole('button', { name: 'Open sink at handler.ts:8:3' }),
  ).toBeVisible();
  expect(recorded.queryByRole('button', { name: /source/i })).toBeNull();
});

it('uses a matching call step as the source and keeps unknown operations free of generic remediation', () => {
  openFinding({
    evidence: {
      ...evidence,
      source,
      sink: { ...sink, snippet: 'recordResult(entry)' },
      flow_steps: [
        {
          step: 1,
          kind: 'call',
          file: 'handler.ts',
          line: source.line,
          col: source.col,
        },
        {
          step: 2,
          kind: 'assignment',
          file: 'handler.ts',
          line: 6,
          col: 1,
          snippet: 'entry = value',
        },
      ],
    },
  });
  const flow = within(screen.getByRole('region', { name: 'Recorded flow' }));
  expect(
    flow
      .getAllByRole('button')
      .map((button) => button.getAttribute('aria-label')),
  ).toEqual([
    'Open source at handler.ts:4:5',
    'Open step 2, assign at handler.ts:6:1',
    'Open sink at handler.ts:8:3',
  ]);
  expect(flow.getByText('req.body.path')).toBeVisible();
  expect(screen.queryByRole('heading', { name: 'How to fix' })).toBeNull();
});

it.each([false, true])(
  'keeps static confidence and the runtime result distinct (verification recorded: %s)',
  async (verified) => {
    openFinding({
      confidence: 'High',
      evidence: {
        ...evidence,
        symbolic: { verdict: 'Feasible' },
        dynamic_verdict: verified
          ? { finding_id: 'saved', status: 'NotConfirmed' }
          : undefined,
      },
    });
    await userEvent
      .setup()
      .click(screen.getByText('Analysis details', { selector: 'summary' }));
    expect(
      screen.getByText('Static confidence').nextElementSibling,
    ).toHaveTextContent('High');
    expect(
      screen.getByText('Symbolic check').nextElementSibling,
    ).toHaveTextContent('Feasible');
    expect(
      screen.getByText('Runtime verification').nextElementSibling,
    ).toHaveTextContent(verified ? 'Not confirmed' : 'No recorded result');
  },
);

it('shows the omitted steps in place and retains the cross-file boundary in a long flow', async () => {
  openFinding({
    evidence: {
      ...evidence,
      flow_steps: Array.from({ length: 8 }, (_, i) => ({
        step: i + 1,
        file: i < 4 ? 'input.ts' : 'output.ts',
        line: i + 1,
        col: 1,
        kind: i === 0 ? 'source' : i === 7 ? 'sink' : 'assignment',
        is_cross_file: i === 4,
      })),
    },
  });
  const flow = within(screen.getByRole('region', { name: 'Recorded flow' }));
  expect(
    flow.getByRole('button', { name: 'Open step 5, assign at output.ts:5:1' }),
  ).toBeVisible();
  await userEvent
    .setup()
    .click(flow.getByRole('button', { name: 'Show 3 intermediate steps' }));
  expect(
    flow.getByRole('button', { name: 'Open step 2, assign at input.ts:2:1' }),
  ).toBeVisible();
  await userEvent
    .setup()
    .click(flow.getByRole('button', { name: 'Show fewer steps' }));
  expect(
    flow.getByRole('button', { name: 'Show 2 intermediate steps' }),
  ).toBeVisible();
});

it('distinguishes recursive branches at different columns on the same line', () => {
  const span = { start: 10, end: 20, line: 8, col: 3 };
  const detail = openFinding({
    category: 'Quality',
    advisory_domain: 'performance',
    rule_id: 'perf.python.overlapping_recursion',
    path: '/repo/fib.py',
    evidence: {
      ...evidence,
      performance: {
        function: 'fib',
        operation: 'can reach `fib(n - 3)` through both recursive calls',
        conditional: true,
        operation_span: span,
        suggestion: 'Check memory use before caching results.',
        recursion: {
          parameters: ['n'],
          branches: [
            { span, decrements: [1] },
            { span: { ...span, col: 16, start: 23, end: 33 }, decrements: [2] },
          ],
        },
      },
    },
  });
  const work = within(screen.getByRole('region', { name: 'Source evidence' }));
  expect(
    work.getByRole('button', { name: 'fib(n - 1) · fib.py:8:3' }),
  ).toBeVisible();
  expect(
    work.getByRole('button', { name: 'fib(n - 2) · fib.py:8:16' }),
  ).toBeVisible();
  expect(findingToMarkdown(detail)).toContain(
    'Recursive call · `fib(n - 2)` · `/repo/fib.py:8:16`',
  );
});

it('shows the repeated operation and attributes measured CPU to each function', () => {
  const span = { start: 1, end: 15, line: 8, col: 3 };
  const detail = openFinding({
    confidence: 'Medium',
    rule_id: 'perf.python.repeated_linear_search',
    category: 'Quality',
    path: '/repo/orders.py',
    evidence: {
      ...evidence,
      performance: {
        function: 'matching',
        operation: 'repeatedly searches `keys` from the start',
        conditional: true,
        loop_span: { ...span, line: 7 },
        operation_span: { ...span, line: 2 },
        work_bound: 'len(rows) × len(keys)',
        work_unit: 'element visits',
        trace: [
          { function: 'matching', path: 'orders.py', span },
          { function: 'has_key', path: 'store.py', span: { ...span, line: 2 } },
        ],
        suggestion: 'Consider an index when keys are stable.',
      },
    },
    cpu_measurements: [
      {
        workload: 'Import',
        manifest: 'x.nyx-cpu.json',
        rank: 2,
        function: 'has_key',
        path: 'store.py',
        line: 1,
        col: 1,
        exclusive_ns: 1500000,
        inclusive_ns: 2000000,
        exclusive_percent: 15,
        inclusive_percent: 20,
      },
    ],
  });
  const markdown = findingToMarkdown(detail);
  expect(markdown).toContain('Operation · `has_key` · `store.py:2:3`');
  expect(markdown).toContain('Consider an index when keys are stable.');
  expect(markdown).toContain('Import · #2 · `has_key`');
  expect(markdown).toContain('Exclusive 1.5 ms (15%) · Inclusive 2 ms (20%)');
  const work = within(screen.getByRole('region', { name: 'Source evidence' }));
  expect(work.getByText('Medium confidence')).toBeVisible();
  expect(work.getByText('len(rows) × len(keys)')).toBeVisible();
  for (const name of [
    'matching · orders.py:7:3',
    'matching · orders.py:8:3',
    'has_key · store.py:2:3',
  ]) {
    expect(work.getByRole('button', { name })).toBeVisible();
  }
  expect(
    screen.getByText('Consider an index when keys are stable.'),
  ).toBeVisible();
  const measured = within(
    screen.getByRole('region', { name: 'Sampled CPU by function' }),
  );
  expect(measured.getByText('Import · #2')).toBeVisible();
  expect(measured.getByText('Exclusive 1.5 ms (15%)')).toBeVisible();
  expect(measured.getByText('Inclusive 2 ms (20%)')).toBeVisible();
  expect(screen.queryByText('Runtime verification')).toBeNull();
});
