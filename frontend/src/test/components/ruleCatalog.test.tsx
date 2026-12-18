import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet, apiPost } from '@/api/client';
import type { RuleListItem } from '@/api/types';
import { HeaderBar } from '@/components/layout/HeaderBar';
import { RulesPage } from '@/pages/RulesPage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn(), apiPost: vi.fn() }));

const sink: RuleListItem = {
  id: 'javascript.gated_sink.test',
  title: 'fetch (gated sink)',
  language: 'javascript',
  kind: 'sink',
  cap: 'ssrf',
  matchers: ['fetch'],
  enabled: true,
  is_custom: false,
  is_gated: true,
  is_class: false,
  case_sensitive: true,
  finding_count: 0,
  suppression_rate: 0,
};
const findingClass: RuleListItem = {
  ...sink,
  id: 'taint-sql-injection',
  title: 'SQL Injection',
  kind: 'class',
  language: 'all',
  is_class: true,
  is_gated: false,
  matchers: [],
  cap: 'sql_query',
};
const catalog = [findingClass, sink, { ...sink, cap: 'data_exfil' }];

it.each([
  ['auto', 'Automatic and full review'],
  ['full', 'Full review only'],
])(
  'shows the eligible performance modes for %s rules',
  async (tier, expected) => {
    const rule = {
      ...sink,
      id: 'perf.example',
      title: 'Repeated allocation',
      kind: 'advisory',
      matchers: [],
      performance_tier: tier,
    };
    vi.mocked(apiGet).mockImplementation(async (path) => {
      if (path === '/config') return { advisory: { performance: true } };
      return path === '/rules' ? [rule] : [];
    });
    open('/rules/perf.example');
    expect(await screen.findByText(expected)).toBeVisible();
    expect(await screen.findByText('Full review')).toBeVisible();
  },
);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path === '/rules' ? catalog : [],
  );
});

function open(path = '/rules') {
  const router = createMemoryRouter(
    [
      {
        path: '/rules/:id?',
        element: (
          <>
            <HeaderBar />
            <RulesPage />
          </>
        ),
      },
    ],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

it('filters classes and restores the search, filters, and focused row after closing details', async () => {
  const user = userEvent.setup();
  const router = open();
  await user.click(await screen.findByRole('button', { name: 'Filters' }));
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Kind' }),
    'class',
  );
  await user.type(screen.getByRole('searchbox'), 'sql');
  const row = screen.getByRole('link', { name: 'SQL Injection' });
  expect(screen.queryByRole('link', { name: /fetch/ })).not.toBeInTheDocument();
  row.focus();
  await user.keyboard('{Enter}');
  expect(router.state.location.pathname).toBe('/rules/taint-sql-injection');
  const detail = screen.getByRole('region', { name: 'SQL Injection' });
  expect(within(detail).getByRole('heading')).toHaveFocus();
  expect(within(detail).queryByText('Matchers')).not.toBeInTheDocument();
  expect(
    within(detail).queryByRole('button', { name: /copy/i }),
  ).not.toBeInTheDocument();
  await user.click(screen.getByRole('link', { name: 'Back to Rules' }));
  expect(screen.getByRole('searchbox')).toHaveValue('sql');
  expect(screen.getByRole('combobox', { name: 'Kind' })).toHaveValue('class');
  expect(row).toHaveFocus();
});

it('keeps shared IDs together and copies the selected capability', async () => {
  const user = userEvent.setup();
  open('/rules/' + sink.id);
  expect(await screen.findAllByRole('link', { name: /fetch/ })).toHaveLength(1);
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Capability' }),
    '1',
  );
  await user.click(
    screen.getByRole('button', { name: 'Copy to custom rules' }),
  );
  expect(vi.mocked(apiPost)).toHaveBeenCalledWith('/rules/clone', {
    rule_id: sink.id,
    cap: 'data_exfil',
  });
  expect(await screen.findByRole('status')).toHaveTextContent(
    'Saved to custom rules.',
  );
});

it('lists advisory rules and shows the domain setting they require', async () => {
  const task = userEvent.setup();
  const advisory: RuleListItem = {
    ...sink,
    id: 'postgres.plan.sort_spill',
    title: 'PostgreSQL sort used disk',
    kind: 'advisory',
    language: 'sql',
    cap: '',
    matchers: [],
    enabled: false,
    is_gated: false,
    required_setting: 'advisory.database',
    advisory_domain: 'database',
  };
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path === '/rules' ? [advisory, findingClass] : [],
  );
  open('/rules?kind=advisory');
  await task.click(
    await screen.findByRole('link', { name: /PostgreSQL sort used disk/ }),
  );
  const detail = screen.getByRole('region', { name: advisory.title });
  expect(within(detail).getByText('advisory.database')).toBeVisible();
  expect(
    within(detail).getByRole('link', { name: 'advisory.database' }),
  ).toHaveAttribute('href', '/config#config-advisory');
  expect(within(detail).queryByText('Capability')).not.toBeInTheDocument();
  expect(
    within(detail).queryByRole('button', { name: /copy/i }),
  ).not.toBeInTheDocument();
});

it.each([
  ['database', 'perf.python.query_in_loop', false, 'advisory_domain=database'],
  [
    'performance',
    'perf.python.blocking_sleep',
    false,
    'advisory_domain=performance',
  ],
  ['performance', 'perf.python.blocking_sleep', true, 'category=Performance'],
] as const)(
  'filters by scanner domain and links %s rule %s to the correct queue (automatic %s)',
  async (domain, id, automatic, filter) => {
    const user = userEvent.setup();
    const advisory: RuleListItem = {
      ...sink,
      id,
      title: 'Python check',
      language: 'python',
      kind: 'advisory',
      cap: '',
      matchers: [],
      is_gated: false,
      advisory_domain: domain,
      performance_tier: domain === 'performance' ? 'auto' : undefined,
      finding_count: 3,
    };
    vi.mocked(apiGet).mockImplementation(async (path) => {
      if (path === '/rules') return [advisory, findingClass];
      if (path === '/findings/filters?category=Performance')
        return { rules: automatic ? [id] : [] };
      return [];
    });
    const router = open();
    await user.click(await screen.findByRole('button', { name: 'Filters' }));
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Advisory domain' }),
      domain,
    );
    expect(
      screen.queryByRole('link', { name: /SQL Injection/ }),
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: /Python check/ }));
    expect(router.state.location.search).toBe('?advisory_domain=' + domain);
    expect(
      await screen.findByRole('link', { name: '3 findings' }),
    ).toHaveAttribute('href', `/findings?rule_id=${id}&${filter}`);
  },
);

it('recovers from empty filters and stale detail links', async () => {
  const user = userEvent.setup();
  open('/rules/missing?custom=1');
  expect(
    await screen.findByRole('heading', { name: 'Rule not found' }),
  ).toBeInTheDocument();
  await user.click(screen.getByRole('link', { name: 'Close rule details' }));
  expect(screen.getByRole('status')).toHaveTextContent('No matching rules.');
  await user.click(
    screen.getByRole('button', { name: 'Remove Custom only filter' }),
  );
  expect(
    await screen.findByRole('link', { name: 'SQL Injection' }),
  ).toBeVisible();
});

it('filters by effective status and keeps that choice when returning from a rule', async () => {
  const user = userEvent.setup();
  const disabled = {
    ...findingClass,
    enabled: false,
    required_setting: 'scanner.example',
  };
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path === '/rules' ? [disabled, sink] : [],
  );
  const router = open();
  await user.click(await screen.findByRole('button', { name: 'Filters' }));
  const status = screen.getByRole('combobox', { name: 'Rule status' });
  await user.selectOptions(status, 'disabled');
  const row = screen.getByRole('link', { name: 'SQL Injection' });
  expect(screen.queryByRole('link', { name: /fetch/ })).not.toBeInTheDocument();
  await user.click(row);
  await user.click(screen.getByRole('link', { name: 'Back to Rules' }));
  expect(router.state.location.search).toBe('?status=disabled');
  expect(status).toHaveValue('disabled');
  await user.selectOptions(status, 'enabled');
  expect(screen.getByRole('link', { name: /fetch/ })).toBeVisible();
  expect(
    screen.queryByRole('link', { name: /SQL Injection/ }),
  ).not.toBeInTheDocument();
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Kind' }),
    'class',
  );
  expect(screen.getByRole('status')).toHaveTextContent('No matching rules.');
  await user.click(
    screen.getByRole('button', { name: 'Remove Enabled filter' }),
  );
  expect(status).toHaveValue('');
  expect(router.state.location.search).toBe('?kind=class');
  expect(screen.getByRole('link', { name: /SQL Injection Off/ })).toBeVisible();
});
