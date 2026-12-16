import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet } from '@/api/client';
import { scopedFindingRoute } from '@/api/queries/findings';
import type { ScanView } from '@/api/types';
import { ScanDetailPage } from '@/pages/ScanDetailPage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn() }));

const scan: ScanView = {
  id: 'old',
  scan_root: '.',
  status: 'completed',
  advisory_domains: ['database', 'apis', 'performance'],
  performance_mode: 'full',
};

function open(saved: ScanView, search = '') {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  client.setQueryData(['scans'], [saved]);
  client.setQueryData(['scans', saved.id], saved);
  const router = createMemoryRouter(
    [
      { path: '/scans/:id', element: <ScanDetailPage /> },
      { path: scopedFindingRoute, element: <div /> },
    ],
    { initialEntries: [`/scans/${saved.id}${search}`] },
  );
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

beforeEach(() => {
  vi.mocked(apiGet).mockReset().mockResolvedValue({ findings: [], total: 0 });
});

it('opens saved domain findings and retains the selected page in the finding origin', async () => {
  const user = userEvent.setup();
  vi.mocked(apiGet).mockResolvedValue({
    findings: [
      {
        index: 52,
        scan_id: 'old',
        target_id: 'repo',
        advisory_domain: 'database',
        path: 'orders.pg-workload.json',
        line: 4,
        col: 16,
        severity: 'Low',
        rule_id: 'postgres.workload.execution_regression',
        labels: [['Query ID', '42']],
        message: 'Execution time increased',
      },
    ],
    total: 55,
  });
  const router = open(scan);
  const domains = screen.getByText('Advisory domains').closest('tr')!;
  expect(within(domains).getByRole('link', { name: 'APIs' })).toHaveAttribute(
    'href',
    '/scans/old?tab=findings&advisory_domain=apis',
  );
  expect(within(domains).queryByText('Performance')).toBeNull();
  expect(screen.getByRole('link', { name: 'Full review' })).toHaveAttribute(
    'href',
    '/scans/old?tab=findings&advisory_domain=performance',
  );
  await user.click(within(domains).getByRole('link', { name: 'Database' }));
  expect(
    screen.getByRole('combobox', { name: 'Advisory domains' }),
  ).toHaveDisplayValue('Database');
  await user.click(await screen.findByRole('button', { name: 'Next' }));
  const row = await screen.findByRole('link', {
    name: 'Execution time increased',
  });
  expect(row).toHaveClass('measured-regression');
  expect(screen.getByText('4:16')).toBeVisible();
  expect(screen.getByText('Query 42')).toBeVisible();
  expect(apiGet).toHaveBeenLastCalledWith(
    '/scans/old/findings?page=2&per_page=50&advisory_domain=database',
    expect.any(AbortSignal),
  );
  await user.click(row);
  expect(router.state.location.pathname).toBe(
    '/targets/repo/scans/old/findings/52',
  );
  expect(router.state.location.state.findingOrigin).toBe(
    '/scans/old?tab=findings&advisory_domain=database&page=2',
  );
});

it('allows changing or clearing the filter even for an empty result', async () => {
  const user = userEvent.setup();
  const router = open(scan, '?advisory_domain=database&page=2&per_page=25');
  expect(await screen.findByText('No findings')).toBeVisible();
  const filter = screen.getByRole('combobox', { name: 'Advisory domains' });
  await user.selectOptions(filter, 'apis');
  expect(apiGet).toHaveBeenLastCalledWith(
    '/scans/old/findings?page=1&per_page=25&advisory_domain=apis',
    expect.any(AbortSignal),
  );
  await user.selectOptions(filter, '');
  expect(router.state.location.search).toBe('?per_page=25&tab=findings');
  expect(apiGet).toHaveBeenLastCalledWith(
    '/scans/old/findings?page=1&per_page=25',
    expect.any(AbortSignal),
  );
});

it('links an advisory in a mixed list to its own scan and domain', async () => {
  const user = userEvent.setup();
  vi.mocked(apiGet).mockResolvedValueOnce({
    findings: [
      {
        index: 0,
        target_id: 'repo',
        scan_id: 'old',
        advisory_domain: 'apis',
        rule_id: 'openapi.compat.operation_removed',
        message: 'Operation removed',
        severity: 'Low',
        path: 'orders.openapi-review.json',
        line: 3,
      },
    ],
    total: 1,
  });
  const router = open(scan, '?tab=findings');
  await user.click(await screen.findByRole('link', { name: 'APIs' }));
  expect(router.state.location.pathname).toBe('/scans/old');
  expect(router.state.location.search).toBe(
    '?tab=findings&advisory_domain=apis',
  );
});

it('keeps automatic performance out of the regular domain filter', async () => {
  const user = userEvent.setup();
  const router = open({
    ...scan,
    performance_mode: 'auto',
    performance_count: 0,
  });
  expect(screen.getByRole('link', { name: 'Automatic' })).toHaveAttribute(
    'href',
    '/scans/old?tab=performance',
  );
  await user.click(screen.getByRole('link', { name: 'Database' }));
  expect(screen.queryByRole('option', { name: 'Performance' })).toBeNull();
  await user.click(screen.getByRole('button', { name: 'Performance · 0' }));
  expect(router.state.location.search).toBe('?tab=performance');
  expect(apiGet).toHaveBeenLastCalledWith(
    '/scans/old/findings?page=1&per_page=50&category=Performance',
    expect.any(AbortSignal),
  );
});

it('leaves legacy scan settings unknown', () => {
  open({ id: 'legacy', status: 'completed', scan_root: '.' });
  expect(screen.queryByText('Advisory domains')).toBeNull();
  expect(screen.queryByText('Performance checks')).toBeNull();
  expect(apiGet).not.toHaveBeenCalled();
});
