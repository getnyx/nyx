import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it } from 'vitest';
import type { CpuProfile, ScanView } from '@/api/types';
import { ScanDetailPage } from '@/pages/ScanDetailPage';

const caller = { function: 'load', path: 'src/app.rs', line: 21, col: 1 };
const leaf = { function: 'decode', path: 'src/io.rs', line: 8, col: 3 };
const profile: CpuProfile = {
  manifest: 'profiles/import.json',
  workload: 'Import',
  status: 'ready',
  runs: 2,
  total_ns: 800_000_000,
  samples: 100,
  unmatched_frames: 4,
  ambiguous_frames: 2,
  unattributed_ns: 80_000_000,
  hotspots: [
    {
      ...caller,
      rank: 2,
      exclusive_ns: 200_000_000,
      exclusive_percent: 25,
      inclusive_ns: 720_000_000,
      inclusive_percent: 90,
      finding_ids: [],
      rule_ids: [],
      call_paths: [],
    },
    {
      ...leaf,
      rank: 1,
      exclusive_ns: 520_000_000,
      exclusive_percent: 65,
      inclusive_ns: 520_000_000,
      inclusive_percent: 65,
      finding_ids: ['opaque-id'],
      rule_ids: ['perf.copy'],
      call_paths: [
        {
          locations: [caller, leaf],
          inclusive_ns: 520_000_000,
          truncated: true,
        },
      ],
    },
  ],
};

function openScan(cpu_profiles?: CpuProfile[], search = '?tab=cpu-profiles') {
  const scan: ScanView = {
    id: 'sample',
    target_id: 'saved-project',
    status: 'completed',
    scan_root: '.',
    cpu_profiles,
  };
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  client.setQueryData(['scans'], [scan]);
  client.setQueryData(['scans', scan.id], scan);
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/scans/sample' + search]}>
        <Routes>
          <Route path="/scans/:id" element={<ScanDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

it('leaves the summary intact for scans without CPU profiles', () => {
  openScan();
  expect(screen.queryByRole('button', { name: 'CPU profiles' })).toBeNull();
  expect(screen.getByText('Scan ID')).toBeVisible();
});

it('shows a fallback for an unfamiliar status without exposing metrics', () => {
  openScan([{ ...profile, status: 'incomplete' }]);
  expect(screen.getByText(/CPU measurements unavailable/)).toHaveTextContent(
    'incomplete',
  );
  expect(screen.queryByText('Total CPU')).toBeNull();
  expect(screen.queryByRole('table')).toBeNull();
});

it('ranks by exclusive CPU and separates inclusive CPU, call paths and rules', async () => {
  const user = userEvent.setup();
  openScan([{ ...profile, omitted_hotspots: 3 }], '');
  await user.click(screen.getByRole('button', { name: 'CPU profiles' }));
  expect(screen.getByRole('heading', { name: 'Import' })).toBeVisible();
  expect(screen.getByText('80 ms')).toBeVisible();
  expect(screen.getByText('3 additional hotspots omitted')).toBeVisible();
  const table = within(screen.getByRole('table', { name: 'CPU hotspots' }));
  expect(
    table.getByRole('columnheader', { name: 'Exclusive CPU' }),
  ).toHaveAttribute('aria-sort', 'descending');
  const [, first, second] = table.getAllByRole('row');
  expect(first).toHaveTextContent('decode');
  expect(first).toHaveTextContent('src/io.rs:8:3');
  const [, , exclusive, inclusive] = within(second).getAllByRole('cell');
  expect(exclusive).toHaveTextContent(/200 ms.*25%/);
  expect(inclusive).toHaveTextContent(/720 ms.*90%/);
  expect(table.getByRole('link', { name: 'perf.copy' })).toHaveAttribute(
    'href',
    '/rules/perf.copy',
  );
  expect(table.queryByText('opaque-id')).toBeNull();
  await user.click(table.getByText('Top call paths'));
  expect(
    table.getByText('load (src/app.rs:21:1) → decode (src/io.rs:8:3)'),
  ).toBeVisible();
  expect(table.getByText('520 ms inclusive').parentElement).toHaveTextContent(
    'Truncated',
  );
});

it.each([
  [400_008_000, -0.002, '-0.002%', 'cpu-decrease'],
  [500_000_000, -20, '-20%', 'cpu-decrease'],
  [320_000_000, 25, '+25%', 'cpu-increase'],
  [400_000_000, 0, '0%', ''],
] as const)(
  'shows measured change from %i ns per run with uncertainty',
  (before_ns, change_percent, label, color) => {
    openScan([
      {
        ...profile,
        comparison: {
          before_ns,
          after_ns: 400_000_000,
          before_runs: 2,
          after_runs: 2,
          change_percent,
          uncertainty: 'Too few runs for an interval.',
        },
      },
    ]);
    expect(screen.getByText('Mean CPU per run')).toBeVisible();
    if (before_ns === 400_008_000) {
      expect(screen.getByText('Before 400.008 ms (2 runs)')).toBeVisible();
    }
    expect(screen.getByText('After 400 ms (2 runs)')).toBeVisible();
    expect(screen.getByText(label).className).toBe(color);
    expect(screen.getByText('Too few runs for an interval.')).toBeVisible();
  },
);

it('withholds stale measurements while preserving valid profiles and comparison issues', () => {
  openScan([
    { ...profile, status: 'stale', issue: 'Source changed.' },
    {
      ...profile,
      manifest: 'test.json',
      workload: undefined,
      hotspots: [],
      issue: 'Workloads differ.',
    },
  ]);
  expect(screen.getByText(/Source changed/)).toHaveTextContent('stale');
  expect(screen.queryByRole('table')).toBeNull();
  expect(screen.getByRole('heading', { name: 'test.json' })).toBeVisible();
  expect(screen.getByText('Workloads differ.')).toBeVisible();
  expect(screen.getByText('800 ms')).toBeVisible();
  expect(screen.getByText(/No CPU hotspots/)).toBeVisible();
});

it('opens the exact finding in the saved scan, including a cross-file call', () => {
  openScan([
    {
      ...profile,
      hotspots: [
        {
          ...profile.hotspots[1],
          sites: [
            {
              index: 3,
              finding_id: 'opaque-id',
              rule_id: 'perf.copy',
              path: 'src/driver.rs',
              line: 48,
              col: 5,
            },
          ],
        },
      ],
    },
  ]);
  const link = screen.getByRole('link', {
    name: /perf.copy.*src\/driver.rs:48:5/,
  });
  expect(link).toHaveAttribute(
    'href',
    '/targets/saved-project/scans/sample/findings/3',
  );
  expect(screen.queryByText('opaque-id')).toBeNull();
});
