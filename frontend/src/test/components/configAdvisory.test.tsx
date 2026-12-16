import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet, apiPut } from '@/api/client';
import { ThemeProvider } from '@/contexts/ThemeContext';
import { ToastProvider } from '@/contexts/ToastContext';
import { ConfigPage } from '@/pages/ConfigPage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn(), apiPut: vi.fn() }));

beforeEach(() => vi.resetAllMocks());

function open(advisory: Record<string, unknown> = {}) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity } },
  });
  const data = {
    advisory,
    raw: { path: 'nyx.local', exists: true, content: '# initial' },
  };
  vi.mocked(apiGet).mockImplementation(async (path) => {
    if (path === '/config') return { advisory: data.advisory };
    if (path === '/config/raw') return data.raw;
    return [];
  });
  render(
    <QueryClientProvider client={client}>
      <ThemeProvider>
        <ToastProvider>
          <ConfigPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
  return { client, data, user: userEvent.setup() };
}

it('saves only edited defaults and refreshes config, rules and the raw editor', async () => {
  const { client, data, user } = open({ performance: false, database: true });
  client.setQueryData(['rules'], []);
  await user.click(
    await screen.findByRole('button', { name: 'Raw nyx.local' }),
  );
  expect(await screen.findByRole('textbox')).toHaveValue('# initial');
  await user.click(screen.getByRole('button', { name: 'Overview' }));

  const mode = screen.getByRole('combobox', { name: 'Performance checks' });
  const save = screen.getByRole('button', { name: 'Save defaults' });
  expect(mode).toHaveDisplayValue('Off');
  expect(save).toBeDisabled();
  await user.click(screen.getByLabelText('APIs'));
  await user.click(screen.getByLabelText('APIs'));
  expect(save).toBeDisabled();
  await user.selectOptions(mode, 'full');
  await user.click(screen.getByLabelText('Database'));
  await user.click(screen.getByLabelText('Infrastructure'));
  vi.mocked(apiPut).mockImplementation(async () => {
    data.advisory = {
      performance: true,
      database: false,
      infrastructure: true,
    };
    data.raw = { ...data.raw, content: '[advisory]\nperformance = true' };
  });
  await user.click(save);
  expect(apiPut).toHaveBeenCalledWith('/config/advisory', {
    performance: 'full',
    database: false,
    infrastructure: true,
  });
  await waitFor(() => expect(mode).toBeEnabled());
  expect(mode).toHaveDisplayValue('Full review');
  expect(screen.getByLabelText('Database')).not.toBeChecked();
  expect(screen.getByLabelText('Infrastructure')).toBeChecked();
  expect(save).toBeDisabled();
  expect(client.getQueryState(['rules'])?.isInvalidated).toBe(true);
  await user.click(screen.getByRole('button', { name: 'Raw nyx.local' }));
  await waitFor(() =>
    expect(screen.getByRole('textbox')).toHaveValue(data.raw.content),
  );
  expect(screen.queryByText('Unsaved changes')).not.toBeInTheDocument();
});

it('keeps edits available for retry if saving fails', async () => {
  const { user } = open();
  const mode = await screen.findByRole('combobox', {
    name: 'Performance checks',
  });
  expect(mode).toHaveDisplayValue('Automatic');
  await user.selectOptions(mode, 'off');
  await user.click(screen.getByLabelText('APIs'));
  vi.mocked(apiPut).mockRejectedValueOnce(new Error('Read-only file'));
  const save = screen.getByRole('button', { name: 'Save defaults' });
  await user.click(save);
  expect(await screen.findByRole('alert')).toHaveTextContent('Read-only file');
  expect(save).toBeEnabled();
  expect(mode).toHaveDisplayValue('Off');
  expect(screen.getByLabelText('APIs')).toBeChecked();
  expect(apiPut).toHaveBeenCalledWith('/config/advisory', {
    performance: 'off',
    apis: true,
  });
});

it('preserves a raw draft across refreshes and reloads defaults after a raw save', async () => {
  const { user, data, client } = open({ performance: 'full' });
  await user.click(
    await screen.findByRole('button', { name: 'Raw nyx.local' }),
  );
  const raw = await screen.findByRole('textbox');
  await user.type(raw, ' edit');
  data.raw = { ...data.raw, content: '# refreshed' };
  await client.invalidateQueries({ queryKey: ['config', 'raw'] });
  expect(raw).toHaveValue('# initial edit');
  await user.click(screen.getByRole('button', { name: 'Discard' }));
  expect(raw).toHaveValue('# refreshed');
  const content = '[advisory]\nperformance = "auto"';
  await user.clear(raw);
  await user.paste(content);
  vi.mocked(apiPut).mockImplementation(async () => {
    data.raw = { ...data.raw, content };
    data.advisory = { performance: 'auto' };
  });
  await user.click(screen.getByRole('button', { name: 'Save' }));
  expect(await screen.findByText('Saved')).toBeVisible();
  expect(apiPut).toHaveBeenCalledWith('/config/raw', { content });
  await user.click(screen.getByRole('button', { name: 'Overview' }));
  expect(
    screen.getByRole('combobox', { name: 'Performance checks' }),
  ).toHaveDisplayValue('Automatic');
});
