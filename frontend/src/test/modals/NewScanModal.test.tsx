import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { NewScanModal } from '@/modals/NewScanModal';

const mockMutateAsync = vi.hoisted(() => vi.fn());
const mockNavigate = vi.hoisted(() => vi.fn());
const mockToastSuccess = vi.hoisted(() => vi.fn());
const mockToastError = vi.hoisted(() => vi.fn());

vi.mock('@/api/queries/health', () => ({
  useHealth: () => ({ data: { scan_root: '/test/project' } }),
}));

vi.mock('@/api/queries/config', () => ({
  useConfig: () => ({
    data: {
      scanner: { mode: 'ast' },
      advisory: {
        performance: false,
        database: true,
        infrastructure: false,
        apis: false,
      },
    },
  }),
}));

vi.mock('@/api/mutations/scans', () => ({
  useStartScan: () => ({
    mutateAsync: mockMutateAsync,
    isPending: false,
  }),
}));

vi.mock('react-router-dom', () => ({
  useNavigate: () => mockNavigate,
}));

vi.mock('@/contexts/ToastContext', () => ({
  useToast: () => ({ success: mockToastSuccess, error: mockToastError }),
}));

function choose(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function click(name: string) {
  fireEvent.click(screen.getByRole('button', { name }));
}

describe('NewScanModal', () => {
  beforeEach(() => {
    mockMutateAsync.mockReset();
    mockMutateAsync.mockResolvedValue({ job_id: 'scan-1' });
    mockNavigate.mockReset();
    mockToastSuccess.mockReset();
    mockToastError.mockReset();
  });

  it('renders when open is true', () => {
    render(<NewScanModal open={true} onClose={vi.fn()} />);
    expect(screen.getByText('Start new scan')).toBeInTheDocument();
  });

  it('shows saved defaults and leaves advisory and verification settings unset', async () => {
    render(<NewScanModal open={true} onClose={vi.fn()} />);
    expect(screen.getByLabelText('Performance checks')).toHaveDisplayValue(
      'Saved default (Off)',
    );
    expect(screen.getByLabelText('Database')).toHaveDisplayValue(
      'Saved default (On)',
    );
    expect(screen.getByLabelText('Infrastructure')).toHaveDisplayValue(
      'Saved default (Off)',
    );
    expect(screen.getByLabelText('APIs')).toHaveDisplayValue(
      'Saved default (Off)',
    );
    expect(screen.getByRole('button', { name: 'Reset' })).toBeDisabled();
    expect(screen.queryByText('Process Hardening')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
    const payload = mockMutateAsync.mock.calls[0][0];
    expect(payload).toStrictEqual({
      engine_profile: 'balanced',
      verify_backend: 'auto',
    });
  });

  it('overrides an AST-only default with full analysis for one scan', async () => {
    render(<NewScanModal open onClose={vi.fn()} />);
    expect(screen.getByLabelText('Analysis Mode')).toHaveDisplayValue(
      'Saved default (AST only)',
    );
    choose('Analysis Mode', 'full');
    click('Enable all');
    click('Start scan');
    await waitFor(() => expect(mockNavigate).toHaveBeenCalledWith('/scans'));
    expect(mockMutateAsync.mock.calls[0][0]).toMatchObject({
      mode: 'full',
      all_domains: true,
    });
    expect(screen.getByLabelText('Analysis Mode')).toHaveValue('');
  });

  it('submits explicit on and off values for one scan and clears them on success', async () => {
    render(<NewScanModal open onClose={vi.fn()} />);
    choose('Database', 'false');
    choose('Infrastructure', 'true');
    choose('APIs', 'true');
    click('Start scan');
    await waitFor(() => expect(mockNavigate).toHaveBeenCalledWith('/scans'));
    expect(mockMutateAsync.mock.calls[0][0]).toStrictEqual({
      engine_profile: 'balanced',
      verify_backend: 'auto',
      database: false,
      infrastructure: true,
      apis: true,
    });
    for (const label of ['Database', 'Infrastructure', 'APIs']) {
      expect(screen.getByLabelText(label)).toHaveValue('');
    }
  });

  it.each([
    ['full', { all_domains: true }],
    ['off', { all_domains: true, performance: 'off' }],
    ['auto', { all_domains: true, performance: 'auto' }],
    ['', { database: true, infrastructure: true, apis: true }],
  ] as const)(
    'enables all domains and honors performance choice "%s"',
    async (mode, expected) => {
      render(<NewScanModal open onClose={vi.fn()} />);
      click('Enable all');
      expect(screen.getByLabelText('Performance checks')).toHaveDisplayValue(
        'Full review',
      );
      for (const label of ['Database', 'Infrastructure', 'APIs']) {
        expect(screen.getByLabelText(label)).toHaveDisplayValue('On');
      }
      if (mode !== 'full') choose('Performance checks', mode);
      click('Start scan');
      await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
      expect(mockMutateAsync.mock.calls[0][0]).toStrictEqual({
        engine_profile: 'balanced',
        verify_backend: 'auto',
        ...expected,
      });
    },
  );

  it('restores inheritance for an individual domain after enabling all', async () => {
    render(<NewScanModal open onClose={vi.fn()} />);
    click('Enable all');
    choose('APIs', '');
    click('Start scan');
    await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
    expect(mockMutateAsync.mock.calls[0][0]).toStrictEqual({
      engine_profile: 'balanced',
      verify_backend: 'auto',
      database: true,
      infrastructure: true,
      performance: 'full',
    });
  });

  it('resets only advisory choices', async () => {
    render(<NewScanModal open onClose={vi.fn()} />);
    choose('Engine Profile', 'deep');
    click('Enable all');
    click('Reset');
    click('Start scan');
    await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
    expect(mockMutateAsync.mock.calls[0][0]).toStrictEqual({
      engine_profile: 'deep',
      verify_backend: 'auto',
    });
  });

  it('retains overrides after a failed start and drops them on cancel', async () => {
    mockMutateAsync.mockRejectedValueOnce(new Error('Busy'));
    const onClose = vi.fn();
    const { rerender } = render(<NewScanModal open onClose={onClose} />);
    click('Enable all');
    click('Start scan');
    await waitFor(() => expect(mockToastError).toHaveBeenCalled());
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByLabelText('APIs')).toHaveDisplayValue('On');
    click('Cancel');
    expect(onClose).toHaveBeenCalledOnce();
    rerender(<NewScanModal open={false} onClose={onClose} />);
    rerender(<NewScanModal open onClose={onClose} />);
    for (const label of [
      'Performance checks',
      'Database',
      'Infrastructure',
      'APIs',
    ]) {
      expect(screen.getByLabelText(label)).toHaveValue('');
    }
  });

  it.each(['auto', 'full', 'off'])(
    'applies the %s performance override only to this scan',
    async (performance) => {
      render(<NewScanModal open={true} onClose={vi.fn()} />);
      const select = screen.getByLabelText('Performance checks');
      fireEvent.change(select, { target: { value: performance } });
      fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
      await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
      expect(mockMutateAsync.mock.calls[0][0]).toMatchObject({ performance });
      await waitFor(() => expect(select).toHaveValue(''));
    },
  );

  it('calls mutateAsync with verify: false when checkbox is checked', async () => {
    render(<NewScanModal open={true} onClose={vi.fn()} />);
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
    const payload = mockMutateAsync.mock.calls[0][0];
    expect(payload).toEqual({ engine_profile: 'balanced', verify: false });
  });

  it('allows selecting the unsafe process verification backend', async () => {
    render(<NewScanModal open={true} onClose={vi.fn()} />);
    const backend = screen.getByLabelText('Verification Backend');
    fireEvent.change(backend, { target: { value: 'process' } });
    expect(screen.getByText('Process Hardening')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(mockMutateAsync).toHaveBeenCalledOnce());
    const payload = mockMutateAsync.mock.calls[0][0];
    expect(payload).toMatchObject({
      verify_backend: 'process',
      harden_profile: 'standard',
    });
  });

  it('hides process hardening when leaving the process backend', () => {
    render(<NewScanModal open={true} onClose={vi.fn()} />);
    const backend = screen.getByLabelText('Verification Backend');
    fireEvent.change(backend, { target: { value: 'process' } });
    expect(screen.getByText('Process Hardening')).toBeInTheDocument();

    fireEvent.change(backend, { target: { value: 'docker' } });
    expect(screen.queryByText('Process Hardening')).not.toBeInTheDocument();
  });
});
