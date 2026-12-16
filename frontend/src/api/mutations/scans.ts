import { useMutation, useQueryClient } from '@tanstack/react-query';
import { apiPost, apiDelete } from '../client';
import type { AdvisorySettings } from '../types';

export type ScanMode = 'full' | 'ast' | 'cfg' | 'taint';
export type EngineProfile = 'fast' | 'balanced' | 'deep';
export type VerifyBackend = 'auto' | 'docker' | 'process' | 'firecracker';
export type HardenProfile = 'standard' | 'strict';

export interface StartScanBody extends Partial<AdvisorySettings> {
  scan_root?: string;
  mode?: ScanMode;
  /** Enable all advisory domains and full performance review before overrides. */
  all_domains?: boolean;
  engine_profile?: EngineProfile;
  /**
   * Override dynamic verification for this scan.
   * true - force on.
   * false - force off.
   * absent - use server config default.
   */
  verify?: boolean;
  /** Also verify Confidence < Medium findings. Default false. */
  verify_all_confidence?: boolean;
  /** Sandbox backend for dynamic verification. */
  verify_backend?: VerifyBackend;
  /** Process-backend hardening profile. */
  harden_profile?: HardenProfile;
}

export function useStartScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body?: StartScanBody) =>
      apiPost<{ job_id: string }>('/scans', body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scans'] });
    },
  });
}

export function useDeleteScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiDelete<void>(`/scans/${encodeURIComponent(id)}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scans'] });
      qc.invalidateQueries({ queryKey: ['overview'] });
      qc.invalidateQueries({ queryKey: ['findings'] });
      qc.invalidateQueries({ queryKey: ['explorer'] });
      qc.invalidateQueries({ queryKey: ['triage'] });
      qc.invalidateQueries({ queryKey: ['rules'] });
    },
  });
}
