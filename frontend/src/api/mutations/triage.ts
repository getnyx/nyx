import {
  useMutation,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query';
import { apiPost, apiDelete } from '../client';

export type BulkTriageBody = {
  target_id?: string;
  scan_id?: string;
  fingerprints: string[];
} & ({ state: string; note?: string } | { state?: never; note: string });

export interface UpdateFindingTriageBody {
  state: string;
  note?: string;
}

export interface AddSuppressionBody {
  target_id?: string;
  by: string;
  value: string;
  note?: string;
}

function refreshTriage(qc: QueryClient) {
  return qc.invalidateQueries({
    predicate: ({ queryKey: [resource, , section] }) =>
      resource === 'findings' ||
      resource === 'triage' ||
      resource === 'overview' ||
      (resource === 'scans' && section === 'findings'),
  });
}

export function useBulkTriage() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BulkTriageBody) => apiPost<void>('/triage', body),
    onSuccess: () => refreshTriage(qc),
  });
}

export function useUpdateFindingTriage() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      index,
      ...body
    }: UpdateFindingTriageBody & { index: number | string }) =>
      apiPost<void>(`/findings/${index}/triage`, body),
    onSuccess: () => refreshTriage(qc),
  });
}

export function useAddSuppression() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AddSuppressionBody) =>
      apiPost<void>('/triage/suppress', body),
    onSuccess: () => refreshTriage(qc),
  });
}

export function useDeleteSuppression() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => apiDelete<void>(`/triage/suppress?id=${id}`),
    onSuccess: () => refreshTriage(qc),
  });
}

export function useTriageExport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiPost<{ exported: number; suppression_rules: number }>(
        '/triage/export',
      ),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ['triage', 'sync-status'] }),
  });
}

export function useTriageImport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiPost<{
        imported: number;
        total_in_file: number;
        suppression_rules: number;
      }>('/triage/import'),
    onSuccess: () => refreshTriage(qc),
  });
}
