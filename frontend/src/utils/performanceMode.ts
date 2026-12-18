import type { PerformanceMode } from '../api/types';

export const advisoryLabels = {
  database: 'Database',
  infrastructure: 'Infrastructure',
  apis: 'APIs',
} as const;

export const advisoryDomains = Object.keys(
  advisoryLabels,
) as (keyof typeof advisoryLabels)[];

export const performanceLabels: Record<PerformanceMode, string> = {
  auto: 'Automatic',
  full: 'Full review',
  off: 'Off',
};

export function configuredPerformanceMode(value: unknown): PerformanceMode {
  if (value === true || value === 'full') return 'full';
  if (value === false || value === 'off') return 'off';
  return 'auto';
}
