import type { RelatedFindingView } from './findings';
import type { PerformanceMode } from './scans';

export interface AdvisorySettings {
  performance: PerformanceMode;
  database: boolean;
  infrastructure: boolean;
  apis: boolean;
}

export interface RuleListItem {
  advisory_domain?: string;
  required_setting?: string;
  performance_tier?: 'auto' | 'full';
  id: string;
  title: string;
  language: string;
  kind: string;
  cap: string;
  matchers: string[];
  enabled: boolean;
  is_custom: boolean;
  is_gated: boolean;
  is_class: boolean;
  case_sensitive: boolean;
  finding_count: number;
  suppression_rate: number;
}

export interface RuleDetailView extends RuleListItem {
  example_findings: RelatedFindingView[];
}

// Config types
export interface RuleView {
  lang: string;
  matchers: string[];
  kind: string;
  cap: string;
}

export interface TerminatorView {
  lang: string;
  name: string;
}

export interface LabelEntryView {
  lang: string;
  matchers: string[];
  cap: string;
  case_sensitive: boolean;
  is_builtin: boolean;
}

export interface ProfileView {
  name: string;
  is_builtin: boolean;
  settings: Record<string, unknown>;
}
