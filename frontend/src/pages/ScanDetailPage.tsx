import { useViewSearchParams } from '../hooks/useViewSearchParams';
import { useFindingOrigin } from '../hooks/useFindingOrigin';
import { FindingLink } from '../components/ui/FindingLink';
import { Fragment, useState, useMemo } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import {
  useScan,
  useScans,
  useScanFindings,
  useScanLogs,
  useScanMetrics,
} from '../api/queries/scans';
import { findingPath } from '../api/queries/findings';
import { CpuProfiles } from '../components/data-display/CpuProfiles';
import { LoadingState } from '../components/ui/LoadingState';
import { PageBackLink } from '../components/ui/PageBackLink';
import { Pagination } from '../components/ui/Pagination';
import { ErrorState } from '../components/ui/ErrorState';
import { usePageTitle } from '../hooks/usePageTitle';
import {
  advisorySubject,
  domainName,
  measuredRegression,
} from '../utils/advisory';
import { performanceLabels } from '../utils/performanceMode';
import type {
  FindingView,
  ScanView,
  ScanLogEntry,
  ScanMetricsSnapshot,
} from '../api/types';

function truncPath(p?: string, max = 50): string {
  if (!p) return '';
  if (p.length <= max) return p;
  return '...' + p.slice(p.length - max + 3);
}

function fmtDate(iso?: string): string {
  return iso ? new Date(iso).toLocaleString() : '-';
}

function fmtNum(n?: number | null): string {
  return n != null ? n.toLocaleString() : '-';
}

function domainLink(domain: string) {
  return `?tab=findings&advisory_domain=${encodeURIComponent(domain)}`;
}

// ── Summary Tab ──────────────────────────────────────────────────────────────

function SummaryTab({ scan }: { scan: ScanView }) {
  const duration =
    scan.duration_secs != null ? scan.duration_secs.toFixed(2) + 's' : '-';
  const langs = (scan.languages || []).join(', ') || '-';
  const domains = scan.advisory_domains?.filter((d) => d !== 'performance');
  const performance = scan.performance_mode;

  const timing = scan.timing;
  const dynamicVerifyMs = timing?.dynamic_verify_ms ?? 0;
  let total = 0;
  if (timing) {
    total =
      timing.walk_ms +
      timing.pass1_ms +
      timing.call_graph_ms +
      timing.pass2_ms +
      timing.post_process_ms +
      dynamicVerifyMs;
  }
  const pct = (ms: number) => ((ms / total) * 100).toFixed(1);

  return (
    <>
      <div className="scan-stat-grid">
        <div className="scan-stat-card">
          <div className="scan-stat-label">Files Scanned</div>
          <div className="scan-stat-value">{scan.files_scanned ?? '-'}</div>
        </div>
        <div className="scan-stat-card">
          <div className="scan-stat-label">Findings</div>
          <div className="scan-stat-value">{scan.finding_count ?? '-'}</div>
        </div>
        <div className="scan-stat-card">
          <div className="scan-stat-label">Duration</div>
          <div className="scan-stat-value">{duration}</div>
        </div>
        <div className="scan-stat-card">
          <div className="scan-stat-label">Languages</div>
          <div className="scan-stat-languages">{langs}</div>
        </div>
      </div>

      <div className="scan-summary-grid">
        <div className="card scan-detail-card">
          <div className="card-header">Details</div>
          <table>
            <tbody>
              <tr>
                <td style={{ color: 'var(--text-secondary)', width: 140 }}>
                  Scan ID
                </td>
                <td
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 'var(--text-xs)',
                  }}
                >
                  {scan.id}
                </td>
              </tr>
              <tr>
                <td style={{ color: 'var(--text-secondary)' }}>Root</td>
                <td
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 'var(--text-sm)',
                  }}
                >
                  {scan.scan_root}
                </td>
              </tr>
              <tr>
                <td style={{ color: 'var(--text-secondary)' }}>Engine</td>
                <td>{scan.engine_version || '-'}</td>
              </tr>
              {domains && domains.length > 0 && (
                <tr>
                  <td>Advisory domains</td>
                  <td>
                    {domains.map((domain, i) => (
                      <Fragment key={domain}>
                        {i > 0 && ' · '}
                        <Link to={domainLink(domain)}>
                          {domainName(domain)}
                        </Link>
                      </Fragment>
                    ))}
                  </td>
                </tr>
              )}
              {performance && (
                <tr>
                  <td style={{ color: 'var(--text-secondary)' }}>
                    Performance checks
                  </td>
                  <td>
                    {performance === 'off' ? (
                      performanceLabels.off
                    ) : (
                      <Link
                        to={
                          performance === 'auto'
                            ? '?tab=performance'
                            : domainLink('performance')
                        }
                      >
                        {performanceLabels[performance]}
                      </Link>
                    )}
                  </td>
                </tr>
              )}
              <tr>
                <td style={{ color: 'var(--text-secondary)' }}>Started</td>
                <td>{fmtDate(scan.started_at)}</td>
              </tr>
              <tr>
                <td style={{ color: 'var(--text-secondary)' }}>Finished</td>
                <td>{fmtDate(scan.finished_at)}</td>
              </tr>
              {scan.error && (
                <tr>
                  <td style={{ color: 'var(--text-secondary)' }}>Error</td>
                  <td style={{ color: 'var(--sev-high)' }}>{scan.error}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {timing && total > 0 && (
          <div className="card scan-timing-card">
            <div className="card-header">Timing Breakdown</div>
            <div className="timing-bar">
              <div
                className="timing-bar-segment walk"
                style={{ width: `${pct(timing.walk_ms)}%` }}
                title={`Walk: ${timing.walk_ms}ms`}
              ></div>
              <div
                className="timing-bar-segment pass1"
                style={{ width: `${pct(timing.pass1_ms)}%` }}
                title={`Pass 1: ${timing.pass1_ms}ms`}
              ></div>
              <div
                className="timing-bar-segment callgraph"
                style={{ width: `${pct(timing.call_graph_ms)}%` }}
                title={`Call Graph: ${timing.call_graph_ms}ms`}
              ></div>
              <div
                className="timing-bar-segment pass2"
                style={{ width: `${pct(timing.pass2_ms)}%` }}
                title={`Pass 2: ${timing.pass2_ms}ms`}
              ></div>
              <div
                className="timing-bar-segment postprocess"
                style={{ width: `${pct(timing.post_process_ms)}%` }}
                title={`Post-process: ${timing.post_process_ms}ms`}
              ></div>
              {dynamicVerifyMs > 0 && (
                <div
                  className="timing-bar-segment postprocess"
                  style={{ width: `${pct(dynamicVerifyMs)}%` }}
                  title={`Dynamic verification: ${dynamicVerifyMs}ms`}
                ></div>
              )}
            </div>
            <div className="timing-legend">
              <span className="timing-legend-item">
                <span
                  className="timing-legend-dot"
                  style={{ background: 'var(--sev-low)' }}
                ></span>{' '}
                Walk {timing.walk_ms}ms
              </span>
              <span className="timing-legend-item">
                <span
                  className="timing-legend-dot"
                  style={{ background: 'var(--accent)' }}
                ></span>{' '}
                Pass 1 {timing.pass1_ms}ms
              </span>
              <span className="timing-legend-item">
                <span
                  className="timing-legend-dot"
                  style={{ background: 'var(--sev-medium)' }}
                ></span>{' '}
                Call Graph {timing.call_graph_ms}ms
              </span>
              <span className="timing-legend-item">
                <span
                  className="timing-legend-dot"
                  style={{ background: 'var(--success)' }}
                ></span>{' '}
                Pass 2 {timing.pass2_ms}ms
              </span>
              <span className="timing-legend-item">
                <span
                  className="timing-legend-dot"
                  style={{ background: 'var(--text-tertiary)' }}
                ></span>{' '}
                Post {timing.post_process_ms}ms
              </span>
              {dynamicVerifyMs > 0 && (
                <span className="timing-legend-item">
                  <span
                    className="timing-legend-dot"
                    style={{ background: 'var(--text-tertiary)' }}
                  ></span>{' '}
                  Dynamic {dynamicVerifyMs}ms
                </span>
              )}
            </div>
          </div>
        )}
      </div>
    </>
  );
}

// ── Findings Tab ─────────────────────────────────────────────────────────────

function FindingFile({ finding }: { finding: FindingView }) {
  const subject =
    finding.advisory_domain && advisorySubject(finding.labels ?? []);
  return (
    <td className="cell-path" title={finding.path}>
      {truncPath(finding.path)}
      {subject && <span className="finding-location">{subject}</span>}
    </td>
  );
}

function FindingsTab({
  scanId,
  performance,
  domain,
}: {
  scanId: string;
  performance: boolean;
  domain?: string;
}) {
  const navigate = useNavigate();
  const { path: findingOrigin } = useFindingOrigin();
  const [params, updateParams] = useViewSearchParams();
  const requestedPage = Number(params.get('page'));
  const page =
    Number.isSafeInteger(requestedPage) && requestedPage > 0
      ? requestedPage
      : 1;
  const perPage =
    [25, 50, 100].find((size) => String(size) === params.get('per_page')) ?? 50;
  const { data, isLoading, error } = useScanFindings(scanId, {
    page,
    per_page: perPage,
    category: performance ? 'Performance' : undefined,
    advisory_domain: domain,
  });

  if (isLoading) return <LoadingState message="Loading findings..." />;
  if (error) return <ErrorState message={error.message} />;
  if (!data?.findings || data.findings.length === 0) {
    return (
      <div className="empty-state">
        <h3>{performance ? 'No performance advisories' : 'No findings'}</h3>
      </div>
    );
  }

  return (
    <div className="scan-detail-page page-shell">
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{performance ? 'Status' : 'Severity'}</th>
              <th>{performance || domain ? 'Advisory' : 'Finding'}</th>
              <th>File</th>
              <th>Line</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {data.findings.map((f) => (
              <tr
                key={f.index}
                className="clickable"
                onClick={(event) => {
                  if (!(event.target as Element).closest('a'))
                    navigate(findingPath(f.index, f), {
                      state: { findingOrigin },
                    });
                }}
              >
                <td>
                  {performance ? (
                    <span className={`badge badge-triage-${f.status}`}>
                      {f.status.replace(/_/g, ' ')}
                    </span>
                  ) : (
                    <span className={`badge badge-${f.severity.toLowerCase()}`}>
                      {f.severity}
                    </span>
                  )}
                </td>
                <td className="finding-subject">
                  <FindingLink
                    to={findingPath(f.index, f)}
                    title={f.rule_id}
                    className={`finding-title${measuredRegression(f.rule_id) ? ' measured-regression' : ''}`}
                  >
                    {performance || f.advisory_domain
                      ? f.message?.trim() || f.rule_id
                      : f.rule_id}
                  </FindingLink>
                  {!performance && !domain && f.advisory_domain && (
                    <Link
                      className="finding-location finding-domain"
                      to={domainLink(f.advisory_domain)}
                    >
                      {domainName(f.advisory_domain)}
                    </Link>
                  )}
                </td>
                <FindingFile finding={f} />
                <td>
                  {f.advisory_domain && f.col ? `${f.line}:${f.col}` : f.line}
                </td>
                <td>
                  {f.confidence ? (
                    <span
                      className={`badge badge-conf-${f.confidence.toLowerCase()}`}
                    >
                      {f.confidence}
                    </span>
                  ) : (
                    '-'
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.total > 25 && (
        <Pagination
          page={page}
          perPage={perPage}
          total={data.total}
          onPageChange={(next) =>
            updateParams({ page: next === 1 ? null : String(next) })
          }
          onPerPageChange={(size) =>
            updateParams({
              page: null,
              per_page: size === 50 ? null : String(size),
            })
          }
        />
      )}
    </div>
  );
}

// ── Logs Tab ─────────────────────────────────────────────────────────────────

function LogsTab({ scanId }: { scanId: string }) {
  const [levelFilter, setLevelFilter] = useState<string | undefined>(undefined);
  const { data: logs, isLoading, error } = useScanLogs(scanId, levelFilter);

  if (isLoading) return <LoadingState message="Loading logs..." />;
  if (error) return <ErrorState message={error.message} />;

  const levels: Array<{ value: string | undefined; label: string }> = [
    { value: undefined, label: 'All' },
    { value: 'info', label: 'Info' },
    { value: 'warn', label: 'Warn' },
    { value: 'error', label: 'Error' },
  ];

  return (
    <>
      <div className="log-filters">
        {levels.map((l) => (
          <button
            key={l.label}
            className={`log-filter-btn ${levelFilter === l.value ? 'active' : ''}`}
            onClick={() => setLevelFilter(l.value)}
          >
            {l.label}
          </button>
        ))}
      </div>
      {!logs || logs.length === 0 ? (
        <div className="empty-state">
          <p>No log entries</p>
        </div>
      ) : (
        <div className="log-viewer">
          {logs.map((l: ScanLogEntry, i: number) => (
            <div key={i} className={`log-entry log-${l.level}`}>
              <span className={`log-level ${l.level}`}>{l.level}</span>
              <span className="log-time">
                {new Date(l.timestamp).toLocaleTimeString()}
              </span>
              <span className="log-message">
                {l.message}
                {l.file_path && (
                  <span style={{ color: 'var(--text-tertiary)' }}>
                    {' '}
                    {l.file_path}
                  </span>
                )}
              </span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}

// ── Metrics Tab ──────────────────────────────────────────────────────────────

function MetricsTab({ scanId, scan }: { scanId: string; scan: ScanView }) {
  const { data: fetchedMetrics } = useScanMetrics(scanId, !scan.metrics);
  const metrics: ScanMetricsSnapshot | undefined =
    scan.metrics || fetchedMetrics || undefined;

  if (!metrics) {
    return (
      <div className="empty-state">
        <p>No metrics available for this scan.</p>
      </div>
    );
  }

  const { pass2_units_reused: reused, pass2_units_analyzed: analyzed } =
    metrics;
  return (
    <div className="metric-grid">
      <div className="metric-card">
        <div className="metric-card-label">CFG nodes built for index</div>
        <div className="metric-card-value">{fmtNum(metrics.cfg_nodes)}</div>
      </div>
      <div className="metric-card">
        <div className="metric-card-label">Call Edges</div>
        <div className="metric-card-value">{fmtNum(metrics.call_edges)}</div>
      </div>
      <div className="metric-card">
        <div className="metric-card-label">Functions Analyzed</div>
        <div className="metric-card-value">
          {fmtNum(metrics.functions_analyzed)}
        </div>
      </div>
      <div className="metric-card">
        <div className="metric-card-label">Files with reused summaries</div>
        <div className="metric-card-value">
          {fmtNum(metrics.summaries_reused)}
        </div>
      </div>
      <div className="metric-card">
        <div className="metric-card-label">Unresolved Calls</div>
        <div className="metric-card-value">
          {fmtNum(metrics.unresolved_calls)}
        </div>
      </div>
      {reused != null && analyzed != null && (
        <div
          className="metric-card"
          role="img"
          aria-labelledby="pass2-groups-label pass2-groups-counts"
          title="A group can contain one file or several mutually dependent files."
        >
          <div className="metric-card-label" id="pass2-groups-label">
            Pass 2 analysis groups
          </div>
          <div className="pass2-group-bar">
            <span style={{ flexGrow: reused }} />
            <span style={{ flexGrow: analyzed }} />
          </div>
          <div className="pass2-group-counts" id="pass2-groups-counts">
            {fmtNum(reused)} reused · {fmtNum(analyzed)} analyzed
          </div>
        </div>
      )}
    </div>
  );
}

// ── Scan Detail Page ─────────────────────────────────────────────────────────

type TabId =
  'summary' | 'findings' | 'performance' | 'cpu-profiles' | 'logs' | 'metrics';

export function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data: scan, isLoading, error } = useScan(id || '');
  const { data: allScans } = useScans();
  const [params, updateParams] = useViewSearchParams();
  usePageTitle(scan ? `Scan ${scan.id.slice(0, 8)}` : 'Scan');

  const prevScanId = useMemo(() => {
    if (!scan || scan.status !== 'completed' || !allScans) return null;
    const completed = allScans
      .filter((s) => s.status === 'completed' && s.started_at)
      .sort((a, b) => (a.started_at || '').localeCompare(b.started_at || ''));
    const myIdx = completed.findIndex((s) => s.id === id);
    if (myIdx > 0) return completed[myIdx - 1].id;
    return null;
  }, [scan, allScans, id]);

  if (isLoading) return <LoadingState message="Loading scan..." />;
  if (error || !scan) {
    return (
      <ErrorState
        title="Scan not found"
        message={error?.message || 'Not found'}
      />
    );
  }

  const profiles = scan.cpu_profiles ?? [];
  const tabs: { id: TabId; label: string }[] = [
    { id: 'summary', label: 'Summary' },
    { id: 'findings', label: 'Findings' },
    ...(scan.performance_mode === 'auto'
      ? [
          {
            id: 'performance' as const,
            label: `Performance · ${fmtNum(scan.performance_count)}`,
          },
        ]
      : []),
    ...(profiles.length
      ? [{ id: 'cpu-profiles' as const, label: 'CPU profiles' }]
      : []),
    { id: 'logs', label: 'Logs' },
    { id: 'metrics', label: 'Metrics' },
  ];

  const domain = params.get('advisory_domain') || undefined;
  const requestedTab =
    tabs.find((tab) => tab.id === params.get('tab'))?.id ??
    (domain ? 'findings' : 'summary');
  const activeTab =
    requestedTab === 'findings' &&
    domain === 'performance' &&
    scan.performance_mode === 'auto'
      ? 'performance'
      : requestedTab;
  const domains = new Set(scan.advisory_domains);
  if (scan.performance_mode === 'auto') domains.delete('performance');
  if (domain) domains.add(domain);

  return (
    <>
      <div className="page-action-row">
        <PageBackLink to="/scans" label="Scans" />
        {prevScanId && (
          <Link
            className="btn btn-sm"
            to={`/scans/compare/${prevScanId}/${id}`}
          >
            Compare with previous
          </Link>
        )}
        {scan.status !== 'completed' && (
          <span className={`status-badge ${scan.status}`}>
            <span className={`status-dot ${scan.status}`} />
            {scan.status}
          </span>
        )}
      </div>

      <div className="scan-detail-tabs">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            className={`scan-detail-tab ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() =>
              updateParams({
                tab: tab.id === 'summary' ? null : tab.id,
                page: null,
                advisory_domain: null,
              })
            }
          >
            {tab.label}
          </button>
        ))}
      </div>

      <div id="scan-tab-content">
        {activeTab === 'summary' && <SummaryTab scan={scan} />}
        {activeTab === 'findings' && domains.size > 0 && (
          <div className="filter-bar">
            <select
              aria-label="Advisory domains"
              value={domain ?? ''}
              onChange={(e) =>
                updateParams({
                  tab: 'findings',
                  advisory_domain: e.target.value,
                  page: null,
                })
              }
            >
              <option value="">All findings</option>
              {Array.from(domains, (value) => (
                <option key={value} value={value}>
                  {domainName(value)}
                </option>
              ))}
            </select>
          </div>
        )}
        {(activeTab === 'findings' || activeTab === 'performance') && (
          <FindingsTab
            key={id}
            scanId={id!}
            performance={activeTab === 'performance'}
            domain={activeTab === 'findings' ? domain : undefined}
          />
        )}
        {activeTab === 'cpu-profiles' && (
          <CpuProfiles
            profiles={profiles}
            scope={{ target_id: scan.target_id, scan_id: scan.id }}
          />
        )}
        {activeTab === 'logs' && <LogsTab scanId={id!} />}
        {activeTab === 'metrics' && <MetricsTab scanId={id!} scan={scan} />}
      </div>
    </>
  );
}
