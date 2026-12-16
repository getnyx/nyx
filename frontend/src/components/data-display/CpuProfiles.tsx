import { Link } from 'react-router-dom';
import type { CpuHotspot, CpuLocation, CpuProfile } from '../../api/types';
import './CpuProfiles.css';

import { findingPath } from '../../api/queries/findings';
import { FindingLink } from '../ui/FindingLink';
import { amount, cpuTime } from '../../utils/cpuTime';
import type { FindingScope } from '../../api/types';

type Scope = { scope?: FindingScope };

const change = new Intl.NumberFormat(undefined, {
  maximumSignificantDigits: 3,
  signDisplay: 'exceptZero',
});

function location({
  path,
  line,
  col,
}: Pick<CpuLocation, 'path' | 'line' | 'col'>) {
  return col ? `${path}:${line}:${col}` : `${path}:${line}`;
}

function HotspotSource({ hotspot, scope }: Scope & { hotspot: CpuHotspot }) {
  return (
    <td className="cpu-source">
      <strong>
        <code>{hotspot.function}</code>
      </strong>
      <code>{location(hotspot)}</code>
      {scope?.target_id && scope.scan_id && hotspot.sites?.length ? (
        <div className="cpu-rules">
          {hotspot.sites.map((site) => (
            <FindingLink key={site.index} to={findingPath(site.index, scope)}>
              <code>{site.rule_id}</code> · {location(site)}
            </FindingLink>
          ))}
        </div>
      ) : (
        hotspot.rule_ids.length > 0 && (
          <div className="cpu-rules">
            Matched rules
            {hotspot.rule_ids.map((rule) => (
              <Link key={rule} to={`/rules/${encodeURIComponent(rule)}`}>
                <code>{rule}</code>
              </Link>
            ))}
          </div>
        )
      )}
      {hotspot.call_paths.length > 0 && (
        <details>
          <summary>Top call paths</summary>
          <ul>
            {hotspot.call_paths.map((path, i) => (
              <li key={i}>
                <strong>{cpuTime(path.inclusive_ns)} inclusive</strong>
                {path.truncated && ' · Truncated'}
                <code>
                  {path.locations
                    .map((loc) => `${loc.function} (${location(loc)})`)
                    .join(' → ')}
                </code>
              </li>
            ))}
          </ul>
        </details>
      )}
    </td>
  );
}

function CpuShare({
  label,
  ns,
  percent,
}: {
  label: 'Exclusive' | 'Inclusive';
  ns: number;
  percent: number;
}) {
  return (
    <td className="cpu-share">
      <span className="cpu-label" aria-hidden="true">
        {label} CPU
      </span>
      <strong>{cpuTime(ns)}</strong>
      <span>{amount.format(percent)}%</span>
      {label === 'Exclusive' && (
        <div className="progress-bar" aria-hidden="true">
          <div className="progress-bar-fill" style={{ width: `${percent}%` }} />
        </div>
      )}
    </td>
  );
}

function Hotspots({ hotspots, scope }: Scope & { hotspots: CpuHotspot[] }) {
  if (!hotspots.length) return <p>No CPU hotspots mapped to source.</p>;
  return (
    <table className="cpu-hotspots" aria-label="CPU hotspots">
      <thead>
        <tr>
          <th>Rank</th>
          <th>Function</th>
          <th aria-sort="descending">
            Exclusive CPU <span aria-hidden="true">↓</span>
          </th>
          <th>Inclusive CPU</th>
        </tr>
      </thead>
      <tbody>
        {[...hotspots]
          .sort((a, b) => a.rank - b.rank)
          .map((hotspot) => (
            <tr key={hotspot.rank}>
              <td>{hotspot.rank}</td>
              <HotspotSource hotspot={hotspot} scope={scope} />
              <CpuShare
                label="Exclusive"
                ns={hotspot.exclusive_ns}
                percent={hotspot.exclusive_percent}
              />
              <CpuShare
                label="Inclusive"
                ns={hotspot.inclusive_ns}
                percent={hotspot.inclusive_percent}
              />
            </tr>
          ))}
      </tbody>
    </table>
  );
}

function timePerRun(ns: number, runs: number) {
  return `${cpuTime(ns)} (${runs} ${runs === 1 ? 'run' : 'runs'})`;
}

function Measurements({ profile, scope }: Scope & { profile: CpuProfile }) {
  const { comparison } = profile;
  const metrics = [
    ['Total CPU', cpuTime(profile.total_ns)],
    ['Samples', profile.samples.toLocaleString()],
    ['Unattributed CPU', cpuTime(profile.unattributed_ns)],
    ['Unmatched frames', profile.unmatched_frames.toLocaleString()],
    ['Ambiguous frames', profile.ambiguous_frames.toLocaleString()],
  ];
  if (profile.runs && profile.runs > 1)
    metrics.push(['Runs', profile.runs.toLocaleString()]);
  return (
    <>
      <dl className="cpu-metrics">
        {metrics.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {comparison && (
        <div className="cpu-comparison">
          <strong>Mean CPU per run</strong>
          <span>
            Before {timePerRun(comparison.before_ns, comparison.before_runs)}
          </span>
          <span>
            After {timePerRun(comparison.after_ns, comparison.after_runs)}
          </span>
          <strong
            className={
              comparison.change_percent < 0
                ? 'cpu-decrease'
                : comparison.change_percent > 0
                  ? 'cpu-increase'
                  : undefined
            }
          >
            {change.format(comparison.change_percent)}%
          </strong>
          <span>{comparison.uncertainty}</span>
        </div>
      )}
      <Hotspots hotspots={profile.hotspots} scope={scope} />
      {!!profile.omitted_hotspots && (
        <p>
          {profile.omitted_hotspots.toLocaleString()} additional{' '}
          {profile.omitted_hotspots === 1 ? 'hotspot' : 'hotspots'} omitted
        </p>
      )}
    </>
  );
}

export function CpuProfiles({
  profiles,
  scope,
}: Scope & { profiles: CpuProfile[] }) {
  return (
    <div className="scan-detail-page page-shell cpu-profiles">
      {profiles.map((profile) => (
        <section className="card cpu-profile" key={profile.manifest}>
          <h2>{profile.workload || profile.manifest}</h2>
          {profile.workload && <code>{profile.manifest}</code>}
          {profile.status !== 'ready' ? (
            <p className="cpu-issue">
              <strong>{profile.status.replace(/_/g, ' ') || 'Unknown'}</strong>
              {' · '}
              {profile.issue || 'CPU measurements unavailable.'}
            </p>
          ) : (
            <>
              {profile.issue && <p className="cpu-issue">{profile.issue}</p>}
              <Measurements profile={profile} scope={scope} />
            </>
          )}
        </section>
      ))}
    </div>
  );
}
