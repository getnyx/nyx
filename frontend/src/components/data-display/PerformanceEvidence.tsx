import type { FindingView } from '../../api/types';
import { sourcePath, type SourceLocation } from '../../utils/sourceLocation';
import { performanceLocations } from '../../utils/performanceLocations';
import { amount, cpuTime } from '../../utils/cpuTime';
import './PerformanceEvidence.css';

export function PerformanceEvidence({
  finding,
  onOpenLocation,
}: {
  finding: FindingView;
  onOpenLocation: (location: SourceLocation) => void;
}) {
  const work = finding.evidence?.performance;
  const measured = finding.cpu_measurements ?? [];
  function source(site: SourceLocation, name: string) {
    return (
      <button
        type="button"
        className="finding-location-link"
        onClick={() => onOpenLocation(site)}
      >
        {name} · {sourcePath(site.path, finding.scan_root)}:{site.line}:
        {site.col}
      </button>
    );
  }
  return (
    <>
      {work && (
        <section
          className="finding-record performance-evidence"
          aria-label="Source evidence"
        >
          <div className="finding-record-heading">
            <h2>Source evidence</h2>
            {finding.confidence && <span>{finding.confidence} confidence</span>}
          </div>
          <ol>
            {performanceLocations(work, finding.path).map((step, i) => (
              <li key={i}>
                <span>{step.kind}</span>
                {source(step, step.name)}
              </li>
            ))}
          </ol>
          {(work.work_bound || work.iteration_bound || work.conditional) && (
            <p>
              {work.conditional && <span>Conditional</span>}
              {work.work_bound ? (
                <span>
                  Up to <code>{work.work_bound}</code> {work.work_unit}
                </span>
              ) : (
                work.iteration_bound && (
                  <span>
                    Up to <code>{work.iteration_bound}</code> iterations
                  </span>
                )
              )}
            </p>
          )}
        </section>
      )}
      {measured.length > 0 && (
        <section
          className="finding-record performance-evidence"
          aria-label="Sampled CPU by function"
        >
          <div className="finding-record-heading">
            <h2>Sampled CPU by function</h2>
          </div>
          {measured.map((m) => (
            <div
              key={JSON.stringify([m.manifest, m.rank])}
              className="performance-measurement"
            >
              <strong title={m.manifest}>
                {m.workload} · #{m.rank}
              </strong>
              {source(m, m.function)}
              <p>
                <span>
                  Exclusive {cpuTime(m.exclusive_ns)} (
                  {amount.format(m.exclusive_percent)}%)
                </span>
                <span>
                  Inclusive {cpuTime(m.inclusive_ns)} (
                  {amount.format(m.inclusive_percent)}%)
                </span>
              </p>
            </div>
          ))}
        </section>
      )}
    </>
  );
}
