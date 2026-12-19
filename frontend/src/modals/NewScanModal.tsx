import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Modal } from '../components/ui/Modal';
import { useHealth } from '../api/queries/health';
import { useConfig } from '../api/queries/config';
import type { AdvisorySettings, PerformanceMode } from '../api/types';
import {
  advisoryDomains,
  advisoryLabels,
  configuredPerformanceMode,
  performanceLabels,
} from '../utils/performanceMode';
import { useToast } from '../contexts/ToastContext';
import { ApiError } from '../api/client';
import {
  useStartScan,
  type ScanMode,
  type EngineProfile,
  type VerifyBackend,
  type HardenProfile,
  type StartScanBody,
} from '../api/mutations/scans';

interface NewScanModalProps {
  open: boolean;
  onClose: () => void;
}

const MODE_LABELS: Record<ScanMode, string> = {
  full: 'Full',
  ast: 'AST only',
  cfg: 'CFG + taint',
  taint: 'Taint only',
};

const MODE_HINTS: Record<ScanMode, string> = {
  full: 'AST + CFG + taint',
  ast: 'AST only. Skips checks that require control flow.',
  cfg: 'CFG structural + taint',
  taint: 'Taint flows only',
};

const PROFILE_HINTS: Record<EngineProfile, string> = {
  fast: 'Basic taint analysis.',
  balanced: 'Adds abstract interpretation and context-sensitive inlining.',
  deep: 'Adds cross-file symbolic execution and backward taint analysis. About 2 to 3× slower.',
};

const BACKEND_HINTS: Record<VerifyBackend, string> = {
  auto: 'Use Docker when it fits, otherwise fall back to process.',
  docker: 'Require Docker-backed harness execution.',
  process: 'Unsafe local process backend for quick test runs.',
  firecracker: 'Use the Firecracker backend when available.',
};

const HARDEN_HINTS: Record<HardenProfile, string> = {
  standard: 'Baseline process limits.',
  strict: 'Stricter process confinement when supported.',
};

function advisoryRequest(checks: Partial<AdvisorySettings>): StartScanBody {
  // Inheriting any one field must leave it out of the request.
  if (checks.performance && advisoryDomains.every((domain) => checks[domain])) {
    return checks.performance === 'full'
      ? { all_domains: true }
      : { all_domains: true, performance: checks.performance };
  }
  return checks;
}

function AdvisoryChecks({
  defaults,
  checks,
  onChange,
}: {
  defaults?: Record<string, unknown>;
  checks: Partial<AdvisorySettings>;
  onChange: (value: Partial<AdvisorySettings>) => void;
}) {
  function update<K extends keyof AdvisorySettings>(
    key: K,
    value?: AdvisorySettings[K],
  ) {
    const next = { ...checks };
    if (value === undefined) delete next[key];
    else next[key] = value;
    onChange(next);
  }

  return (
    <section
      className="scan-advisories"
      aria-labelledby="scan-advisories-title"
    >
      <div className="scan-advisories-header">
        <h4 id="scan-advisories-title">Advisory checks</h4>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() =>
            onChange({
              database: true,
              infrastructure: true,
              apis: true,
              performance: 'full',
            })
          }
        >
          Enable all
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={!Object.keys(checks).length}
          onClick={() => onChange({})}
        >
          Reset
        </button>
      </div>
      <div className="scan-modal-grid">
        <div className="form-group">
          <label htmlFor="new-scan-performance">Performance checks</label>
          <select
            id="new-scan-performance"
            value={checks.performance ?? ''}
            onChange={(e) =>
              update(
                'performance',
                (e.target.value as PerformanceMode | '') || undefined,
              )
            }
          >
            <option value="">
              Saved default
              {defaults &&
                ` (${performanceLabels[configuredPerformanceMode(defaults.performance)]})`}
            </option>
            {Object.entries(performanceLabels).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
        {advisoryDomains.map((domain) => (
          <div key={domain} className="form-group">
            <label htmlFor={`new-scan-${domain}`}>
              {advisoryLabels[domain]}
            </label>
            <select
              id={`new-scan-${domain}`}
              value={String(checks[domain] ?? '')}
              onChange={(e) =>
                update(
                  domain,
                  e.target.value === '' ? undefined : e.target.value === 'true',
                )
              }
            >
              <option value="">
                Saved default
                {defaults && (defaults[domain] ? ' (On)' : ' (Off)')}
              </option>
              <option value="true">On</option>
              <option value="false">Off</option>
            </select>
          </div>
        ))}
      </div>
    </section>
  );
}

export function NewScanModal({ open, onClose }: NewScanModalProps) {
  const { data: health } = useHealth();
  const { data: config } = useConfig(open);
  const startScan = useStartScan();
  const navigate = useNavigate();
  const toast = useToast();
  const defaultRoot = health?.scan_root || '';
  const [scanRoot, setScanRoot] = useState('');
  const [mode, setMode] = useState<ScanMode | ''>('');
  const savedMode = config?.scanner?.mode as ScanMode | undefined;
  const activeMode = mode || savedMode;
  const [engineProfile, setEngineProfile] = useState<EngineProfile>('balanced');
  const [checks, setChecks] = useState<Partial<AdvisorySettings>>({});
  const [noVerify, setNoVerify] = useState(false);
  const [verifyBackend, setVerifyBackend] = useState<VerifyBackend>('auto');
  const [hardenProfile, setHardenProfile] = useState<HardenProfile>('standard');
  const showProcessHardening = !noVerify && verifyBackend === 'process';
  const close = () => {
    setChecks({});
    setMode('');
    onClose();
  };

  const handleStart = async () => {
    const root = scanRoot.trim();
    const body: StartScanBody = {
      engine_profile: engineProfile,
      ...advisoryRequest(checks),
    };
    if (root && root !== defaultRoot) body.scan_root = root;
    if (mode) body.mode = mode;
    if (noVerify) {
      body.verify = false;
    } else {
      body.verify_backend = verifyBackend;
      if (verifyBackend === 'process') {
        body.harden_profile = hardenProfile;
      }
    }
    try {
      await startScan.mutateAsync(body);
      toast.success('Scan started', 'Started');
      close();
      navigate('/scans');
    } catch (e) {
      const msg =
        e instanceof ApiError && e.status === 409
          ? 'A scan is already running'
          : e instanceof Error
            ? e.message
            : 'Failed to start scan';
      toast.error(msg, 'Could not start scan');
    }
  };

  if (!open) return null;

  return (
    <Modal open={open} onClose={close} className="scan-modal-overlay">
      <div
        className="scan-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="new-scan-title"
      >
        <h3 id="new-scan-title">Start new scan</h3>
        <div className="scan-modal-form">
          <div className="form-group">
            <label htmlFor="new-scan-root">Scan Root</label>
            <input
              id="new-scan-root"
              className="mono"
              type="text"
              value={scanRoot || defaultRoot}
              onChange={(e) => setScanRoot(e.target.value)}
              placeholder="/path/to/project"
            />
          </div>
          <div className="scan-modal-grid">
            <div className="form-group">
              <label htmlFor="new-scan-mode">Analysis Mode</label>
              <select
                id="new-scan-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as ScanMode | '')}
              >
                <option value="">
                  Saved default{savedMode && ` (${MODE_LABELS[savedMode]})`}
                </option>
                {Object.entries(MODE_LABELS).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
              <span className="form-hint">
                {activeMode && MODE_HINTS[activeMode]}
              </span>
            </div>
            <div className="form-group">
              <label htmlFor="new-scan-engine">Engine Profile</label>
              <select
                id="new-scan-engine"
                value={engineProfile}
                onChange={(e) =>
                  setEngineProfile(e.target.value as EngineProfile)
                }
              >
                <option value="fast">Fast</option>
                <option value="balanced">Balanced (default)</option>
                <option value="deep">Deep</option>
              </select>
              <span className="form-hint">{PROFILE_HINTS[engineProfile]}</span>
            </div>
          </div>
          <AdvisoryChecks
            defaults={config?.advisory}
            checks={checks}
            onChange={setChecks}
          />
          <div className="form-group">
            <div className="toggle-inline">
              <input
                type="checkbox"
                id="new-scan-no-verify"
                checked={noVerify}
                onChange={(e) => setNoVerify(e.target.checked)}
              />
              <label htmlFor="new-scan-no-verify">
                Skip dynamic verification for this scan
              </label>
            </div>
            <span className="form-hint">
              Nyx verifies Medium and High confidence findings by default.
            </span>
          </div>
          <div className="form-group">
            <label htmlFor="new-scan-backend">Verification Backend</label>
            <select
              id="new-scan-backend"
              value={verifyBackend}
              disabled={noVerify}
              onChange={(e) =>
                setVerifyBackend(e.target.value as VerifyBackend)
              }
            >
              <option value="auto">Auto</option>
              <option value="docker">Docker</option>
              <option value="process">Process (unsafe)</option>
              <option value="firecracker">Firecracker</option>
            </select>
            <span className="form-hint">{BACKEND_HINTS[verifyBackend]}</span>
          </div>
          {showProcessHardening && (
            <div className="form-group">
              <label htmlFor="new-scan-hardening">Process Hardening</label>
              <select
                id="new-scan-hardening"
                value={hardenProfile}
                onChange={(e) =>
                  setHardenProfile(e.target.value as HardenProfile)
                }
              >
                <option value="standard">Standard</option>
                <option value="strict">Strict</option>
              </select>
              <span className="form-hint">{HARDEN_HINTS[hardenProfile]}</span>
            </div>
          )}
        </div>
        <div className="scan-modal-actions">
          <button className="btn btn-sm" onClick={close}>
            Cancel
          </button>
          <button
            className="btn btn-primary btn-sm"
            onClick={handleStart}
            disabled={startScan.isPending}
          >
            {startScan.isPending ? 'Starting...' : 'Start scan'}
          </button>
        </div>
      </div>
    </Modal>
  );
}
