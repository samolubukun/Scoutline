import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Ban, CheckCircle2, Clock, Server, ShieldAlert } from 'lucide-react';
import { api, optionalApi } from '../api/client';
import {
  Alert,
  Button,
  Card,
  Chip,
  ConfidenceText,
  EmptyState,
  KpiTile,
  KvList,
  PageHeader,
  RiskMeter,
  ScanStateBadge,
  SeverityMeter,
} from '../components/Primitives';
import { ScanProgressBar } from './ScansPage';
import type { AssessmentDiff, ScanDetailResponse, WorkersResponse } from '../types';
import { ACTIVE_SCAN_STATUSES, duration, fmtDate, hostPort, pct, plural } from '../lib/format';

export function ScanDetailPage({
  scanId,
  onToast,
}: {
  scanId: string;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [data, setData] = useState<ScanDetailResponse | null>(null);
  const [fleet, setFleet] = useState<WorkersResponse | null>(null);
  const [diff, setDiff] = useState<AssessmentDiff | null>(null);
  const [tab, setTab] = useState<'results' | 'changes'>('results');
  const [error, setError] = useState('');
  const [stopping, setStopping] = useState(false);

  const load = useCallback(async () => {
    try {
      const [detail, fl, df] = await Promise.all([
        api<ScanDetailResponse>('GET', `/api/v1/assessments/${encodeURIComponent(scanId)}`),
        optionalApi<WorkersResponse>('/api/v1/sensors'),
        optionalApi<AssessmentDiff>(`/api/v1/assessments/${encodeURIComponent(scanId)}/diff`),
      ]);
      setData(detail);
      setFleet(fl.data || null);
      setDiff(df.data || null);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load scan details.');
    }
  }, [scanId]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!data?.scan || !ACTIVE_SCAN_STATUSES.has(data.scan.status)) return;
    const t = window.setTimeout(load, 2000);
    return () => window.clearTimeout(t);
  }, [data, load]);

  if (error) {
    return (
      <div className="stack">
        <PageHeader title="Assessment details" actions={<Button variant="secondary" href="#/assessments">All assessments</Button>} />
        <Alert tone="danger"><p>{error}</p></Alert>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="stack">
        <PageHeader title="Assessment details" actions={<Button variant="secondary" href="#/assessments">All assessments</Button>} />
        <Card><EmptyState icon={<Clock size={18} />} title="Loading assessment…" /></Card>
      </div>
    );
  }

  const sc = data.scan;
  const res = data.result;
  const req = sc.request || { targets: [] };
  const names = new Map((fleet?.scanners || []).map((x) => [x.id, x.name]));
  const workerName = (id?: string) => (!id || id === 'local' ? 'Primary node' : names.get(id) || 'Removed sensor');
  const warnings = res?.warnings?.length ? res.warnings : sc.error ? [sc.error] : [];
  const findings = res?.findings || [];
  const services = res?.services || [];
  const parts = sc.parts || [];
  const showParts =
    parts.length > 1 ||
    parts.some((p) => p.worker && p.worker !== 'local') ||
    parts.some((p) => (p.workers || []).some((w) => w !== 'local'));

  const handleStop = async () => {
    setStopping(true);
    try {
      await api('POST', `/api/v1/assessments/${encodeURIComponent(sc.id)}/stop`, {});
      await load();
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Could not stop scan.');
    } finally {
      setStopping(false);
    }
  };

  return (
    <div className="stack">
      <PageHeader
        title={`Assessment ${fmtDate(sc.created)}`}
        desc={<span className="mono">{sc.id}</span>}
        actions={
          <div className="row">
            {res ? (
              <>
                <a className="btn btn--secondary btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=pdf`}>PDF</a>
                <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=csv`}>CSV</a>
                <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=html`}>HTML</a>
                <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=md`}>MD</a>
                <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=txt`}>TXT</a>
                <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=stix`}>STIX</a>
                <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assessments/${encodeURIComponent(sc.id)}?format=navigator`}>NAV</a>
              </>
            ) : null}
            <Button variant="secondary" href="#/assessments">All assessments</Button>
            {sc.status === 'queued' || sc.status === 'running' ? (
              <Button variant="danger" disabled={stopping} onClick={handleStop}>
                <Ban className="icon" />
                Halt run
              </Button>
            ) : null}
          </div>
        }
      />

      {warnings.map((w, i) => (
        <Alert key={i} tone={sc.status === 'failed' ? 'danger' : 'warning'}>
          <p>{w}</p>
        </Alert>
      ))}

      <div className="grid-kpi">
        <KpiTile
          label="Hosts found"
          value={sc.hosts ?? 0}
          meta={plural(sc.open_ports ?? 0, 'open port', 'open ports')}
          icon={<Server size={14} />}
          accentBar
        />
        <KpiTile
          label="Findings"
          value={sc.findings ?? 0}
          meta={res?.cve_checked ? 'CVE lookups succeeded' : 'CVE lookups off or incomplete'}
          icon={<ShieldAlert size={14} />}
        />
        <KpiTile
          label="Known exploited"
          value={sc.kev ?? 0}
          meta="listed in CISA KEV"
          icon={<AlertTriangle size={14} />}
          tone="critical"
        />
        <KpiTile
          label="Duration"
          value={duration(sc.started, sc.finished)}
          meta={sc.status}
          icon={<Clock size={14} />}
        />
      </div>

      <div className="grid-2">
        <Card title="Execution summary">
          <KvList
            rows={[
              ['Status', <div><ScanStateBadge status={sc.status} /><ScanProgressBar scan={sc} /></div>],
              ['Initiated by', sc.by || '—'],
              ['Started', fmtDate(sc.started)],
              ['Completed', fmtDate(sc.finished)],
              ['Duration', duration(sc.started, sc.finished)],
              res ? ['Advisory matching', res.cve_checked ? 'Complete' : 'Partial or disabled'] : null,
            ]}
          />
        </Card>

        <Card title="Parameters">
          <KvList
            rows={[
              ['Targets', <span className="mono">{(req.targets || []).join(', ') || '—'}</span>],
              ['Ports', !req.ports || req.ports === 'top' ? 'Standard ports' : <span className="mono">{req.ports}</span>],
              ['Exclusions', <span className="mono">{(req.skip || []).join(', ') || '—'}</span>],
              ['Segment', req.network || '—'],
              ['Low-impact', req.gentle ? 'Yes' : 'No'],
              ['Banner-only', req.passive ? 'Yes' : 'No'],
              ['Credentials', (req.credentials || []).length ? req.credentials!.join(', ') : 'None'],
              req.scanner ? ['Sensor', workerName(req.scanner)] : null,
            ]}
          />
        </Card>
      </div>

      {data.narrative && data.narrative.length > 0 ? (
        <Card title="Executive brief" sub="Deterministic summary derived from assessment findings and ATT&CK mapping.">
          <div className="stack" style={{ gap: 8 }}>
            {data.narrative.map((p, i) => (
              <p key={i} style={{ margin: 0, fontSize: 'var(--fs-sm)', color: 'var(--text-2)', lineHeight: 1.6 }}>{p}</p>
            ))}
          </div>
        </Card>
      ) : null}

      {showParts ? (
        <Card title="Work slices" sub="Distribution of target ranges across enrolled sensors." flush>
          <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
            <table className="table table--stack">
              <thead>
                <tr>
                  <th>Part</th>
                  <th>Targets</th>
                  <th>Worker</th>
                  <th>Status</th>
                  <th>Duration</th>
                </tr>
              </thead>
              <tbody>
                {parts.map((p) => (
                  <tr key={p.id}>
                    <td data-label="Part" className="cell-mono">{p.id}</td>
                    <td data-label="Targets" className="cell-mono">{(p.targets || []).join(', ')}</td>
                    <td data-label="Worker">
                      {p.worker
                        ? workerName(p.worker)
                        : `Waiting for ${(p.workers || []).map(workerName).join(' or ')}`}
                    </td>
                    <td data-label="Status">
                      <ScanStateBadge status={p.status} />
                      {p.error ? <span className="cell-note" data-tone="danger">{p.error}</span> : null}
                    </td>
                    <td data-label="Duration" className="nowrap text-muted">{duration(p.started, p.finished)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {res ? (
        <div className="tabs" role="tablist">
          <button type="button" role="tab" className="tab" aria-selected={tab === 'results'} onClick={() => setTab('results')}>
            Results
          </button>
          <button type="button" role="tab" className="tab" aria-selected={tab === 'changes'} onClick={() => setTab('changes')}>
            Changes (drift){diff && diff.has_drift ? ` · ${diff.new_exposures.length + diff.new_ports.length + diff.new_assets.length}` : ''}
          </button>
        </div>
      ) : null}

      {tab === 'changes' && res ? (
        diff ? (
          <div className="stack">
            <div className="grid-kpi">
              <KpiTile label="New assets" value={diff.new_assets.length} meta={`-${diff.removed_assets.length} removed`} accentBar />
              <KpiTile label="New open ports" value={diff.new_ports.length} meta={`-${diff.removed_ports.length} closed`} tone={diff.new_ports.length > 0 ? 'warning' : undefined} />
              <KpiTile label="New exposures" value={diff.new_exposures.length} meta="since baseline" tone={diff.new_exposures.length > 0 ? 'critical' : undefined} />
              <KpiTile label="Resolved exposures" value={diff.resolved_exposures.length} meta="no longer observed" />
            </div>

            {!diff.baseline_id ? (
              <Alert tone="info"><p>No earlier completed assessment exists yet — showing everything in this run as newly observed baseline.</p></Alert>
            ) : (
              <Alert tone={diff.has_drift ? 'warning' : 'success'}>
                <p>
                  Compared against <a href={`#/assessments/${encodeURIComponent(diff.baseline_id)}`}>{diff.baseline_id}</a> ({fmtDate(diff.baseline_at)}).
                  {diff.has_drift ? ' Changes detected in attack surface.' : ' No drift detected.'}
                </p>
              </Alert>
            )}

            {diff.anomalies && diff.anomalies.length > 0 ? (
              <div className="stack" style={{ gap: 8 }}>
                {diff.anomalies.map((a, idx) => (
                  <Alert key={`${a.kind}-${idx}`} tone={a.severity === 'critical' ? 'danger' : 'warning'}>
                    <p><strong>{a.title}:</strong> {a.detail}</p>
                  </Alert>
                ))}
              </div>
            ) : null}

            <div className="grid-2" style={{ alignItems: 'start' }}>
              <Card title="New open ports" sub={`${diff.new_ports.length} added`} flush>
                {diff.new_ports.length ? (
                  <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                    <table className="table table--stack">
                      <thead><tr><th>Asset</th><th>Port</th><th>Product</th></tr></thead>
                      <tbody>
                        {diff.new_ports.map((p) => (
                          <tr key={`${p.ip}:${p.port}/${p.protocol}`}>
                            <td data-no-label="true" className="cell-mono"><a href={`#/assets/${encodeURIComponent(p.ip)}`}>{p.host && p.host !== p.ip ? p.host : p.ip}</a></td>
                            <td data-label="Port" className="cell-mono">{p.port}/{p.protocol}</td>
                            <td data-label="Product">{[p.product, p.version].filter(Boolean).join(' ') || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <EmptyState icon={<CheckCircle2 size={18} />} title="No new ports" />
                )}
              </Card>

              <Card title="New exposures" sub={`${diff.new_exposures.length} added`} flush>
                {diff.new_exposures.length ? (
                  <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                    <table className="table table--stack">
                      <thead><tr><th>Risk</th><th>Severity</th><th>Exposure</th></tr></thead>
                      <tbody>
                        {diff.new_exposures.map((f, i) => (
                          <tr key={`${f.id}-${i}`}>
                            <td data-label="Risk"><RiskMeter score={f.risk_score} /></td>
                            <td data-label="Severity"><SeverityMeter severity={f.severity} /></td>
                            <td data-no-label="true">
                              <div className="cell-title">{f.title}</div>
                              <span className="cell-note mono">{hostPort(f)}{f.cve ? ` · ${f.cve}` : ''}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <EmptyState icon={<CheckCircle2 size={18} />} title="No new exposures" />
                )}
              </Card>
            </div>
          </div>
        ) : (
          <Card><EmptyState icon={<Clock size={18} />} title="Computing diff…" /></Card>
        )
      ) : null}

      {tab === 'results' && res ? (
        <>
          <Card title="Findings" sub={plural(findings.length, 'finding', 'findings')} flush>
            {findings.length ? (
              <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Risk</th>
                      <th>Severity</th>
                      <th>Finding</th>
                      <th>Exploited</th>
                      <th>Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f) => (
                      <tr key={f.id}>
                        <td data-label="Risk"><RiskMeter score={f.risk_score} /></td>
                        <td data-label="Severity"><SeverityMeter severity={f.severity} /></td>
                        <td data-no-label="true">
                          <a href={`#/exposures/${encodeURIComponent(f.id)}`}>{f.title || '(untitled)'}</a>
                          <div className="cell-sub">
                            <Chip kind="host">{hostPort(f)}</Chip>
                            {f.cve ? <Chip>{f.cve}</Chip> : null}
                          </div>
                        </td>
                        <td data-label="Exploited">
                          {f.kev ? (
                            <span className="badge badge--danger">Known exploited</span>
                          ) : Number(f.epss) >= 0.1 ? (
                            <span className="badge badge--warning">Likely · {pct(f.epss)}</span>
                          ) : (
                            <span className="text-subtle">—</span>
                          )}
                        </td>
                        <td data-label="Confidence" className="text-muted"><ConfidenceText confidence={f.confidence} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={<CheckCircle2 size={18} />} title="No weaknesses reported" text="This scan completed cleanly." />
            )}
          </Card>

          <Card title="Services" sub={plural(services.length, 'open port', 'open ports')} flush>
            {services.length ? (
              <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Host</th>
                      <th>Port</th>
                      <th>Software</th>
                      <th>TLS</th>
                      <th>Banner</th>
                    </tr>
                  </thead>
                  <tbody>
                    {services.map((s, idx) => (
                      <tr key={`${s.ip}-${s.port}-${idx}`}>
                        <td data-label="Host" className="cell-mono">
                          {s.host && s.host !== s.ip ? `${s.host} (${s.ip})` : s.ip || s.host}
                        </td>
                        <td data-label="Port" className="cell-mono nowrap">{s.port}/{s.protocol || 'tcp'}</td>
                        <td data-label="Software">{[s.product, s.version].filter(Boolean).join(' ') || '—'}</td>
                        <td data-label="TLS">{s.tls?.version || '—'}</td>
                        <td data-label="Banner" className="cell-mono">
                          {s.banner ? (s.banner.length > 72 ? `${s.banner.slice(0, 72)}…` : s.banner) : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={<Server size={18} />} title="No open ports found" text="Check targets and firewall rules." />
            )}
          </Card>
        </>
      ) : sc.status === 'done' ? (
        <Alert tone="info"><p>Detailed results for this scan are no longer available.</p></Alert>
      ) : null}
    </div>
  );
}
