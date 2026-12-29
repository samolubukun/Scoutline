import { useEffect, useState } from 'react';
import {
  Crosshair,
  Database,
  LayoutDashboard,
  Network,
  Plus,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { api, optionalApi } from '../api/client';
import {
  Alert,
  Button,
  Card,
  EmptyState,
  KpiTile,
  PageHeader,
  RiskMeter,
  ScanStateBadge,
  SeverityMeter,
  TimeAgo,
} from '../components/Primitives';
import type {
  CatalogCheck,
  DashboardResponse,
  SignaturesCatalogResponse,
  VulnDBSource,
  WorkersResponse,
} from '../types';
import { duration, fmtDate, isZeroTime, plural } from '../lib/format';

interface Readiness {
  dbSynced: number;
  dbTotal: number;
  dbRecords: number;
  scannersTotal: number;
  scannersOnline: number;
  checksCount: number;
  sigsCount: number;
  recogCount: number;
}

export function DashboardPage() {
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [readiness, setReadiness] = useState<Readiness | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let alive = true;
    Promise.all([
      api<DashboardResponse>('GET', '/api/v1/overview'),
      optionalApi<VulnDBSource[]>('/api/v1/feeds'),
      optionalApi<WorkersResponse>('/api/v1/sensors'),
      optionalApi<CatalogCheck[]>('/api/v1/detections/checks'),
      optionalApi<SignaturesCatalogResponse>('/api/v1/detections/signatures'),
    ])
      .then(([dash, vdb, fl, ck, sig]) => {
        if (!alive) return;
        setData(dash);
        const sources = vdb.data || [];
        const synced = sources.filter((s) => !isZeroTime(s.synced) && !s.error).length;
        const records = sources.reduce((acc, s) => acc + (Number(s.records) || 0), 0);
        const scanners = fl.data?.scanners || [];
        const online = scanners.filter((s) => s.state !== 'offline').length;
        setReadiness({
          dbSynced: synced,
          dbTotal: sources.length,
          dbRecords: records,
          scannersTotal: scanners.length,
          scannersOnline: online,
          checksCount: (ck.data || []).length,
          sigsCount: sig.data?.rules?.length || 0,
          recogCount: sig.data?.recog_used || 0,
        });
      })
      .catch((e) => {
        if (alive) setError(e instanceof Error ? e.message : 'Failed to load dashboard.');
      });
    return () => {
      alive = false;
    };
  }, []);

  if (error) {
    return (
      <div className="stack">
        <PageHeader title="Overview" desc="Exposure posture, readiness, and trend telemetry across monitored assets." />
        <Alert tone="danger"><p>{error}</p></Alert>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="stack">
        <PageHeader title="Overview" desc="Exposure posture, readiness, and trend telemetry across monitored assets." />
        <Card><EmptyState icon={<LayoutDashboard size={18} />} title="Loading overview…" /></Card>
      </div>
    );
  }

  const c = data.counts || {};
  const openTotal = c.open || 0;
  const exploitable = (c.kev || 0) + (c.likely || 0);
  const sevSeries = [
    { key: 'critical', label: 'Critical', count: c.critical || 0, color: 'var(--sev-critical)' },
    { key: 'high', label: 'High', count: c.high || 0, color: 'var(--sev-high)' },
    { key: 'medium', label: 'Medium', count: c.medium || 0, color: 'var(--sev-medium)' },
    { key: 'low', label: 'Low', count: c.low || 0, color: 'var(--sev-low)' },
    { key: 'info', label: 'Info', count: c.info || 0, color: 'var(--sev-info)' },
  ];
  const snaps = (data.snapshots || []).slice(-20);
  const isEmpty = (c.scans || 0) === 0 && (c.hosts || 0) === 0 && openTotal === 0;

  return (
    <div className="stack">
      <PageHeader
        title="Overview"
        desc="Exposure posture, readiness, and trend telemetry across monitored assets."
        actions={
          <div className="row">
            <Button variant="secondary" href="#/exposures">Triage exposures</Button>
            <Button variant="primary" href="#/assessments/new"><Plus className="icon" />New assessment</Button>
          </div>
        }
      />

      {isEmpty ? (
        <Alert tone="info">
          <div className="row" style={{ justifyContent: 'space-between', width: '100%' }}>
            <span>Ready to start — define your network Boundaries and launch an assessment to populate metrics and trends.</span>
            <div className="row">
              <Button variant="secondary" size="sm" href="#/boundaries"><Crosshair className="icon icon--sm" />Define boundaries</Button>
              <Button variant="primary" size="sm" href="#/assessments/new"><Plus className="icon icon--sm" />New assessment</Button>
            </div>
          </div>
        </Alert>
      ) : null}

      {/* Row 1: Environment & Exposure KPIs */}
      <div className="grid-kpi">
        <KpiTile
          label="Tracked assets"
          value={c.hosts || 0}
          meta={`${c.open || 0} active exposures`}
          icon={<Server size={14} />}
          accentBar
        />
        <KpiTile
          label="Exposed services"
          value={c.ports || 0}
          meta="open ports identified"
          icon={<Radar size={14} />}
        />
        <KpiTile
          label="Priority risk"
          value={exploitable}
          meta={`${c.kev || 0} KEV · ${c.likely || 0} EPSS ≥ 10%`}
          icon={<Zap size={14} />}
          tone={c.kev ? 'critical' : exploitable ? 'warning' : undefined}
        />
        <KpiTile
          label="Assessments run"
          value={c.scans || 0}
          meta={c.active ? `${c.active} active now` : 'idle'}
          icon={<ShieldCheck size={14} />}
        />
      </div>

      {/* Row 2: Visual Charts — Severity Donut + Posture Area Trend */}
      <div className="grid-2" style={{ alignItems: 'stretch' }}>
        <Card title="Severity distribution" sub="Share of currently open findings across severity levels.">
          <SeverityDonut total={openTotal} series={sevSeries} />
        </Card>

        <Card
          title="Posture trend"
          sub={snaps.length ? `Historical snapshots (${plural(snaps.length, 'point', 'points')})` : 'Automatically plotted after each completed scan.'}
        >
          {snaps.length >= 2 ? (
            <TrendAreaChart
              points={snaps.map((s) => ({
                label: fmtDate(s.at),
                open: s.open,
                critical: s.critical,
                high: s.high,
                medium: s.medium,
                low: s.low,
              }))}
            />
          ) : (
            <div
              style={{
                height: 164,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                borderRadius: 'var(--r-md)',
                background: 'var(--sunken)',
                gap: 6,
                padding: 16,
                textAlign: 'center',
              }}
            >
              <span style={{ fontSize: 'var(--fs-sm)', fontWeight: 600, color: 'var(--text-2)' }}>
                {snaps.length === 1 ? 'Baseline snapshot recorded' : 'No snapshots yet'}
              </span>
              <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)', maxWidth: '34ch' }}>
                {snaps.length === 1
                  ? 'Run one more scan to visualize how open findings and KEV exposure move over time.'
                  : 'Every completed scan captures a posture snapshot here automatically.'}
              </span>
            </div>
          )}
        </Card>
      </div>

      {/* Row 3: Live Engine Readiness Strip */}
      {readiness ? (
        <div className="grid-kpi" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
          <a href="#/health" className="card" style={{ padding: 16, textDecoration: 'none', color: 'inherit', display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="row" style={{ gap: 8, color: 'var(--text-2)', fontSize: 'var(--fs-sm)', fontWeight: 500 }}>
              <Database size={15} style={{ color: 'var(--accent)' }} />
              <span>Advisory feeds</span>
            </div>
            <div className="num" style={{ fontSize: 22, fontWeight: 600 }}>
              {readiness.dbTotal > 0 ? `${readiness.dbSynced} / ${readiness.dbTotal} synced` : 'Not configured'}
            </div>
            <div className="text-subtle" style={{ fontSize: 'var(--fs-xs)' }}>
              {readiness.dbRecords.toLocaleString()} local advisory records
            </div>
          </a>

          <a href="#/sensors" className="card" style={{ padding: 16, textDecoration: 'none', color: 'inherit', display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="row" style={{ gap: 8, color: 'var(--text-2)', fontSize: 'var(--fs-sm)', fontWeight: 500 }}>
              <Network size={15} style={{ color: 'var(--accent)' }} />
              <span>Sensor fleet</span>
            </div>
            <div className="num" style={{ fontSize: 22, fontWeight: 600 }}>
              {readiness.scannersTotal > 0 ? `${readiness.scannersOnline} / ${readiness.scannersTotal} online` : 'Primary node'}
            </div>
            <div className="text-subtle" style={{ fontSize: 'var(--fs-xs)' }}>
              {readiness.scannersTotal > 0 ? 'Distributed zone coverage active' : 'Enroll remote sensors to scale'}
            </div>
          </a>

          <a href="#/detections" className="card" style={{ padding: 16, textDecoration: 'none', color: 'inherit', display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="row" style={{ gap: 8, color: 'var(--text-2)', fontSize: 'var(--fs-sm)', fontWeight: 500 }}>
              <ShieldCheck size={15} style={{ color: 'var(--accent)' }} />
              <span>Detection coverage</span>
            </div>
            <div className="num" style={{ fontSize: 22, fontWeight: 600 }}>
              {readiness.checksCount} checks
            </div>
            <div className="text-subtle" style={{ fontSize: 'var(--fs-xs)' }}>
              {readiness.sigsCount} YAML rules · {readiness.recogCount.toLocaleString()} Recog signatures
            </div>
          </a>
        </div>
      ) : null}

      {/* Row 4: MITRE ATT&CK Tactic Exposure */}
      {data.attack && data.attack.tactics && data.attack.tactics.length > 0 ? (
        <Card
          title="MITRE ATT&CK coverage"
          sub={`${data.attack.total_mapped} mapped exposure(s) across ${data.attack.techniques.length} Enterprise technique(s).`}
          actions={
            <div className="row">
              <a className="btn btn--ghost btn--sm" href="/api/v1/exports/exposures?format=navigator&state=open">Navigator</a>
              <a className="btn btn--ghost btn--sm" href="/api/v1/exports/exposures?format=stix&state=open">STIX 2.1</a>
            </div>
          }
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            {data.attack.tactics.map((t) => (
              <a
                key={t.tactic}
                href="#/exposures"
                className="card"
                style={{
                  padding: '10px 14px',
                  minWidth: 150,
                  flex: '1 1 150px',
                  textDecoration: 'none',
                  color: 'inherit',
                  borderLeft: `3px solid ${t.max_risk >= 80 ? 'var(--sev-critical)' : t.max_risk >= 50 ? 'var(--sev-high)' : 'var(--accent)'}`,
                }}
              >
                <div style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)', fontWeight: 500 }}>{t.tactic}</div>
                <div className="row" style={{ justifyContent: 'space-between', marginTop: 4 }}>
                  <span className="num" style={{ fontSize: 18, fontWeight: 600 }}>{t.count}</span>
                  <span className="mono" style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{t.techniques} tech</span>
                </div>
              </a>
            ))}
          </div>
        </Card>
      ) : null}

      {/* Row 5: Top Hosts & Top Weaknesses */}
      <div className="grid-2" style={{ alignItems: 'start' }}>
        <Card title="Highest-risk assets" sub="Assets ordered by peak composite risk score." flush>
          {(data.top_hosts || []).length ? (
            <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th className="num">Active</th>
                    <th className="num">KEV</th>
                    <th className="num">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_hosts.map((h) => (
                    <tr key={h.ip}>
                      <td data-no-label="true">
                        <a href={`#/assets/${encodeURIComponent(h.ip)}`} style={{ fontWeight: 600 }}>
                          {h.host && h.host !== h.ip ? h.host : h.ip}
                        </a>
                        {h.host && h.host !== h.ip ? <span className="cell-note mono">{h.ip}</span> : null}
                      </td>
                      <td data-label="Open" className="num">{h.open_findings}</td>
                      <td data-label="KEV" className="num">
                        {h.kev ? <span className="badge badge--danger">{h.kev}</span> : <span className="text-subtle">0</span>}
                      </td>
                      <td data-label="Risk" className="num"><RiskMeter score={h.max_risk} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<Server size={18} />} title="No assets ranked" text="Run an assessment to surface high-risk assets." />
          )}
        </Card>

        <Card title="Prevalent exposures" sub="Recurring CVEs and checks grouped by affected assets." flush>
          {(data.top_findings || []).length ? (
            <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Exposure</th>
                    <th>Severity</th>
                    <th className="num">Assets</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_findings.map((f) => (
                    <tr key={f.key}>
                      <td data-no-label="true">
                        <div className="cell-title">{f.title || f.key}</div>
                        <div className="cell-sub">
                          {f.cve ? <a href={`#/cve/${encodeURIComponent(f.cve)}`} className="chip" style={{ textDecoration: 'none' }}>{f.cve}</a> : null}
                          {f.kev ? <span className="badge badge--danger">KEV</span> : null}
                        </div>
                      </td>
                      <td data-label="Severity"><SeverityMeter severity={f.severity} /></td>
                      <td data-label="Hosts" className="num">{f.hosts}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<ShieldAlert size={18} />} title="No weaknesses recorded" text="Common findings across hosts will rank here." />
          )}
        </Card>
      </div>

      {/* Row 5: Recent Assessments */}
      <Card
        title="Recent assessments"
        sub="Latest five executions."
        actions={<Button variant="ghost" size="sm" href="#/assessments">All assessments →</Button>}
        flush
      >
        {(data.recent_scans || []).length ? (
          <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
            <table className="table table--stack">
              <thead>
                <tr>
                  <th>Started</th>
                  <th>Targets</th>
                  <th>Status</th>
                  <th className="num">Assets</th>
                  <th className="num">Exposures</th>
                  <th className="num">Duration</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_scans.map((sc) => (
                  <tr key={sc.id}>
                    <td data-no-label="true">
                      <a href={`#/assessments/${encodeURIComponent(sc.id)}`}><TimeAgo value={sc.created} /></a>
                      <span className="cell-note">by {sc.by || '—'}</span>
                    </td>
                    <td data-label="Targets" className="cell-mono">{(sc.request?.targets || []).join(', ')}</td>
                    <td data-label="Status"><ScanStateBadge status={sc.status} /></td>
                    <td data-label="Assets" className="num">{sc.hosts ?? 0}</td>
                    <td data-label="Exposures" className="num">{sc.findings ?? 0}</td>
                    <td data-label="Duration" className="num nowrap text-muted">{duration(sc.started, sc.finished)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState icon={<Radar size={18} />} title="No assessments yet" text="Launch your first assessment to start tracking execution history." />
        )}
      </Card>
    </div>
  );
}

function SeverityDonut({
  total,
  series,
}: {
  total: number;
  series: Array<{ key: string; label: string; count: number; color: string }>;
}) {
  const r = 56;
  const cx = 74;
  const cy = 74;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 24, flexWrap: 'wrap' }}>
      <svg viewBox="0 0 148 148" style={{ width: 148, height: 148, flexShrink: 0 }} role="img" aria-label={`Severity donut: ${total} open findings`}>
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="var(--sunken)" strokeWidth="18" />
        {total > 0
          ? series.map((s) => {
              if (s.count <= 0) return null;
              const seg = (s.count / total) * circ;
              const dashOffset = -offset;
              offset += seg;
              return (
                <circle
                  key={s.key}
                  cx={cx}
                  cy={cy}
                  r={r}
                  fill="none"
                  stroke={s.color}
                  strokeWidth="18"
                  strokeDasharray={`${seg} ${circ - seg}`}
                  strokeDashoffset={dashOffset}
                  transform={`rotate(-90 ${cx} ${cy})`}
                >
                  <title>{`${s.label}: ${s.count}`}</title>
                </circle>
              );
            })
          : null}
        <text x={cx} y={cy - 4} textAnchor="middle" fill="var(--text)" style={{ fontSize: 24, fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>
          {total.toLocaleString()}
        </text>
        <text x={cx} y={cy + 14} textAnchor="middle" fill="var(--text-3)" style={{ fontSize: 11, fontWeight: 500 }}>
          open
        </text>
      </svg>

      <div className="stack-sm" style={{ flex: 1, minWidth: 160 }}>
        {series.map((s) => {
          const pct = total > 0 ? Math.round((s.count / total) * 100) : 0;
          return (
            <div key={s.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 'var(--fs-sm)' }}>
              <span className="row" style={{ gap: 8 }}>
                <i style={{ width: 9, height: 9, borderRadius: 2, background: s.color, display: 'inline-block' }} />
                <span style={{ color: 'var(--text-2)' }}>{s.label}</span>
              </span>
              <span className="num" style={{ fontWeight: 600 }}>
                {s.count.toLocaleString()} <span className="text-subtle" style={{ fontWeight: 400, marginLeft: 4 }}>({pct}%)</span>
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function TrendAreaChart({
  points,
}: {
  points: Array<{ label: string; open: number; critical: number; high: number; medium: number; low: number }>;
}) {
  const w = 440;
  const h = 160;
  const padX = 16;
  const padY = 16;
  const maxVal = Math.max(
    1,
    ...points.map((p) => Math.max(p.open, p.critical, p.high, p.medium, p.low)),
  );
  const stepX = points.length > 1 ? (w - padX * 2) / (points.length - 1) : 0;

  const xAt = (i: number) => padX + i * stepX;
  const yAt = (v: number) => h - padY - (v / maxVal) * (h - padY * 2);
  const lineFor = (getter: (p: (typeof points)[number]) => number) =>
    points.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(getter(p)).toFixed(1)}`).join(' ');

  const openLine = lineFor((p) => p.open);
  const openArea = `${openLine} L${xAt(points.length - 1).toFixed(1)},${h - padY} L${xAt(0).toFixed(1)},${h - padY} Z`;

  const lines = [
    { key: 'critical', label: 'Critical', color: 'var(--sev-critical)', d: lineFor((p) => p.critical), val: (p: (typeof points)[number]) => p.critical },
    { key: 'high', label: 'High', color: 'var(--sev-high)', d: lineFor((p) => p.high), val: (p: (typeof points)[number]) => p.high },
    { key: 'medium', label: 'Medium', color: 'var(--sev-medium)', d: lineFor((p) => p.medium), val: (p: (typeof points)[number]) => p.medium },
    { key: 'low', label: 'Low', color: 'var(--sev-low)', d: lineFor((p) => p.low), val: (p: (typeof points)[number]) => p.low },
  ];

  return (
    <div>
      <svg viewBox={`0 0 ${w} ${h}`} style={{ width: '100%', height: 'auto', display: 'block' }} role="img" aria-label="Posture trend chart by severity">
        <defs>
          <linearGradient id="dash-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.14" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.01" />
          </linearGradient>
        </defs>
        <line x1={padX} y1={h - padY} x2={w - padX} y2={h - padY} stroke="var(--line)" strokeWidth="1" />
        <line x1={padX} y1={h / 2} x2={w - padX} y2={h / 2} stroke="var(--line-subtle)" strokeWidth="1" strokeDasharray="3 4" />
        <line x1={padX} y1={padY} x2={w - padX} y2={padY} stroke="var(--line-subtle)" strokeWidth="1" strokeDasharray="3 4" />
        <path d={openArea} fill="url(#dash-area)" />
        <path d={openLine} fill="none" stroke="var(--text-3)" strokeWidth="1.5" strokeDasharray="4 3" strokeLinejoin="round" />
        {lines.map((l) => (
          <path key={l.key} d={l.d} fill="none" stroke={l.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
        ))}
        {points.map((p, i) => (
          <circle key={i} cx={xAt(i)} cy={yAt(p.open)} r="3" fill="var(--accent)">
            <title>{`${p.label}: ${p.open} total (${p.critical} crit, ${p.high} high, ${p.medium} med, ${p.low} low)`}</title>
          </circle>
        ))}
      </svg>
      <div className="row" style={{ marginTop: 6, fontSize: 'var(--fs-xs)', color: 'var(--text-3)', flexWrap: 'wrap', gap: 12 }}>
        <span className="row" style={{ gap: 5 }}>
          <i style={{ width: 10, height: 0, borderTop: '2px dashed var(--text-3)', display: 'inline-block' }} />
          Total
        </span>
        {lines.map((l) => (
          <span key={l.key} className="row" style={{ gap: 5 }}>
            <i style={{ width: 10, height: 2, background: l.color, display: 'inline-block' }} />
            {l.label}
          </span>
        ))}
      </div>
    </div>
  );
}
