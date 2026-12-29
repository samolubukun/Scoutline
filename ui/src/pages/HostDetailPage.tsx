import React, { useCallback, useEffect, useState } from 'react';
import { Clock, Play, Plus, Server, ShieldAlert, Tag, X } from 'lucide-react';
import { api } from '../api/client';
import {
  Alert,
  Button,
  Card,
  EmptyState,
  FindingStateBadge,
  KpiTile,
  KvList,
  PageHeader,
  RiskMeter,
  ScanStateBadge,
  SeverityMeter,
  TimeAgo,
} from '../components/Primitives';
import type { HostDetailResponse } from '../types';
import { fmtDate, fmtDay, hostPort, isZeroTime, pct, plural } from '../lib/format';

export function HostDetailPage({ ip }: { ip: string }) {
  const [data, setData] = useState<HostDetailResponse | null>(null);
  const [tab, setTab] = useState<'overview' | 'findings' | 'services' | 'inventory' | 'history'>('overview');
  const [newTag, setNewTag] = useState('');
  const [scanning, setScanning] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api<HostDetailResponse>('GET', `/api/v1/assets/${encodeURIComponent(ip)}`);
      setData(res);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Host not found.');
    }
  }, [ip]);

  useEffect(() => {
    load();
  }, [load]);

  const saveTags = async (tags: string[]) => {
    try {
      const r = await api<{ tags: string[] }>('PUT', `/api/v1/assets/${encodeURIComponent(ip)}/tags`, { tags });
      setData((prev) => (prev ? { ...prev, tags: r.tags || [] } : prev));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to update tags.');
    }
  };

  const handleAddTag = async (e: React.FormEvent) => {
    e.preventDefault();
    const val = newTag.trim();
    if (!val) return;
    await saveTags([...(data?.tags || []), val]);
    setNewTag('');
  };

  const handleScanNow = async () => {
    setScanning(true);
    setNotice('');
    setError('');
    try {
      const sc = await api<{ id: string }>('POST', '/api/v1/assessments', { targets: [ip], ports: 'top' });
      setNotice(`Scan queued (${sc.id}).`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not queue scan.');
    } finally {
      setScanning(false);
    }
  };

  if (error && !data) {
    return (
      <div className="stack">
        <PageHeader title="Asset details" actions={<Button variant="secondary" href="#/assets">All assets</Button>} />
        <Alert tone="danger"><p>{error}</p></Alert>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="stack">
        <PageHeader title={ip} actions={<Button variant="secondary" href="#/assets">All assets</Button>} />
        <Card><EmptyState icon={<Server size={18} />} title="Loading asset details…" /></Card>
      </div>
    );
  }

  const services = data.services || [];
  const findings = data.findings || [];
  const history = data.history || [];
  const inv = data.inventory;
  const displayName = data.host && data.host !== data.ip ? data.host : data.ip;
  const sev = data.severity_counts || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const totalOpen = Math.max(0, data.open_findings || 0);
  const segs = [
    { key: 'critical', label: 'Critical', val: sev.critical || 0, color: 'var(--sev-critical)' },
    { key: 'high', label: 'High', val: sev.high || 0, color: 'var(--sev-high)' },
    { key: 'medium', label: 'Medium', val: sev.medium || 0, color: 'var(--sev-medium)' },
    { key: 'low', label: 'Low', val: sev.low || 0, color: 'var(--sev-low)' },
    { key: 'info', label: 'Info', val: sev.info || 0, color: 'var(--sev-info)' },
  ];

  return (
    <div className="stack">
      <PageHeader
        title={displayName}
        desc={<span className="mono">{data.ip}</span>}
        actions={
          <div className="row">
            <a className="btn btn--secondary btn--sm" href={`/api/v1/exports/assets/${encodeURIComponent(data.ip)}?format=pdf`}>PDF</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assets/${encodeURIComponent(data.ip)}?format=csv`}>CSV</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assets/${encodeURIComponent(data.ip)}?format=html`}>HTML</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assets/${encodeURIComponent(data.ip)}?format=md`}>MD</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assets/${encodeURIComponent(data.ip)}?format=txt`}>TXT</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/assets/${encodeURIComponent(data.ip)}?format=stix`}>STIX</a>
            <Button variant="secondary" href="#/assets">All assets</Button>
            <Button variant="primary" disabled={scanning} onClick={handleScanNow}>
              <Play className="icon" />
              {scanning ? 'Starting…' : 'Assess now'}
            </Button>
          </div>
        }
      />

      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}
      {notice ? <Alert tone="success"><p>{notice} <a href="#/assessments">View assessments</a></p></Alert> : null}

      {/* 5-tile severity strip */}
      <div className="grid-kpi" style={{ gridTemplateColumns: 'repeat(5, minmax(0, 1fr))' }}>
        {segs.map((s) => (
          <div key={s.key} className="kpi kpi--sev" style={{ '--kpi-tone': s.color } as React.CSSProperties}>
            <div className="kpi__label">{s.label}</div>
            <div className="kpi__value">{s.val.toLocaleString()}</div>
          </div>
        ))}
      </div>

      {/* Horizontal stacked distribution bar */}
      <Card title="Vulnerability distribution" sub={`${totalOpen} open finding(s) across ${plural(services.length, 'port', 'ports')}`}>
        <div style={{ height: 14, borderRadius: 999, background: 'var(--sunken)', display: 'flex', overflow: 'hidden', gap: 1 }}>
          {totalOpen > 0
            ? segs.map((s) =>
                s.val > 0 ? (
                  <div
                    key={s.key}
                    style={{ width: `${(s.val / totalOpen) * 100}%`, background: s.color }}
                    title={`${s.label}: ${s.val}`}
                  />
                ) : null,
              )
            : null}
        </div>
        <div className="row" style={{ marginTop: 10, gap: 14, fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>
          {segs.map((s) => (
            <span key={s.key} className="row" style={{ gap: 5 }}>
              <i style={{ width: 8, height: 8, borderRadius: 2, background: s.color, display: 'inline-block' }} />
              {s.label}: {s.val} ({totalOpen > 0 ? Math.round((s.val / totalOpen) * 100) : 0}%)
            </span>
          ))}
        </div>
      </Card>

      <div className="tabs" role="tablist">
        <button type="button" role="tab" className="tab" aria-selected={tab === 'overview'} onClick={() => setTab('overview')}>Overview</button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'findings'} onClick={() => setTab('findings')}>Exposures ({findings.length})</button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'services'} onClick={() => setTab('services')}>Services ({services.length})</button>
        {inv ? <button type="button" role="tab" className="tab" aria-selected={tab === 'inventory'} onClick={() => setTab('inventory')}>Inventory</button> : null}
        <button type="button" role="tab" className="tab" aria-selected={tab === 'history'} onClick={() => setTab('history')}>History ({history.length})</button>
      </div>

      {tab === 'overview' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <Card title="Attack surface summary">
            <div className="grid-kpi" style={{ gridTemplateColumns: 'repeat(2, minmax(0, 1fr))' }}>
              <KpiTile label="Open ports" value={services.length} accentBar />
              <KpiTile label="Peak risk" value={Math.round(data.max_risk || 0)} meta="out of 100" tone={data.max_risk >= 70 ? 'critical' : data.max_risk >= 40 ? 'warning' : undefined} />
            </div>
          </Card>

          <Card title="Tags" sub="Organize hosts by environment, owner, or criticality.">
            <div className="stack">
              <div className="row" style={{ gap: 6 }}>
                {(data.tags || []).length ? (
                  data.tags!.map((t) => (
                    <span key={t} className="badge badge--accent" style={{ gap: 4, paddingRight: 4 }}>
                      <Tag size={11} />
                      {t}
                      <button
                        type="button"
                        aria-label={`Remove ${t}`}
                        onClick={() => saveTags((data.tags || []).filter((x) => x !== t))}
                        style={{ border: 0, background: 'transparent', color: 'inherit', cursor: 'pointer', display: 'inline-flex', padding: 0 }}
                      >
                        <X size={11} />
                      </button>
                    </span>
                  ))
                ) : (
                  <span className="text-subtle" style={{ fontSize: 'var(--fs-sm)' }}>No tags yet.</span>
                )}
              </div>
              <form className="row" onSubmit={handleAddTag}>
                <input type="text" className="input" style={{ maxWidth: 200 }} placeholder="Add tag (e.g. prod)…" value={newTag} onChange={(e) => setNewTag(e.target.value)} />
                <Button type="submit" variant="secondary" size="sm"><Plus className="icon icon--sm" />Add</Button>
              </form>
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'findings' ? (
        <Card flush>
          {findings.length ? (
            <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Risk</th>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Exploited</th>
                    <th>State</th>
                    <th className="num">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td data-label="Risk"><RiskMeter score={f.risk_score} /></td>
                      <td data-label="Severity"><SeverityMeter severity={f.severity} /></td>
                      <td data-no-label="true">
                        <a href={`#/exposures/${encodeURIComponent(f.id)}`}>{f.title || '(untitled)'}</a>
                        <span className="cell-note mono">{hostPort(f)}{f.cve ? ` · ${f.cve}` : ''}</span>
                      </td>
                      <td data-label="Exploited">
                        {f.kev ? <span className="badge badge--danger">KEV</span> : Number(f.epss) >= 0.1 ? <span className="badge badge--warning">EPSS {pct(f.epss)}</span> : <span className="text-subtle">—</span>}
                      </td>
                      <td data-label="State"><FindingStateBadge state={f.state} /></td>
                      <td data-label="Last seen" className="num nowrap text-muted"><TimeAgo value={f.last_seen} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<ShieldAlert size={18} />} title="No findings recorded" />
          )}
        </Card>
      ) : null}

      {tab === 'services' ? (
        <Card flush>
          {services.length ? (
            <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Software</th>
                    <th>TLS</th>
                    <th>Banner</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((s) => (
                    <tr key={`${s.port}-${s.protocol}`}>
                      <td data-label="Port" className="cell-mono nowrap">{s.port}/{s.protocol || 'tcp'}</td>
                      <td data-label="Software">
                        {[s.product, s.version].filter(Boolean).join(' ') || <span className="text-subtle">not identified</span>}
                        {s.distro ? <span className="cell-note">{s.distro}</span> : null}
                      </td>
                      <td data-label="TLS">
                        {s.tls ? <span><span className="badge">{s.tls.version || 'TLS'}</span>{!isZeroTime(s.tls.not_after) ? <span className="cell-note">exp {fmtDay(s.tls.not_after)}</span> : null}</span> : <span className="text-subtle">—</span>}
                      </td>
                      <td data-label="Banner" className="cell-mono">{s.banner ? (s.banner.length > 88 ? `${s.banner.slice(0, 88)}…` : s.banner) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<Server size={18} />} title="No open ports recorded" />
          )}
        </Card>
      ) : null}

      {tab === 'inventory' && inv ? (
        <Card title="Authenticated inventory" sub="Latest package/update snapshot collected via SSH or WinRM.">
          <KvList
            rows={[
              ['OS', inv.pretty_name || inv.windows_product || [inv.distro_id, inv.version_id].filter(Boolean).join(' ')],
              ['Build', inv.windows_build],
              ['Packages', inv.packages ? String(inv.packages.length) : undefined],
              ['Hotfixes (KBs)', inv.kbs ? String(inv.kbs.length) : undefined],
            ]}
          />
        </Card>
      ) : null}

      {tab === 'history' ? (
        <Card flush>
          {history.length ? (
            <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Date</th>
                    <th>Status</th>
                    <th className="num">Ports</th>
                    <th className="num">Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h) => (
                    <tr key={h.scan_id}>
                      <td data-no-label="true"><a href={`#/assessments/${encodeURIComponent(h.scan_id)}`}>{fmtDate(h.at)}</a></td>
                      <td data-label="Status"><ScanStateBadge status={h.status as 'done'} /></td>
                      <td data-label="Ports" className="num">{h.open_ports}</td>
                      <td data-label="Findings" className="num">{h.findings}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<Clock size={18} />} title="No scan history" />
          )}
        </Card>
      ) : null}
    </div>
  );
}
