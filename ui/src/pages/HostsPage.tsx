import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Crosshair,
  Download,
  Plus,
  Radar,
  Search,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api/client';
import {
  Alert,
  Button,
  Card,
  Chip,
  EmptyState,
  KpiTile,
  PageHeader,
  Pagination,
  RiskMeter,
  SeverityMeter,
} from '../components/Primitives';
import type { Finding, HostView, ScanRecord, ScopeConfig, Service } from '../types';
import { fmtDay, isZeroTime, plural } from '../lib/format';
import { matchAssetQuery } from '../lib/query';

function hostOSName(services: Service[]): string {
  let best = '';
  for (const s of services) {
    if (s.os && (!best || (s.os.includes(' ') && !best.includes(' ')))) best = s.os;
  }
  return best;
}

function TlsBadge({ tls }: { tls?: Service['tls'] }) {
  if (!tls) return <span className="text-subtle">—</span>;
  const old = tls.version === 'TLS 1.0' || tls.version === 'TLS 1.1' || /SSL/.test(tls.version || '');
  const exp = isZeroTime(tls.not_after) ? null : new Date(tls.not_after!);
  const days = exp ? Math.floor((exp.getTime() - Date.now()) / 86400000) : null;
  return (
    <span>
      <span className={`badge ${old ? 'badge--warning' : ''}`.trim()}>{tls.version || 'TLS'}</span>
      {exp && days !== null ? (
        <span className="cell-note" data-tone={days < 0 ? 'danger' : days < 30 ? 'warning' : undefined}>
          {days < 0 ? `expired ${fmtDay(tls.not_after)}` : `expires ${fmtDay(tls.not_after)}`}
        </span>
      ) : null}
    </span>
  );
}

export function HostsPage() {
  const [hosts, setHosts] = useState<HostView[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scope, setScope] = useState<ScopeConfig | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'high' | 'kev' | 'windows' | 'linux'>('all');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let alive = true;
    Promise.all([
      api<HostView[]>('GET', '/api/v1/assets'),
      api<Finding[]>('GET', '/api/v1/exposures?state=open'),
      api<ScopeConfig>('GET', '/api/v1/boundaries'),
      api<ScanRecord[]>('GET', '/api/v1/assessments'),
    ])
      .then(([h, f, sc, sn]) => {
        if (!alive) return;
        const sorted = (h || []).slice().sort(
          (a, b) =>
            b.kev - a.kev ||
            b.max_risk - a.max_risk ||
            b.open_findings - a.open_findings ||
            String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true }),
        );
        setHosts(sorted);
        setFindings(f || []);
        setScope(sc);
        setScans(sn || []);
      })
      .catch((e) => {
        if (alive) setError(e instanceof Error ? e.message : 'Failed to load hosts.');
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, []);

  const byIP = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const f of findings) {
      const key = f.ip || '';
      if (!map.has(key)) map.set(key, []);
      map.get(key)!.push(f);
    }
    return map;
  }, [findings]);

  const filtered = useMemo(() => {
    return hosts.filter((h) => {
      const osRaw = hostOSName(h.services || []);
      const os = osRaw.toLowerCase();
      if (filter === 'high' && h.max_risk < 40) return false;
      if (filter === 'kev' && h.kev <= 0) return false;
      if (filter === 'windows' && !os.includes('windows')) return false;
      if (filter === 'linux' && !/linux|ubuntu|debian|rocky|alma|redhat|rhel|alpine|centos/.test(os)) return false;
      return matchAssetQuery(h, osRaw, query);
    });
  }, [hosts, query, filter]);

  const exportCSV = () => {
    const header = ['IP', 'Hostname', 'OS', 'Open Ports', 'Open Findings', 'KEV', 'Max Risk', 'Tags'];
    const esc = (s: string) => `"${String(s).replace(/"/g, '""')}"`;
    const rows = filtered.map((h) =>
      [
        h.ip,
        h.host || '',
        hostOSName(h.services || []),
        String((h.services || []).length),
        String(h.open_findings),
        String(h.kev),
        String(Math.round(h.max_risk || 0)),
        (h.tags || []).join('; '),
      ].map(esc).join(','),
    );
    const blob = new Blob([[header.join(','), ...rows].join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'scoutline-assets.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const totalPorts = hosts.reduce((acc, h) => acc + (h.services || []).length, 0);
  const highRiskCount = hosts.filter((h) => h.max_risk >= 40).length;
  const kevHostsCount = hosts.filter((h) => h.kev > 0).length;
  const pageSize = 25;
  const pageRows = filtered.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="stack">
      <PageHeader
        title="Assets"
        desc="Inventory of discovered systems, OS fingerprints, tags, and composite risk posture."
        actions={
          <div className="row">
            {hosts.length ? (
              <Button variant="secondary" size="sm" onClick={exportCSV}>
                <Download className="icon icon--sm" />
                Export CSV
              </Button>
            ) : null}
            <Button variant="primary" href="#/assessments/new">
              <Plus className="icon" />
              New assessment
            </Button>
          </div>
        }
      />

      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      <div className="grid-kpi">
        <KpiTile label="Total assets" value={hosts.length} meta="discovered endpoints" icon={<Server size={14} />} accentBar />
        <KpiTile label="Elevated risk" value={highRiskCount} meta="risk score ≥ 40" icon={<ShieldAlert size={14} />} tone="warning" />
        <KpiTile label="KEV-affected" value={kevHostsCount} meta="known exploited present" icon={<AlertTriangle size={14} />} tone="critical" />
        <KpiTile label="Exposed ports" value={totalPorts} meta="listening services" icon={<Radar size={14} />} />
      </div>

      {hosts.length > 0 ? (
        <div className="card" style={{ padding: '12px 16px' }}>
          <div className="toolbar" style={{ justifyContent: 'space-between' }}>
            <div className="pills" role="group" aria-label="Quick host filters">
              {([
                ['all', 'All'],
                ['high', 'High risk'],
                ['kev', 'KEV'],
                ['windows', 'Windows'],
                ['linux', 'Linux'],
              ] as const).map(([id, label]) => (
                <button key={id} type="button" className="pill" aria-pressed={filter === id} onClick={() => { setFilter(id); setPage(1); }}>
                  {label}
                </button>
              ))}
            </div>
            <div className="input-wrap toolbar__search">
              <Search className="icon icon--sm" />
              <input type="search" className="input" placeholder="Search or filter (e.g. os:linux tag:prod risk>=40)…" value={query} onChange={(e) => { setQuery(e.target.value); setPage(1); }} />
            </div>
          </div>
        </div>
      ) : null}

      <Card title={filtered.length ? plural(filtered.length, 'asset', 'assets') : undefined} flush>
        {loading ? (
          <EmptyState icon={<Server size={18} />} title="Loading assets…" />
        ) : hosts.length === 0 ? (
          !scope || !(scope.networks || []).length ? (
            <EmptyState
              icon={<Crosshair size={18} />}
              title="Define boundaries first"
              text="Add authorized IP ranges under Boundaries before running assessments."
              action={<Button variant="primary" href="#/boundaries">Define boundaries</Button>}
            />
          ) : (
            <EmptyState
              icon={<Radar size={18} />}
              title={scans.length ? 'No assets discovered yet' : 'No assessments yet'}
              text="Run an assessment to populate your asset inventory."
              action={<Button variant="primary" href="#/assessments/new"><Plus className="icon" />New assessment</Button>}
            />
          )
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={<Search size={18} />}
            title="No matching hosts"
            text="Try clearing the search query or switching filter."
            action={<Button variant="secondary" onClick={() => { setQuery(''); setFilter('all'); }}>Clear filters</Button>}
          />
        ) : (
          <>
            <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Open ports</th>
                    <th>Tags</th>
                    <th className="num">Findings</th>
                    <th className="num">KEV</th>
                    <th className="num">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {pageRows.map((host) => {
                    const isOpen = Boolean(expanded[host.ip]);
                    const services = (host.services || []).slice().sort((a, b) => a.port - b.port);
                    const hostFindings = byIP.get(host.ip) || [];
                    const named = host.host && host.host !== host.ip;
                    const osName = hostOSName(services);
                    return (
                      <React.Fragment key={host.ip}>
                        <tr>
                          <td data-no-label="true">
                            <div className="row" style={{ gap: 6 }}>
                              <button
                                type="button"
                                aria-expanded={isOpen}
                                aria-label="Toggle services preview"
                                onClick={() => setExpanded((p) => ({ ...p, [host.ip]: !p[host.ip] }))}
                                style={{ border: 0, background: 'transparent', padding: 0, cursor: 'pointer', color: 'var(--text-3)', display: 'inline-flex' }}
                              >
                                {isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                              </button>
                              <a href={`#/assets/${encodeURIComponent(host.ip)}`} style={{ fontWeight: 600 }}>
                                {named ? host.host : host.ip}
                              </a>
                            </div>
                            {named ? <span className="cell-note mono">{host.ip}</span> : null}
                            {osName ? <span className="cell-note">{osName}</span> : null}
                          </td>
                          <td data-label="Open ports">
                            <div className="cell-sub">
                              {services.slice(0, 6).map((s) => <Chip key={`${s.port}-${s.protocol}`}>{s.port}</Chip>)}
                              {services.length > 6 ? <Chip>+{services.length - 6}</Chip> : null}
                            </div>
                          </td>
                          <td data-label="Tags">
                            {(host.tags || []).length ? (
                              <div className="cell-sub">
                                {host.tags!.map((t) => <span key={t} className="badge badge--accent">{t}</span>)}
                              </div>
                            ) : (
                              <span className="text-subtle">—</span>
                            )}
                          </td>
                          <td data-label="Findings" className="num">{host.open_findings}</td>
                          <td data-label="KEV" className="num">
                            {host.kev ? <span className="badge badge--danger">{host.kev}</span> : <span className="text-subtle">0</span>}
                          </td>
                          <td data-label="Risk" className="num">
                            {host.max_risk ? <RiskMeter score={host.max_risk} /> : <span className="text-subtle">—</span>}
                          </td>
                        </tr>
                        {isOpen ? (
                          <tr className="table__expand-row">
                            <td colSpan={6} data-no-label="true">
                              <div className="grid-2" style={{ alignItems: 'start' }}>
                                <div>
                                  <div className="section-title">Services ({services.length})</div>
                                  <div className="stack-sm">
                                    {services.slice(0, 10).map((s) => (
                                      <div key={`${s.port}-${s.protocol}`} className="row" style={{ justifyContent: 'space-between', fontSize: 'var(--fs-sm)' }}>
                                        <span className="mono">{s.port}/{s.protocol || 'tcp'} · {[s.product, s.version].filter(Boolean).join(' ') || 'unknown'}</span>
                                        <TlsBadge tls={s.tls} />
                                      </div>
                                    ))}
                                  </div>
                                </div>
                                <div>
                                  <div className="section-title">Top open findings ({hostFindings.length})</div>
                                  <div className="stack-sm">
                                    {hostFindings.slice(0, 6).map((f) => (
                                      <div key={f.id} className="row" style={{ justifyContent: 'space-between', fontSize: 'var(--fs-sm)' }}>
                                        <a href={`#/exposures/${encodeURIComponent(f.id)}`}>{f.title}</a>
                                        <SeverityMeter severity={f.severity} />
                                      </div>
                                    ))}
                                    {hostFindings.length === 0 ? <span className="text-muted">None.</span> : null}
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        ) : null}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pagination total={filtered.length} page={page} pageSize={pageSize} onPage={setPage} />
          </>
        )}
      </Card>
    </div>
  );
}
