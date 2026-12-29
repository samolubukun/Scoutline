import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Crosshair,
  ExternalLink,
  Inbox,
  Layers,
  List,
  Plus,
  Radar,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import {
  Alert,
  Button,
  Callout,
  Chip,
  ConfidenceText,
  CveLink,
  EmptyState,
  Field,
  FindingStateBadge,
  KpiTile,
  KvList,
  PageHeader,
  Pagination,
  RiskMeter,
  SeverityMeter,
  TimeAgo,
} from '../components/Primitives';
import type { Finding, FindingState, ScanRecord, ScopeConfig, Severity } from '../types';
import {
  ACTIVE_SCAN_STATUSES,
  cap,
  CONFIDENCE_INFO,
  fmtDate,
  hostPort,
  pct,
  plural,
  SEVERITIES,
  STATE_LABEL,
} from '../lib/format';
import { matchExposureQuery } from '../lib/query';

function ExploitBadge({ f }: { f: Finding }) {
  if (f.kev) {
    return (
      <span className="badge badge--danger" title="Present in CISA Known Exploited Vulnerabilities catalog.">
        {f.known_ransomware ? 'KEV · ransomware' : 'Active exploit'}
      </span>
    );
  }
  if (Number(f.epss) >= 0.1) {
    return (
      <span className="badge badge--warning" title="EPSS 30-day exploitation probability.">
        Elevated · {pct(f.epss)}
      </span>
    );
  }
  if (Number(f.epss) > 0) {
    return <span className="text-subtle num">EPSS {pct(f.epss)}</span>;
  }
  return <span className="text-subtle">—</span>;
}

const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

export function FindingsPage({
  selectedId,
  initialQuery,
  onSelectId,
  onToast,
  onRefreshShell,
}: {
  selectedId?: string;
  initialQuery?: string;
  onSelectId: (id: string) => void;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
  onRefreshShell: () => void;
}) {
  const [stateFilter, setStateFilter] = useState<'open' | 'accepted' | 'false_positive' | 'fixed' | 'all'>('open');
  const [sevFilter, setSevFilter] = useState<Severity | ''>('');
  const [query, setQuery] = useState(initialQuery || '');
  const [sortBy, setSortBy] = useState<'risk' | 'severity' | 'recent' | 'host' | 'cve'>('risk');
  const [viewMode, setViewMode] = useState<'table' | 'grouped'>('table');
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [page, setPage] = useState(1);

  const [openFindings, setOpenFindings] = useState<Finding[]>([]);
  const [list, setList] = useState<Finding[]>([]);
  const [scope, setScope] = useState<ScopeConfig | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (initialQuery !== undefined) {
      setQuery(initialQuery);
      setPage(1);
    }
  }, [initialQuery]);

  const load = useCallback(async () => {
    setError('');
    try {
      const [openRes, scopeRes, scansRes] = await Promise.all([
        api<Finding[]>('GET', '/api/v1/exposures?state=open'),
        api<ScopeConfig>('GET', '/api/v1/boundaries'),
        api<ScanRecord[]>('GET', '/api/v1/assessments'),
      ]);
      const openArr = openRes || [];
      setOpenFindings(openArr);
      setScope(scopeRes);
      setScans(scansRes || []);

      const activeList =
        stateFilter === 'open'
          ? openArr
          : (await api<Finding[]>('GET', `/api/v1/exposures?state=${encodeURIComponent(stateFilter)}`)) || [];
      setList(activeList);

      if (selectedId) {
        let match = activeList.find((f) => f.id === selectedId) || null;
        if (!match) {
          const all = (await api<Finding[]>('GET', '/api/v1/exposures?state=all')) || [];
          match = all.find((f) => f.id === selectedId) || null;
        }
        setSelected(match);
      } else {
        setSelected(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load findings.');
    } finally {
      setLoading(false);
    }
  }, [stateFilter, selectedId]);

  useEffect(() => {
    load();
  }, [load]);

  const filtered = useMemo(() => {
    const out = list.filter(
      (f) => (!sevFilter || f.severity === sevFilter) && matchExposureQuery(f, query),
    );
    return out.slice().sort((a, b) => {
      if (sortBy === 'severity') return (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || b.risk_score - a.risk_score;
      if (sortBy === 'recent') return String(b.last_seen || '').localeCompare(String(a.last_seen || ''));
      if (sortBy === 'host') return hostPort(a).localeCompare(hostPort(b));
      if (sortBy === 'cve') return String(a.cve || 'zzz').localeCompare(String(b.cve || 'zzz'));
      return b.risk_score - a.risk_score;
    });
  }, [list, sevFilter, query, sortBy]);

  const grouped = useMemo(() => {
    const map = new Map<string, { key: string; title: string; cve?: string; severity: Severity; maxRisk: number; kev: boolean; items: Finding[] }>();
    for (const f of filtered) {
      const key = f.cve || f.title || f.id;
      const existing = map.get(key);
      if (!existing) {
        map.set(key, { key, title: f.title || key, cve: f.cve, severity: f.severity, maxRisk: f.risk_score, kev: Boolean(f.kev), items: [f] });
      } else {
        existing.items.push(f);
        if (f.risk_score > existing.maxRisk) existing.maxRisk = f.risk_score;
        if (f.kev) existing.kev = true;
      }
    }
    return [...map.values()].sort((a, b) => b.maxRisk - a.maxRisk || b.items.length - a.items.length);
  }, [filtered]);

  const pageSize = 25;
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pageRows = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  const allOnPageChecked = pageRows.length > 0 && pageRows.every((r) => checkedIds.includes(r.id));

  const toggleAllOnPage = () => {
    if (allOnPageChecked) {
      const set = new Set(pageRows.map((r) => r.id));
      setCheckedIds((prev) => prev.filter((id) => !set.has(id)));
    } else {
      setCheckedIds((prev) => [...new Set([...prev, ...pageRows.map((r) => r.id)])]);
    }
  };

  const applyBulk = async (newState: FindingState) => {
    if (!checkedIds.length) return;
    setBulkBusy(true);
    try {
      const res = await api<{ updated: number }>('POST', '/api/v1/exposures/bulk-state', {
        ids: checkedIds,
        state: newState,
        note: `Bulk updated to ${STATE_LABEL[newState].toLowerCase()}`,
      });
      onToast('success', `Updated ${res.updated} exposure(s) to ${STATE_LABEL[newState].toLowerCase()}.`);
      setCheckedIds([]);
      onRefreshShell();
      await load();
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Bulk update failed.');
    } finally {
      setBulkBusy(false);
    }
  };

  const sevCounts = useMemo(() => {
    const map: Partial<Record<Severity, number>> = {};
    for (const f of list) map[f.severity] = (map[f.severity] || 0) + 1;
    return map;
  }, [list]);

  const kevCount = openFindings.filter((f) => f.kev).length;
  const likelyCount = openFindings.filter((f) => !f.kev && Number(f.epss) >= 0.1).length;
  const critCount = openFindings.filter((f) => f.severity === 'critical').length;
  const hostCount = new Set(openFindings.map((f) => f.ip || f.host)).size;
  const runningScans = scans.filter((s) => ACTIVE_SCAN_STATUSES.has(s.status));

  const renderEmpty = () => {
    const noScope = !scope || !(scope.networks || []).length;
    if (noScope) {
      return (
        <EmptyState
          icon={<Crosshair size={18} />}
          title="Define boundaries first"
          text="Declare authorized CIDRs or IPs under Boundaries before initiating assessments."
          action={<Button variant="primary" href="#/boundaries">Define boundaries</Button>}
        />
      );
    }
    if (!scans.length) {
      return (
        <EmptyState
          icon={<Radar size={18} />}
          title="No assessments recorded"
          text="Launch an assessment to map services, identify software builds, and correlate advisories."
          action={<Button variant="primary" href="#/assessments/new"><Plus className="icon" />New assessment</Button>}
        />
      );
    }
    if (stateFilter === 'open') {
      return (
        <EmptyState
          icon={<CheckCircle2 size={18} />}
          title="Queue is clear"
          text="No active exposures remain across your completed assessments."
          action={<Button variant="secondary" href="#/assessments/new"><Plus className="icon" />New assessment</Button>}
        />
      );
    }
    return <EmptyState icon={<Inbox size={18} />} title="Nothing under this status" text="Switch the status filter to inspect other records." />;
  };

  return (
    <div className="stack">
      <PageHeader
        title="Exposures"
        desc="Prioritized security issues ordered by composite risk, KEV presence, and EPSS score."
        actions={
          <div className="row">
            <a className="btn btn--secondary btn--sm" href={`/api/v1/exports/exposures?format=pdf&state=${encodeURIComponent(stateFilter)}`}>PDF</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/exposures?format=csv&state=${encodeURIComponent(stateFilter)}`}>CSV</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/exposures?format=html&state=${encodeURIComponent(stateFilter)}`}>HTML</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/exposures?format=md&state=${encodeURIComponent(stateFilter)}`}>MD</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/exposures?format=txt&state=${encodeURIComponent(stateFilter)}`}>TXT</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/exposures?format=stix&state=${encodeURIComponent(stateFilter)}`}>STIX</a>
            <a className="btn btn--ghost btn--sm" href={`/api/v1/exports/exposures?format=navigator&state=${encodeURIComponent(stateFilter)}`}>NAV</a>
            <Button variant="primary" href="#/assessments/new">
              <Plus className="icon" />
              New assessment
            </Button>
          </div>
        }
      />

      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      {runningScans.length > 0 ? (
        <Alert tone="info">
          <p>
            {plural(runningScans.length, 'assessment is', 'assessments are')} running. New exposures post on completion.{' '}
            <a href="#/assessments">Monitor progress</a>
          </p>
        </Alert>
      ) : null}

      <div className="grid-kpi">
        <KpiTile label="Active exposures" value={openFindings.length} meta={`on ${plural(hostCount, 'asset', 'assets')}`} icon={<ShieldAlert size={14} />} accentBar />
        <KpiTile label="In CISA KEV" value={kevCount} meta="active exploitation confirmed" icon={<AlertTriangle size={14} />} tone="critical" />
        <KpiTile label="Elevated EPSS" value={likelyCount} meta="≥ 10% 30-day probability" icon={<Activity size={14} />} tone="warning" />
        <KpiTile label="Critical severity" value={critCount} meta="CVSS 9.0+" icon={<AlertCircle size={14} />} tone="critical" />
      </div>

      <div className="card" style={{ padding: '12px 16px' }}>
        <div className="toolbar" style={{ justifyContent: 'space-between' }}>
          <div className="pills" role="group" aria-label="Filter by severity">
            <button type="button" className="pill" aria-pressed={!sevFilter} onClick={() => { setSevFilter(''); setPage(1); }}>
              <Inbox size={13} />
              <span>{stateFilter === 'open' ? 'All active' : 'All'}</span>
              <span className="num text-subtle">{list.length.toLocaleString()}</span>
            </button>
            {SEVERITIES.map((s) => {
              const count = sevCounts[s] || 0;
              if (!count && sevFilter !== s) return null;
              return (
                <button key={s} type="button" className="pill" aria-pressed={sevFilter === s} onClick={() => { setSevFilter((prev) => (prev === s ? '' : s)); setPage(1); }}>
                  <SeverityMeter severity={s} />
                  <span className="num text-subtle">{count.toLocaleString()}</span>
                </button>
              );
            })}
          </div>

          <div className="toolbar">
            <div className="input-wrap toolbar__search">
              <Search className="icon icon--sm" />
              <input
                type="search"
                className="input"
                placeholder="Filter (e.g. severity:high kev:true)…"
                aria-label="Filter findings"
                value={query}
                onChange={(e) => { setQuery(e.target.value); setPage(1); }}
              />
            </div>
            <select className="select" style={{ width: 132 }} aria-label="Sort findings" value={sortBy} onChange={(e) => setSortBy(e.target.value as typeof sortBy)}>
              <option value="risk">Risk ↓</option>
              <option value="severity">Severity ↓</option>
              <option value="recent">Last seen ↓</option>
              <option value="host">Host A–Z</option>
              <option value="cve">CVE A–Z</option>
            </select>
            <select className="select" style={{ width: 144 }} aria-label="Exposure state" value={stateFilter} onChange={(e) => { setStateFilter(e.target.value as typeof stateFilter); setCheckedIds([]); setPage(1); }}>
              <option value="open">Active</option>
              <option value="accepted">Deferred</option>
              <option value="false_positive">Dismissed</option>
              <option value="fixed">Resolved</option>
              <option value="all">All statuses</option>
            </select>
            <div className="seg" role="group" aria-label="View mode">
              <button type="button" aria-pressed={viewMode === 'table'} title="Table view" onClick={() => setViewMode('table')}>
                <List size={14} />
              </button>
              <button type="button" aria-pressed={viewMode === 'grouped'} title="Grouped by CVE/title" onClick={() => setViewMode('grouped')}>
                <Layers size={14} />
              </button>
            </div>
          </div>
        </div>
      </div>

      {checkedIds.length > 0 && viewMode === 'table' ? (
        <div className="card" style={{ padding: '10px 16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', borderLeft: '3px solid var(--accent)' }}>
          <span style={{ fontSize: 'var(--fs-sm)', fontWeight: 600 }}>{plural(checkedIds.length, 'finding', 'findings')} selected</span>
          <div className="row">
            <Button variant="primary" size="sm" disabled={bulkBusy} onClick={() => applyBulk('accepted')}>Defer</Button>
            <Button variant="secondary" size="sm" disabled={bulkBusy} onClick={() => applyBulk('false_positive')}>Dismiss</Button>
            <Button variant="secondary" size="sm" disabled={bulkBusy} onClick={() => applyBulk('open')}>Restore</Button>
            <Button variant="ghost" size="sm" onClick={() => setCheckedIds([])}>Clear</Button>
          </div>
        </div>
      ) : null}

      <div className={`workspace ${selected ? 'workspace--detail' : ''}`.trim()}>
        <div className="card">
          {loading ? (
            <EmptyState icon={<Radar size={18} />} title="Loading findings…" />
          ) : list.length === 0 ? (
            renderEmpty()
          ) : filtered.length === 0 ? (
            <EmptyState
              icon={<Search size={18} />}
              title="No matching findings"
              text="Clear the search query or pick another severity."
              action={<Button variant="secondary" onClick={() => { setQuery(''); setSevFilter(''); setPage(1); }}>Clear filters</Button>}
            />
          ) : viewMode === 'grouped' ? (
            <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Risk</th>
                    <th>Severity</th>
                    <th>Weakness</th>
                    <th className="num">Affected Hosts</th>
                  </tr>
                </thead>
                <tbody>
                  {grouped.map((g) => {
                    const isOpen = Boolean(expandedGroups[g.key]);
                    return (
                      <React.Fragment key={g.key}>
                        <tr className="is-clickable" onClick={() => setExpandedGroups((p) => ({ ...p, [g.key]: !p[g.key] }))}>
                          <td data-label="Risk"><RiskMeter score={g.maxRisk} /></td>
                          <td data-label="Severity"><SeverityMeter severity={g.severity} /></td>
                          <td data-no-label="true">
                            <div className="row" style={{ gap: 6 }}>
                              {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                              <span className="cell-title">{g.title}</span>
                              {g.cve ? <a href={`#/cve/${encodeURIComponent(g.cve)}`} className="chip" style={{ textDecoration: 'none' }} onClick={(e) => e.stopPropagation()}>{g.cve}</a> : null}
                              {g.kev ? <span className="badge badge--danger">KEV</span> : null}
                            </div>
                          </td>
                          <td data-label="Affected Hosts" className="num">{g.items.length}</td>
                        </tr>
                        {isOpen ? (
                          <tr className="table__expand-row">
                            <td colSpan={4} data-no-label="true">
                              <div className="stack-sm">
                                {g.items.map((f) => (
                                  <div key={f.id} className="row" style={{ justifyContent: 'space-between', padding: '4px 6px' }}>
                                    <a href={`#/assets/${encodeURIComponent(f.ip || f.host || '')}`} className="mono">{hostPort(f)}</a>
                                    <div className="row">
                                      <FindingStateBadge state={f.state} />
                                      <Button variant="ghost" size="sm" onClick={() => onSelectId(f.id)}>Inspect</Button>
                                    </div>
                                  </div>
                                ))}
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
          ) : (
            <>
              <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th style={{ width: 32 }}>
                        <input type="checkbox" className="checkbox" aria-label="Select all on page" checked={allOnPageChecked} onChange={toggleAllOnPage} />
                      </th>
                      <th>Risk</th>
                      <th>Severity</th>
                      <th>Finding</th>
                      <th>Exploited</th>
                      <th>Confidence</th>
                      {stateFilter !== 'open' ? <th>State</th> : null}
                      <th className="num">Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pageRows.map((f) => (
                      <tr
                        key={f.id}
                        tabIndex={0}
                        className="is-clickable"
                        aria-selected={selected?.id === f.id}
                        onClick={(e) => {
                          if (!(e.target as HTMLElement).closest('a,input')) onSelectId(f.id);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            onSelectId(f.id);
                          }
                        }}
                      >
                        <td data-no-label="true">
                          <input
                            type="checkbox"
                            className="checkbox"
                            aria-label={`Select ${f.title}`}
                            checked={checkedIds.includes(f.id)}
                            onChange={(e) =>
                              setCheckedIds((prev) => (e.target.checked ? [...prev, f.id] : prev.filter((id) => id !== f.id)))
                            }
                          />
                        </td>
                        <td data-label="Risk"><RiskMeter score={f.risk_score} /></td>
                        <td data-label="Severity"><SeverityMeter severity={f.severity} /></td>
                        <td data-no-label="true">
                          <div className="cell-title">{f.title || '(untitled)'}</div>
                          <div className="cell-sub">
                            <Chip kind="host">{hostPort(f)}</Chip>
                            {f.cve ? <Chip>{f.cve}</Chip> : null}
                            {f.product ? <Chip>{[f.product, f.product_version].filter(Boolean).join(' ')}</Chip> : null}
                          </div>
                        </td>
                        <td data-label="Exploited"><ExploitBadge f={f} /></td>
                        <td data-label="Confidence" className="text-muted"><ConfidenceText confidence={f.confidence} /></td>
                        {stateFilter !== 'open' ? <td data-label="State"><FindingStateBadge state={f.state} /></td> : null}
                        <td data-label="Last seen" className="num nowrap text-muted"><TimeAgo value={f.last_seen} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination total={filtered.length} page={currentPage} pageSize={pageSize} onPage={setPage} />
            </>
          )}
        </div>

        {selected ? (
          <FindingInspector
            finding={selected}
            onClose={() => onSelectId('')}
            onChangeState={async (newState, note) => {
              await api('POST', '/api/v1/exposures/state', { ID: selected.id, State: newState, Note: note });
              onToast('success', newState === 'open' ? 'Exposure restored to active.' : `Marked as ${STATE_LABEL[newState].toLowerCase()}.`);
              onRefreshShell();
              await load();
            }}
          />
        ) : null}
      </div>
    </div>
  );
}

function FindingInspector({
  finding: f,
  onClose,
  onChangeState,
}: {
  finding: Finding;
  onClose: () => void;
  onChangeState: (state: FindingState, note: string) => Promise<void>;
}) {
  const [note, setNote] = useState(f.note || '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    setNote(f.note || '');
    setError('');
  }, [f.id, f.note]);

  const act = async (state: FindingState) => {
    setError('');
    setBusy(true);
    try {
      await onChangeState(state, note);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not update finding.');
    } finally {
      setBusy(false);
    }
  };

  const hostLabel = f.ip && f.host && f.ip !== f.host ? `${f.host} (${f.ip})` : f.host || f.ip;

  return (
    <aside className="card drawer-panel" aria-label="Exposure details">
      <div className="drawer-panel__bar">
        <span className="mono">{hostPort(f)}</span>
        <span className="spacer" />
        <Button variant="ghost" size="sm" href={`#/exposure/${encodeURIComponent(f.id)}`} title="Open shareable full page">
          <ExternalLink className="icon icon--sm" />
          Full view
        </Button>
        <Button variant="ghost" size="sm" iconOnly onClick={onClose} aria-label="Close details"><X className="icon" /></Button>
      </div>

      <div className="drawer-panel__head">
        <h2 className="drawer-panel__title">{f.title || '(untitled)'}</h2>
        <div className="row" style={{ marginTop: 10 }}>
          <SeverityMeter severity={f.severity} />
          <FindingStateBadge state={f.state} />
          {f.changed_by ? <span className="text-subtle" style={{ fontSize: 'var(--fs-xs)' }}>by {f.changed_by}</span> : null}
        </div>
      </div>

      <div className="drawer-panel__body">
        {f.note && f.state !== 'open' ? <Callout>{f.note}</Callout> : null}
        {f.remediation ? (
          <div>
            <div className="section-title">Remediation</div>
            <p style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>{f.remediation}</p>
          </div>
        ) : null}
        {f.evidence ? (
          <div>
            <div className="section-title">Observed evidence</div>
            <pre className="code-block">{f.evidence}</pre>
          </div>
        ) : null}
        <div>
          <div className="section-title">Metadata</div>
          <KvList
            rows={[
              ['Risk', `${Math.round(Number(f.risk_score) || 0)} / 100`],
              ['Severity', f.cvss ? `CVSS ${Number(f.cvss).toFixed(1)}` : cap(f.severity)],
              ['Asset', <a href={`#/assets/${encodeURIComponent(f.ip || f.host || '')}`} className="mono">{hostLabel}</a>],
              ['Port', Number(f.port) === 0 ? 'Host-level' : String(f.port)],
              ['Software', [f.product, f.product_version].filter(Boolean).join(' ')],
              ['CVE', f.cve ? <CveLink cve={f.cve} /> : ''],
              ['Exploit signal', <ExploitBadge f={f} />],
              f.kev ? ['CISA due', f.kev_due || '—'] : null,
              Number(f.epss) > 0 ? ['EPSS', `${pct(f.epss)} (30d)`] : null,
              ['Confidence', <span><ConfidenceText confidence={f.confidence} />{f.confidence && CONFIDENCE_INFO[f.confidence] ? <span className="cell-note">{CONFIDENCE_INFO[f.confidence][1]}</span> : null}</span>],
              f.cpe ? ['CPE', <span className="mono">{f.cpe}</span>] : null,
              ['Source', f.source],
              ['First observed', fmtDate(f.first_seen)],
              ['Last observed', fmtDate(f.last_seen)],
              f.scan_id ? ['Assessment', <a href={`#/assessments/${encodeURIComponent(f.scan_id)}`}>{f.scan_id}</a>] : null,
            ]}
          />
        </div>
        <div>
          <div className="section-title">Triage</div>
          {error ? <div style={{ marginBottom: 8 }}><Alert tone="danger"><p>{error}</p></Alert></div> : null}
          <Field label="Reviewer note" htmlFor="insp-note">
            <textarea id="insp-note" className="textarea" rows={3} placeholder="Record rationale or remediation context" value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
        </div>
      </div>

      <div className="drawer-panel__foot">
        {f.state === 'open' ? (
          <>
            <Button variant="primary" disabled={busy} onClick={() => act('accepted')}>Defer</Button>
            <Button variant="secondary" disabled={busy} onClick={() => act('false_positive')}>Dismiss</Button>
          </>
        ) : (
          <Button variant="primary" disabled={busy} onClick={() => act('open')}>Restore active</Button>
        )}
      </div>
    </aside>
  );
}
