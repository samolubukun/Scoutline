import { useCallback, useEffect, useState } from 'react';
import { Globe, RefreshCw, Search, Terminal } from 'lucide-react';
import { api, optionalApi } from '../api/client';
import {
  Alert,
  Button,
  Card,
  EmptyState,
  KpiTile,
  KvList,
  PageHeader,
  StatusGlyph,
  TimeAgo,
} from '../components/Primitives';
import type { LogEntry, RuntimeMetrics, ServerStatus, VulnDBSource } from '../types';
import { cap, fmtDate, isZeroTime } from '../lib/format';

function formatUptime(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

export function StatusPage({
  onToast,
  onRefreshShell,
}: {
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
  onRefreshShell: () => void;
}) {
  const [tab, setTab] = useState<'overview' | 'sources' | 'logs' | 'metrics'>('overview');
  const [status, setStatus] = useState<ServerStatus | null>(null);
  const [sources, setSources] = useState<VulnDBSource[]>([]);
  const [dbMissing, setDbMissing] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [logLevel, setLogLevel] = useState('all');
  const [logQuery, setLogQuery] = useState('');
  const [metrics, setMetrics] = useState<RuntimeMetrics | null>(null);
  const [error, setError] = useState('');

  const loadBase = useCallback(async () => {
    try {
      const [st, vdb] = await Promise.all([
        api<ServerStatus>('GET', '/api/v1/health'),
        optionalApi<VulnDBSource[]>('/api/v1/feeds'),
      ]);
      setStatus(st || {});
      if (vdb.missing) setDbMissing(true);
      else setSources(vdb.data || []);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load status.');
    }
  }, []);

  const loadLogs = useCallback(async () => {
    try {
      const qs = new URLSearchParams();
      if (logLevel !== 'all') qs.set('level', logLevel);
      if (logQuery.trim()) qs.set('q', logQuery.trim());
      qs.set('limit', '200');
      setLogs((await api<LogEntry[]>('GET', `/api/v1/health/logs?${qs.toString()}`)) || []);
    } catch {
      // Keep last entries on transient error.
    }
  }, [logLevel, logQuery]);

  const loadMetrics = useCallback(async () => {
    try {
      setMetrics(await api<RuntimeMetrics>('GET', '/api/v1/health/metrics'));
    } catch {
      // Ignore transient error.
    }
  }, []);

  useEffect(() => {
    loadBase();
  }, [loadBase]);

  useEffect(() => {
    if (tab === 'logs') {
      loadLogs();
      const t = window.setInterval(loadLogs, 4000);
      return () => window.clearInterval(t);
    }
    if (tab === 'metrics') {
      loadMetrics();
      const t = window.setInterval(loadMetrics, 5000);
      return () => window.clearInterval(t);
    }
  }, [tab, loadLogs, loadMetrics]);

  const handleSync = async () => {
    setSyncing(true);
    try {
      await api('POST', '/api/v1/feeds/sync', {});
      onToast('success', 'Advisory database sync started.');
      let ticks = 0;
      const timer = window.setInterval(async () => {
        ticks++;
        await loadBase();
        onRefreshShell();
        if (ticks >= 20) window.clearInterval(timer);
      }, 3000);
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Failed to start sync.');
    } finally {
      setSyncing(false);
    }
  };

  const knownKeys = ['version', 'scanners', 'scanners_online', 'this_server_scans', 'data_folder', 'cve_lookups', 'nvd_api_key'];
  const kvRows: Array<[string, React.ReactNode]> = [];
  if (status) {
    if ('version' in status) kvRows.push(['Version', String(status.version)]);
    if ('scanners' in status) {
      kvRows.push([
        'Sensors',
        status.scanners ? <span>{String(status.scanners)} enrolled · <a href="#/sensors">Manage</a></span> : <span>None enrolled · <a href="#/sensors">Enroll sensor</a></span>,
      ]);
    }
    if ('scanners_online' in status) kvRows.push(['Sensors online', String(status.scanners_online)]);
    if ('this_server_scans' in status) kvRows.push(['Primary node execution', status.this_server_scans ? 'Enabled' : 'Disabled']);
    if ('data_folder' in status) kvRows.push(['Data directory', <span className="mono">{String(status.data_folder)}</span>]);
    if ('cve_lookups' in status) kvRows.push(['CVE lookups', status.cve_lookups ? 'Enabled (NVD / local DB)' : 'Disabled (--no-cve)']);
    if ('nvd_api_key' in status) {
      kvRows.push([
        'NVD API key',
        status.nvd_api_key ? 'Configured' : <span>Not set · set <code>SCOUTLINE_NVD_API_KEY</code> for faster syncs.</span>,
      ]);
    }
    for (const [k, v] of Object.entries(status)) {
      if (!knownKeys.includes(k)) {
        kvRows.push([cap(k.replace(/_/g, ' ')), typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v ?? '—')]);
      }
    }
  }

  return (
    <div className="stack">
      <PageHeader title="Health" desc="Platform status, advisory feeds, structured logs, and runtime telemetry." />
      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      <div className="tabs" role="tablist">
        <button type="button" role="tab" className="tab" aria-selected={tab === 'overview'} onClick={() => setTab('overview')}>Overview</button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'sources'} onClick={() => setTab('sources')}>Advisory Sources</button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'logs'} onClick={() => setTab('logs')}>System Logs</button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'metrics'} onClick={() => setTab('metrics')}>Runtime Metrics</button>
      </div>

      {tab === 'overview' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <Card title="Primary node">
            <KvList rows={kvRows} />
          </Card>
          <Card
            title="Assessment pipeline"
            sub="Non-destructive collection and correlation executed locally."
          >
            <div className="stack-sm" style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
              <div className="row" style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--line-subtle)' }}>
                <b style={{ color: 'var(--text)' }}>1. Boundary gate</b>
                <span>CIDR & DNS allowlist enforcement</span>
              </div>
              <div className="row" style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--line-subtle)' }}>
                <b style={{ color: 'var(--text)' }}>2. Service discovery</b>
                <span>Unprivileged TCP/UDP probing</span>
              </div>
              <div className="row" style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--line-subtle)' }}>
                <b style={{ color: 'var(--text)' }}>3. Product identification</b>
                <span>YAML + Recog + TLS certificate analysis</span>
              </div>
              <div className="row" style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--line-subtle)' }}>
                <b style={{ color: 'var(--text)' }}>4. Read-only audits</b>
                <span>Config, crypto, exposure & EOL checks</span>
              </div>
              <div className="row" style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--line-subtle)' }}>
                <b style={{ color: 'var(--text)' }}>5. Advisory correlation</b>
                <span>Local feeds + optional SSH/WinRM inventory</span>
              </div>
              <div className="row" style={{ justifyContent: 'space-between', padding: '6px 0' }}>
                <b style={{ color: 'var(--text)' }}>6. Risk prioritization</b>
                <span>CVSS, CISA KEV & EPSS composite score</span>
              </div>
            </div>
          </Card>
        </div>
      ) : null}

      {tab === 'sources' ? (
        <Card
          title="Advisory sources"
          sub="Stored locally for offline matching. Only product names are queried externally."
          actions={
            !dbMissing ? (
              <Button variant="secondary" size="sm" disabled={syncing} onClick={handleSync}>
                <RefreshCw className="icon icon--sm" />
                {syncing ? 'Starting…' : 'Sync feeds'}
              </Button>
            ) : null
          }
          flush
        >
          {dbMissing ? (
            <EmptyState icon={<Globe size={18} />} title="Not available" text="Local advisory feeds are disabled in this build." />
          ) : sources.length ? (
            <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Source</th>
                    <th className="num">Records</th>
                    <th>Updated</th>
                    <th>Health</th>
                    <th>Path</th>
                  </tr>
                </thead>
                <tbody>
                  {sources.map((d) => (
                    <tr key={d.name}>
                      <td data-no-label="true" className="cell-title">{d.name}</td>
                      <td data-label="Records" className="num">{Number(d.records || 0).toLocaleString()}</td>
                      <td data-label="Updated" className="nowrap text-muted">{isZeroTime(d.synced) ? 'never' : <TimeAgo value={d.synced} />}</td>
                      <td data-label="Health">
                        {d.error ? (
                          <span className="cell-note" data-tone="danger">{d.error}</span>
                        ) : isZeroTime(d.synced) ? (
                          <StatusGlyph kind="pending" label="Not synced" />
                        ) : (
                          <StatusGlyph kind="resolved" label="OK" />
                        )}
                      </td>
                      <td data-label="Path" className="cell-mono">{d.location || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<Globe size={18} />} title="No sources synced yet" text="Click Update now to download advisories." />
          )}
        </Card>
      ) : null}

      {tab === 'logs' ? (
        <Card flush>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--line-subtle)' }}>
            <div className="toolbar" style={{ justifyContent: 'space-between' }}>
              <div className="toolbar">
                <div className="input-wrap toolbar__search">
                  <Search className="icon icon--sm" />
                  <input type="search" className="input" placeholder="Search log message or field…" value={logQuery} onChange={(e) => setLogQuery(e.target.value)} />
                </div>
                <select className="select toolbar__select" value={logLevel} onChange={(e) => setLogLevel(e.target.value)}>
                  <option value="all">All levels</option>
                  <option value="info">Info</option>
                  <option value="warn">Warn</option>
                  <option value="error">Error</option>
                </select>
              </div>
              <Button variant="ghost" size="sm" onClick={loadLogs}><RefreshCw className="icon icon--sm" />Refresh</Button>
            </div>
          </div>
          {logs.length ? (
            <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Level</th>
                    <th>Message</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((l, idx) => (
                    <tr key={`${l.time}-${idx}`}>
                      <td data-label="Time" className="nowrap cell-mono text-muted">{fmtDate(l.time)}</td>
                      <td data-label="Level">
                        <span className={`badge ${l.level === 'error' ? 'badge--danger' : l.level === 'warn' ? 'badge--warning' : ''}`.trim()}>
                          {l.level}
                        </span>
                      </td>
                      <td data-no-label="true" className="cell-title">{l.message}</td>
                      <td data-label="Details" className="cell-mono text-muted">
                        {l.attrs ? Object.entries(l.attrs).map(([k, v]) => `${k}=${String(v)}`).join(' ') : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={<Terminal size={18} />} title="No matching log entries" text="Recent server logs appear here automatically." />
          )}
        </Card>
      ) : null}

      {tab === 'metrics' ? (
        metrics ? (
          <div className="stack">
            <div className="grid-kpi">
              <KpiTile label="Uptime" value={formatUptime(metrics.uptime_seconds)} meta={`${metrics.os}/${metrics.arch}`} accentBar />
              <KpiTile label="Heap Memory" value={`${metrics.heap_alloc_mb.toFixed(1)} MB`} meta={`Sys: ${metrics.sys_mem_mb.toFixed(1)} MB`} />
              <KpiTile label="Goroutines" value={metrics.goroutines} meta={`${metrics.cpus} CPU cores`} />
              <KpiTile label="Data Folder" value={`${metrics.data_disk_mb.toFixed(1)} MB`} meta={`Active scans: ${metrics.scans_active}`} />
            </div>
            <Card title="Runtime details">
              <KvList
                rows={[
                  ['Go version', metrics.go_version],
                  ['Platform', `${metrics.os} / ${metrics.arch}`],
                  ['Queued scans', String(metrics.scans_queued)],
                  ['Total scans', String(metrics.scans_total)],
                  ['Open findings', String(metrics.findings_open)],
                  ['Custom rule bundle', metrics.bundle_version ? <span className="mono">{metrics.bundle_version}</span> : '—'],
                ]}
              />
            </Card>
          </div>
        ) : (
          <Card><EmptyState icon={<RefreshCw size={18} />} title="Loading metrics…" /></Card>
        )
      ) : null}
    </div>
  );
}
