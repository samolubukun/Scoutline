import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Copy, Crosshair, KeyRound, Network, Plus, Radar } from 'lucide-react';
import { api, optionalApi } from '../api/client';
import {
  Alert,
  Button,
  Card,
  EmptyState,
  Field,
  KpiTile,
  Modal,
  PageHeader,
  StatusGlyph,
  Switch,
  TimeAgo,
} from '../components/Primitives';
import type { WorkerNode, WorkersResponse, WorkerToken } from '../types';
import { fmtDate, isZeroTime, platformLabel, plural, splitLines } from '../lib/format';

export function WorkersPage({
  onToast,
}: {
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [missing, setMissing] = useState(false);
  const [data, setData] = useState<WorkersResponse | null>(null);
  const [editing, setEditing] = useState<WorkerNode | null>(null);
  const [editName, setEditName] = useState('');
  const [editNets, setEditNets] = useState('');
  const [editErr, setEditErr] = useState('');
  const [addOpen, setAddOpen] = useState(false);
  const [localBusy, setLocalBusy] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const r = await optionalApi<WorkersResponse>('/api/v1/sensors');
      if (r.missing) {
        setMissing(true);
      } else {
        setData(r.data || { scanners: [] });
      }
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load scanners.');
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!(data?.scanners || []).length) return;
    const t = window.setTimeout(load, 10000);
    return () => window.clearTimeout(t);
  }, [data, load]);

  if (missing) {
    return (
      <div className="stack">
        <PageHeader title="Sensors" desc="Distributed collectors for isolated VLANs and high-throughput assessments." />
        <Card>
          <EmptyState icon={<Network size={18} />} title="Sensors unavailable" text="All assessments execute on the primary node." />
        </Card>
      </div>
    );
  }

  const list = data?.scanners || [];
  const online = list.filter((s) => s.state !== 'offline').length;
  const localScans = Boolean(data?.settings?.local_scans);

  const toggleLocal = async (next: boolean) => {
    setLocalBusy(true);
    try {
      await api('PUT', '/api/v1/sensors/settings', { local_scans: next });
      onToast('success', next ? 'Primary node execution enabled.' : 'Primary node execution paused.');
      await load();
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Could not update setting.');
    } finally {
      setLocalBusy(false);
    }
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    setEditErr('');
    try {
      await api('PUT', `/api/v1/sensors/${encodeURIComponent(editing.id)}`, {
        name: editName.trim(),
        networks: splitLines(editNets),
      });
      onToast('success', `Saved "${editName.trim()}".`);
      setEditing(null);
      await load();
    } catch (err) {
      setEditErr(err instanceof Error ? err.message : 'Could not save scanner.');
    }
  };

  const handleRemove = async (w: WorkerNode) => {
    if (!window.confirm(`Decommission sensor "${w.name}"? Its client certificate/key stops working immediately.`)) return;
    try {
      await api('DELETE', `/api/v1/sensors/${encodeURIComponent(w.id)}`);
      onToast('success', `Removed "${w.name}".`);
      if (editing?.id === w.id) setEditing(null);
      await load();
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Could not remove scanner.');
    }
  };

  return (
    <div className="stack">
      <PageHeader
        title="Sensors"
        desc="Deploy lightweight outbound-only sensors into segmented zones or scale concurrent assessments."
        actions={
          <Button variant="primary" onClick={() => setAddOpen(true)}>
            <Plus className="icon" />
            Enroll sensor
          </Button>
        }
      />

      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      {list.length > 0 ? (
        <div className="grid-kpi">
          <KpiTile label="Total sensors" value={list.length} meta={`${online} reachable`} icon={<Network size={14} />} accentBar />
          <KpiTile label="Unreachable" value={list.length - online} meta="slices reassign automatically" icon={<AlertCircle size={14} />} tone="warning" />
          <KpiTile label="Busy" value={list.filter((x) => x.state === 'busy').length} meta="executing slices" icon={<Radar size={14} />} />
          <KpiTile label="Dedicated zones" value={list.filter((x) => x.networks.length).length} meta="pinned CIDR coverage" icon={<Crosshair size={14} />} />
        </div>
      ) : null}

      <Card
        title="Enrolled sensors"
        sub={list.length ? 'Sensors establish outbound HTTPS connections with certificate pinning.' : undefined}
        flush
      >
        {list.length ? (
          <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
            <table className="table table--stack">
              <thead>
                <tr>
                  <th>Sensor</th>
                  <th>State</th>
                  <th>Assigned zones</th>
                  <th>Source IP</th>
                  <th className="num">Actions</th>
                </tr>
              </thead>
              <tbody>
                {list.map((w) => (
                  <tr key={w.id}>
                    <td data-no-label="true">
                      <div className="cell-title">{w.name}</div>
                      <span className="cell-note">
                        {[w.hostname, platformLabel(w.os, w.arch), w.version ? `v${w.version}` : null].filter(Boolean).join(' · ')}
                      </span>
                    </td>
                    <td data-label="State">
                      <StatusGlyph
                        kind={w.state === 'ready' ? 'resolved' : w.state === 'busy' ? 'in_progress' : 'failed'}
                        label={w.state === 'ready' ? 'Ready' : w.state === 'busy' ? 'Scanning' : 'Offline'}
                      />
                      <span className="cell-note">
                        {w.state === 'offline' ? (
                          isZeroTime(w.last_seen) ? 'never connected' : <>last seen <TimeAgo value={w.last_seen} /></>
                        ) : (
                          `${w.running ? `${plural(w.running, 'part', 'parts')} active · ` : ''}${plural(w.slots || 1, 'slot', 'slots')}`
                        )}
                      </span>
                    </td>
                    <td data-label="Networks">
                      {w.networks.length ? (
                        <div className="stack-sm">
                          {w.networks.map((n) => (
                            <span key={n} className="cell-mono">
                              {n}{' '}
                              <span className="text-subtle" style={{ fontFamily: 'var(--font-sans)', fontSize: 'var(--fs-xs)' }}>
                                {w.reach?.[n] === 'routed' ? '· routed' : '· local'}
                              </span>
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-muted">Shared pool</span>
                      )}
                    </td>
                    <td data-label="Source IP" className="cell-mono nowrap">{w.from || '—'}</td>
                    <td data-label="Actions" className="num nowrap">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setEditing(w);
                          setEditName(w.name);
                          setEditNets(w.networks.join('\n'));
                          setEditErr('');
                        }}
                      >
                        Edit
                      </Button>
                      <Button variant="ghost" size="sm" onClick={() => handleRemove(w)}>Remove</Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            icon={<Network size={18} />}
            title="No remote sensors enrolled"
            text="Assessments currently execute locally on the primary node. Enroll a sensor to reach isolated segments."
            action={
              <Button variant="primary" onClick={() => setAddOpen(true)}>
                <Plus className="icon" />
                Enroll sensor
              </Button>
            }
          />
        )}
      </Card>

      {editing ? (
        <Card title={`Edit ${editing.name}`}>
          <form className="form-stack" onSubmit={handleSaveEdit}>
            {editErr ? <Alert tone="danger"><p>{editErr}</p></Alert> : null}
            <Field label="Name" htmlFor="edit-worker-name">
              <input
                id="edit-worker-name"
                type="text"
                className="input"
                required
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
              />
            </Field>
            <Field
              label="Networks (zone)"
              htmlFor="edit-worker-nets"
              hint="Optional CIDRs inside Scope. Leave empty to join the shared worker pool."
            >
              <textarea
                id="edit-worker-nets"
                className="textarea textarea--mono"
                rows={4}
                spellCheck={false}
                placeholder={'10.20.0.0/16\n192.168.50.0/24'}
                value={editNets}
                onChange={(e) => setEditNets(e.target.value)}
              />
            </Field>
            <div className="form-actions">
              <Button type="submit" variant="primary">Save</Button>
              <Button variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
            </div>
          </form>
        </Card>
      ) : null}

      <Card title="Primary node">
        <div className="form-stack">
          <Switch
            checked={localScans}
            disabled={localBusy}
            onChange={toggleLocal}
            label="Execute assessments on primary node"
            hint="Participates in the shared pool for ranges not pinned to a dedicated sensor."
          />
          <p className="hint">
            Correlation runs centrally against local advisory feeds, keeping remote sensors air-gapped from external endpoints.
          </p>
        </div>
      </Card>

      {addOpen && data ? (
        <AddWorkerModal
          data={data}
          onClose={() => {
            setAddOpen(false);
            load();
          }}
        />
      ) : null}
    </div>
  );
}

function CommandBlock({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="snippet-card">
      <pre>{text}</pre>
      <div className="snippet-card__bar">
        <Button variant="ghost" size="sm" onClick={copy}>
          <Copy className="icon icon--sm" />
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </div>
    </div>
  );
}

function AddWorkerModal({ data, onClose }: { data: WorkersResponse; onClose: () => void }) {
  const srv = data.server || {};
  const defaultUrl =
    data.settings?.server_url ||
    (/^https:\/\/(localhost|127\.|\[::1\])/.test(window.location.origin) ? '' : window.location.origin);

  const [url, setUrl] = useState(defaultUrl);
  const [platform, setPlatform] = useState<'linux' | 'windows'>(srv.os === 'windows' ? 'windows' : 'linux');
  const [token, setToken] = useState<WorkerToken | null>(null);
  const [joined, setJoined] = useState<WorkerNode | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const generate = async () => {
    setError('');
    setBusy(true);
    try {
      const made = await api<WorkerToken>('POST', '/api/v1/sensors/tokens', { server_url: url.trim() });
      setToken(made);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not create join token.');
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (!token || (joined && joined.state !== 'offline')) return;
    const t = window.setInterval(async () => {
      try {
        const res = await api<WorkersResponse>('GET', '/api/v1/sensors');
        const tok = (res.tokens || []).find((x) => x.id === token.id);
        if (tok?.used_by) {
          const w = (res.scanners || []).find((x) => x.id === tok.used_by);
          if (w) setJoined(w);
        }
      } catch {
        // Keep polling.
      }
    }, 2000);
    return () => window.clearInterval(t);
  }, [token, joined]);

  const needsBin = platform === 'linux' ? token?.lines.linux_needs_program : token?.lines.windows_needs_program;

  return (
    <Modal
      title="Enroll sensor"
      desc="Execute the enrollment command on the target host to register and run the sensor service."
      wide
      onClose={onClose}
      footer={<Button variant="secondary" onClick={onClose}>Close</Button>}
    >
      {srv.loopback ? (
        <Alert tone="warning">
          <p>
            This server is listening on loopback only. Restart with <code>--listen :8443</code> so remote scanners can connect.
          </p>
        </Alert>
      ) : null}

      <div className="grid-2">
        <Field label="Server address reachable by scanner" htmlFor="aw-url" hint="Include https:// and port.">
          <input
            id="aw-url"
            type="url"
            className="input mono"
            placeholder="https://scoutline.example.com:8443"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </Field>
        <Field label="Target OS">
          <div className="seg" role="radiogroup" aria-label="Target operating system">
            <button type="button" role="radio" aria-checked={platform === 'linux'} onClick={() => setPlatform('linux')}>
              Linux
            </button>
            <button type="button" role="radio" aria-checked={platform === 'windows'} onClick={() => setPlatform('windows')}>
              Windows
            </button>
          </div>
          <p className="hint">{platform === 'linux' ? 'Requires systemd.' : 'Windows Server 2019+ or Windows 10/11.'}</p>
        </Field>
      </div>

      {!token ? (
        <>
          {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}
          <div className="form-actions">
            <Button variant="primary" disabled={busy} onClick={generate}>
              <KeyRound className="icon" />
              {busy ? 'Generating…' : 'Create enrollment command'}
            </Button>
            <span className="hint">Single-use token · expires in 60 minutes.</span>
          </div>
        </>
      ) : (
        <div className="stack">
          {needsBin ? (
            <Alert tone="warning">
              <p>
                Copy the {platform === 'windows' ? 'Windows' : 'Linux'} binary ({srv.version || 'matching version'}) to the target host first, then run this command from that folder.
              </p>
            </Alert>
          ) : null}
          <CommandBlock text={platform === 'windows' ? token.lines.windows : token.lines.linux} />
          <p className="hint">Expires {fmtDate(token.expires)}. Do not share this single-use token.</p>
          <details>
            <summary style={{ cursor: 'pointer', fontSize: 'var(--fs-sm)', fontWeight: 500 }}>Manual / non-service command</summary>
            <div style={{ marginTop: 8 }}>
              <CommandBlock text={token.lines.manual} />
            </div>
          </details>
          {joined ? (
            <Alert tone={joined.state === 'offline' ? 'warning' : 'success'}>
              <p>
                <b>{joined.name}</b> {joined.state === 'offline' ? 'registered; awaiting initial check-in.' : 'is online and accepting work.'}
              </p>
            </Alert>
          ) : (
            <div className="row text-muted" style={{ fontSize: 'var(--fs-sm)' }}>
              <span className="pulse-dot" data-state="busy" />
              <span>Awaiting sensor check-in…</span>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
