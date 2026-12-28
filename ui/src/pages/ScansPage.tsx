import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Ban, BookmarkPlus, CalendarClock, Play, Radar, Trash2 } from 'lucide-react';
import { api, optionalApi } from '../api/client';
import {
  Alert,
  Button,
  Card,
  CheckField,
  EmptyState,
  Field,
  PageHeader,
  Pagination,
  ScanStateBadge,
  Switch,
  TimeAgo,
} from '../components/Primitives';
import type {
  CatalogCheck,
  Credential,
  ScanProfile,
  ScanRecord,
  ScanSchedule,
  ScopeConfig,
  WorkersResponse,
} from '../types';
import { ACTIVE_SCAN_STATUSES, duration, fmtDate, plural, splitLines } from '../lib/format';

export function ScanProgressBar({ scan }: { scan: ScanRecord }) {
  if (scan.status === 'queued') return <span className="cell-note">Waiting to start</span>;
  if (!ACTIVE_SCAN_STATUSES.has(scan.status)) return null;
  const all = Number(scan.probes_all) || 0;
  const done = Number(scan.probes_done) || 0;
  if (all <= 0) return <span className="cell-note">Preparing…</span>;
  const pctVal = Math.floor((done / all) * 100);
  return (
    <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pctVal}>
      <div className="progress__track">
        <div className="progress__fill" style={{ width: `${pctVal}%` }} />
      </div>
      <span className="progress__text">
        {pctVal}% · {done.toLocaleString()} of {all.toLocaleString()} probes
      </span>
    </div>
  );
}

export function ScansPage({
  focusNew,
  onToast,
  onRefreshShell,
}: {
  focusNew?: boolean;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
  onRefreshShell: () => void;
}) {
  const [tab, setTab] = useState<'scan' | 'profiles' | 'schedules'>('scan');
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [scope, setScope] = useState<ScopeConfig | null>(null);
  const [creds, setCreds] = useState<{ data?: Credential[]; missing?: boolean }>({});
  const [fleet, setFleet] = useState<WorkersResponse | null>(null);
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [checksCatalog, setChecksCatalog] = useState<CatalogCheck[]>([]);
  const [page, setPage] = useState(1);
  const [error, setError] = useState('');

  // Form fields
  const [targets, setTargets] = useState('');
  const [skip, setSkip] = useState('');
  const [network, setNetwork] = useState('');
  const [portMode, setPortMode] = useState<'top' | 'custom'>('top');
  const [customPorts, setCustomPorts] = useState('');
  const [gentle, setGentle] = useState(false);
  const [passive, setPassive] = useState(false);
  const [selectedCreds, setSelectedCreds] = useState<string[]>([]);
  const [scannerId, setScannerId] = useState('');
  const [disabledChecks, setDisabledChecks] = useState<string[]>([]);
  const [checkQuery, setCheckQuery] = useState('');
  const [profileName, setProfileName] = useState('');
  const [formErr, setFormErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Schedule form
  const [schName, setSchName] = useState('');
  const [schProfile, setSchProfile] = useState('');
  const [schInterval, setSchInterval] = useState('1440');

  const targetsRef = useRef<HTMLTextAreaElement>(null);

  const loadAll = useCallback(async () => {
    try {
      const [sn, sc, cr, fl, pf, sh, ck] = await Promise.all([
        api<ScanRecord[]>('GET', '/api/v1/assessments'),
        api<ScopeConfig>('GET', '/api/v1/boundaries'),
        optionalApi<Credential[]>('/api/v1/credentials'),
        optionalApi<WorkersResponse>('/api/v1/sensors'),
        api<ScanProfile[]>('GET', '/api/v1/presets'),
        api<ScanSchedule[]>('GET', '/api/v1/schedules'),
        api<CatalogCheck[]>('GET', '/api/v1/detections/checks'),
      ]);
      setScans(sn || []);
      setScope(sc);
      setCreds(cr);
      setFleet(fl.data || null);
      setProfiles(pf || []);
      setSchedules(sh || []);
      setChecksCatalog(ck || []);
      if (!schProfile && (pf || []).length) setSchProfile(pf[0].id);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load scans.');
    }
  }, [schProfile]);

  const refreshScans = useCallback(async () => {
    try {
      const sn = await api<ScanRecord[]>('GET', '/api/v1/assessments');
      setScans(sn || []);
      onRefreshShell();
    } catch {
      // Keep last state.
    }
  }, [onRefreshShell]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (focusNew && targetsRef.current) {
      setTab('scan');
      targetsRef.current.scrollIntoView({ block: 'center' });
      targetsRef.current.focus();
    }
  }, [focusNew]);

  useEffect(() => {
    if (!scans.some((s) => ACTIVE_SCAN_STATUSES.has(s.status))) return;
    const t = window.setTimeout(refreshScans, 2000);
    return () => window.clearTimeout(t);
  }, [scans, refreshScans]);

  const noScope = !scope || !(scope.networks || []).length;
  const scanners = fleet?.scanners || [];

  const applyProfile = (p: ScanProfile) => {
    setTargets((p.targets || []).join('\n'));
    setSkip((p.skip || []).join('\n'));
    setNetwork(p.network || '');
    if (!p.ports || p.ports === 'top') {
      setPortMode('top');
      setCustomPorts('');
    } else {
      setPortMode('custom');
      setCustomPorts(p.ports);
    }
    setGentle(Boolean(p.gentle));
    setPassive(Boolean(p.passive));
    setSelectedCreds(p.credentials || []);
    setScannerId(p.scanner || '');
    setDisabledChecks(p.disabled_checks || []);
    setProfileName(p.name);
    setTab('scan');
    onToast('info', `Loaded profile "${p.name}".`);
  };

  const buildPayload = () => {
    const t = splitLines(targets);
    const ports = portMode === 'custom' ? customPorts.replace(/\s+/g, '') : 'top';
    const body: Record<string, unknown> = {
      targets: t,
      ports,
      skip: splitLines(skip),
      gentle,
      passive,
      network: network.trim(),
    };
    if (selectedCreds.length) body.credentials = selectedCreds;
    if (scannerId) body.scanner = scannerId;
    if (disabledChecks.length) body.disabled_checks = disabledChecks;
    return { t, ports, body };
  };

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormErr('');
    const { t, ports, body } = buildPayload();
    if (!t.length) {
      setFormErr('Enter at least one target address, range, or host name.');
      targetsRef.current?.focus();
      return;
    }
    if (portMode === 'custom' && !ports) {
      setFormErr('Enter custom ports or switch back to Common ports.');
      return;
    }
    setSubmitting(true);
    try {
      await api('POST', '/api/v1/assessments', body);
      onToast('success', `Scan queued for ${plural(t.length, 'target', 'targets')}.`);
      setTargets('');
      setSkip('');
      await refreshScans();
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : 'Could not start scan.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveProfile = async () => {
    setFormErr('');
    const name = profileName.trim();
    if (!name) {
      setFormErr('Enter a profile name before saving.');
      return;
    }
    const { t, ports, body } = buildPayload();
    if (!t.length) {
      setFormErr('Enter at least one target for the profile.');
      return;
    }
    if (portMode === 'custom' && !ports) {
      setFormErr('Enter custom ports or switch back to Common ports.');
      return;
    }
    try {
      await api('POST', '/api/v1/presets', { ...body, name });
      onToast('success', `Saved profile "${name}".`);
      setProfileName('');
      await loadAll();
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : 'Could not save profile.');
    }
  };

  const handleRunProfile = async (p: ScanProfile) => {
    try {
      await api('POST', `/api/v1/presets/${encodeURIComponent(p.id)}/run`, {});
      onToast('success', `Queued scan from profile "${p.name}".`);
      setTab('scan');
      await refreshScans();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not start profile scan.');
    }
  };

  const handleDeleteProfile = async (p: ScanProfile) => {
    if (!window.confirm(`Delete profile "${p.name}"?`)) return;
    try {
      await api('DELETE', `/api/v1/presets/${encodeURIComponent(p.id)}`);
      onToast('success', `Deleted "${p.name}".`);
      await loadAll();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not delete profile.');
    }
  };

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('POST', '/api/v1/schedules', {
        name: schName.trim(),
        profile_id: schProfile,
        interval_minutes: Number(schInterval),
        enabled: true,
      });
      setSchName('');
      onToast('success', 'Schedule created.');
      await loadAll();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not create schedule.');
    }
  };

  const toggleSchedule = async (sc: ScanSchedule, enabled: boolean) => {
    try {
      await api('PUT', `/api/v1/schedules/${encodeURIComponent(sc.id)}`, { ...sc, enabled });
      await loadAll();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not update schedule.');
    }
  };

  const deleteSchedule = async (sc: ScanSchedule) => {
    if (!window.confirm(`Delete schedule "${sc.name}"?`)) return;
    try {
      await api('DELETE', `/api/v1/schedules/${encodeURIComponent(sc.id)}`);
      onToast('success', `Deleted "${sc.name}".`);
      await loadAll();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not delete schedule.');
    }
  };

  const stopScan = async (id: string) => {
    try {
      await api('POST', `/api/v1/assessments/${encodeURIComponent(id)}/stop`, {});
      await refreshScans();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not stop scan.');
    }
  };

  const visibleChecks = useMemo(() => {
    const q = checkQuery.trim().toLowerCase();
    return checksCatalog.filter((c) => !q || c.id.toLowerCase().includes(q) || c.title.toLowerCase().includes(q));
  }, [checksCatalog, checkQuery]);

  const pageSize = 25;
  const pageRows = scans.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="stack">
      <PageHeader
        title="Assessments"
        desc="Launch targeted runs, reuse saved presets, and schedule recurring collections."
      />
      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      <div className="tabs" role="tablist">
        <button type="button" role="tab" className="tab" aria-selected={tab === 'scan'} onClick={() => setTab('scan')}>
          Run & History
        </button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'profiles'} onClick={() => setTab('profiles')}>
          Presets ({profiles.length})
        </button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'schedules'} onClick={() => setTab('schedules')}>
          Schedules ({schedules.length})
        </button>
      </div>

      {tab === 'scan' ? (
        <>
          <Card title="New assessment" sub="Non-destructive probes only — no exploitation or credential guessing.">
            <form className="form-stack" onSubmit={handleStart}>
              {noScope ? (
                <Alert tone="warning">
                  <p>Define authorized IP ranges before launching an assessment. <a href="#/boundaries">Configure Boundaries</a></p>
                </Alert>
              ) : null}
              {formErr ? <Alert tone="danger"><p>{formErr}</p></Alert> : null}

              <div className="grid-2">
                <div className="form-stack">
                  <Field label="Targets" htmlFor="scan-targets" hint="One per line: IPs, CIDRs, or hostnames permitted by Boundaries.">
                    <textarea
                      ref={targetsRef}
                      id="scan-targets"
                      className="textarea textarea--mono"
                      rows={4}
                      spellCheck={false}
                      placeholder={'10.20.1.0/24\n10.20.2.15\napi.corp.local'}
                      value={targets}
                      onChange={(e) => setTargets(e.target.value)}
                    />
                  </Field>

                  <Field label="Exclusions" htmlFor="scan-skip" hint="Optional addresses or ranges to bypass.">
                    <textarea
                      id="scan-skip"
                      className="textarea textarea--mono"
                      rows={2}
                      spellCheck={false}
                      placeholder="10.20.1.1"
                      value={skip}
                      onChange={(e) => setSkip(e.target.value)}
                    />
                  </Field>

                  <Field label="Segment label" htmlFor="scan-net">
                    <input id="scan-net" type="text" className="input" placeholder="Branch VLAN 20" value={network} onChange={(e) => setNetwork(e.target.value)} />
                  </Field>

                  {scanners.length > 0 ? (
                    <Field label="Assigned sensor" htmlFor="scan-worker">
                      <select id="scan-worker" className="select" value={scannerId} onChange={(e) => setScannerId(e.target.value)}>
                        <option value="">Auto-route by zone</option>
                        <option value="local">Primary node</option>
                        {scanners.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.name}{s.state === 'offline' ? ' · unreachable' : ''}
                          </option>
                        ))}
                      </select>
                    </Field>
                  ) : null}
                </div>

                <div className="form-stack">
                  <Field label="Port profile" htmlFor="scan-ports">
                    <select id="scan-ports" className="select" value={portMode} onChange={(e) => setPortMode(e.target.value as 'top' | 'custom')}>
                      <option value="top">Standard ports</option>
                      <option value="custom">Custom list</option>
                    </select>
                  </Field>

                  {portMode === 'custom' ? (
                    <Field label="Custom ports" htmlFor="scan-ports-custom">
                      <input id="scan-ports-custom" type="text" className="input mono" placeholder="22,443,5432,8080-8443" value={customPorts} onChange={(e) => setCustomPorts(e.target.value)} />
                    </Field>
                  ) : null}

                  <CheckField label="Low-impact rate" hint="Serial connection pacing capped at 20 req/s for sensitive assets." checked={gentle} onChange={setGentle} />
                  <CheckField label="Banner-only mode" hint="Skip active follow-up verification checks." checked={passive} onChange={setPassive} />

                  <fieldset className="fieldset">
                    <legend className="label">Authenticated inventory (optional)</legend>
                    {creds.missing ? (
                      <p className="hint">Credentialed audits disabled in this build.</p>
                    ) : (creds.data || []).length > 0 ? (
                      <div className="stack-sm">
                        {(creds.data || []).map((c) => (
                          <CheckField
                            key={c.id}
                            label={`${c.name} · ${c.kind === 'winrm' ? 'WinRM' : 'SSH'} · ${c.username}`}
                            checked={selectedCreds.includes(c.id)}
                            onChange={(on) => setSelectedCreds((prev) => (on ? [...prev, c.id] : prev.filter((id) => id !== c.id)))}
                          />
                        ))}
                      </div>
                    ) : (
                      <p className="hint">No credentials stored. <a href="#/credentials">Enroll credential</a></p>
                    )}
                  </fieldset>

                  <details>
                    <summary style={{ cursor: 'pointer', fontSize: 'var(--fs-sm)', fontWeight: 500 }}>
                      Check selection {disabledChecks.length ? `(${disabledChecks.length} disabled)` : '(all enabled)'}
                    </summary>
                    <div className="stack-sm" style={{ marginTop: 8 }}>
                      <input type="search" className="input" placeholder="Filter checks…" value={checkQuery} onChange={(e) => setCheckQuery(e.target.value)} />
                      <div style={{ maxHeight: 170, overflowY: 'auto', padding: 8, background: 'var(--sunken)', borderRadius: 'var(--r-md)' }} className="stack-sm">
                        {visibleChecks.slice(0, 60).map((c) => {
                          const enabled = !disabledChecks.includes(c.id);
                          return (
                            <CheckField
                              key={c.id}
                              label={`${c.title} (${c.active ? 'active' : 'passive'})`}
                              checked={enabled}
                              onChange={(on) =>
                                setDisabledChecks((prev) => (on ? prev.filter((x) => x !== c.id) : [...prev, c.id]))
                              }
                            />
                          );
                        })}
                      </div>
                    </div>
                  </details>
                </div>
              </div>

              <div className="form-actions" style={{ justifyContent: 'space-between' }}>
                <Button type="submit" variant="primary" disabled={noScope || submitting}>
                  <Play className="icon" />
                  {submitting ? 'Queuing…' : 'Launch assessment'}
                </Button>
                <div className="row">
                  <input
                    type="text"
                    className="input"
                    style={{ width: 180 }}
                    placeholder="Preset name…"
                    value={profileName}
                    onChange={(e) => setProfileName(e.target.value)}
                  />
                  <Button variant="secondary" onClick={handleSaveProfile}>
                    <BookmarkPlus className="icon icon--sm" />
                    Save preset
                  </Button>
                </div>
              </div>
            </form>
          </Card>

          <Card title="Execution history" sub="Most recent runs first; active jobs poll automatically." flush>
            {scans.length === 0 ? (
              <EmptyState icon={<Radar size={18} />} title="No assessments yet" text="Launch your first assessment above." />
            ) : (
              <>
                <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
                  <table className="table table--stack">
                    <thead>
                      <tr>
                        <th>Started</th>
                        <th>Targets</th>
                        <th>Status</th>
                        <th className="num">Assets</th>
                        <th className="num">Ports</th>
                        <th className="num">Exposures</th>
                        <th className="num">KEV</th>
                        <th>Duration</th>
                        <th className="num">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pageRows.map((sc) => {
                        const targetsStr = (sc.request?.targets || []).join(', ');
                        return (
                          <tr key={sc.id}>
                            <td data-no-label="true" className="nowrap">
                              <a href={`#/assessments/${encodeURIComponent(sc.id)}`}>{fmtDate(sc.created)}</a>
                              <span className="cell-note">{sc.request?.network ? `${sc.request.network} · ` : ''}by {sc.by || '—'}</span>
                            </td>
                            <td data-label="Targets" className="cell-mono" title={targetsStr}>
                              {targetsStr.length > 56 ? `${targetsStr.slice(0, 56)}…` : targetsStr}
                            </td>
                            <td data-label="Status">
                              <ScanStateBadge status={sc.status} />
                              <ScanProgressBar scan={sc} />
                              {sc.error ? <span className="cell-note" data-tone={sc.status === 'failed' ? 'danger' : 'warning'}>{sc.error}</span> : null}
                            </td>
                            <td data-label="Hosts" className="num">{sc.hosts ?? 0}</td>
                            <td data-label="Ports" className="num">{sc.open_ports ?? 0}</td>
                            <td data-label="Findings" className="num">{sc.findings ?? 0}</td>
                            <td data-label="KEV" className="num">{sc.kev ? <span className="badge badge--danger">{sc.kev}</span> : <span className="text-subtle">0</span>}</td>
                            <td data-label="Duration" className="nowrap text-muted">{duration(sc.started, sc.finished)}</td>
                            <td data-label="Actions" className="num">
                              {sc.status === 'queued' || sc.status === 'running' ? (
                                <Button variant="ghost" size="sm" onClick={() => stopScan(sc.id)}>
                                  <Ban className="icon icon--sm" />
                                  Stop
                                </Button>
                              ) : null}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <Pagination total={scans.length} page={page} pageSize={pageSize} onPage={setPage} />
              </>
            )}
          </Card>
        </>
      ) : null}

      {tab === 'profiles' ? (
        <Card title="Saved scan profiles" sub="Reusable presets for quick runs and automated schedules." flush>
          {profiles.length ? (
            <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
              <table className="table table--stack">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Targets</th>
                    <th>Ports</th>
                    <th>Options</th>
                    <th className="num">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.map((p) => (
                    <tr key={p.id}>
                      <td data-no-label="true" className="cell-title">{p.name}</td>
                      <td data-label="Targets" className="cell-mono">{(p.targets || []).join(', ')}</td>
                      <td data-label="Ports" className="cell-mono">{p.ports || 'top'}</td>
                      <td data-label="Options">
                        <div className="row" style={{ gap: 4 }}>
                          {p.gentle ? <span className="badge">Gentle</span> : null}
                          {p.passive ? <span className="badge">Passive</span> : null}
                          {p.disabled_checks?.length ? <span className="badge badge--warning">{p.disabled_checks.length} off</span> : null}
                        </div>
                      </td>
                      <td data-label="Actions" className="num nowrap">
                        <Button variant="primary" size="sm" onClick={() => handleRunProfile(p)}>Run</Button>
                        <Button variant="ghost" size="sm" onClick={() => applyProfile(p)}>Load</Button>
                        <Button variant="ghost" size="sm" onClick={() => handleDeleteProfile(p)} aria-label={`Delete ${p.name}`}>
                          <Trash2 className="icon icon--sm" />
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              icon={<BookmarkPlus size={18} />}
              title="No saved profiles yet"
              text="Fill out the New scan form and click Save profile to reuse it here or schedule it."
            />
          )}
        </Card>
      ) : null}

      {tab === 'schedules' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <Card title="Recurring schedules" sub="Evaluated automatically while Scoutline is running." flush>
            {schedules.length ? (
              <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Interval</th>
                      <th>Next run</th>
                      <th>Enabled</th>
                      <th className="num">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {schedules.map((sc) => (
                      <tr key={sc.id}>
                        <td data-no-label="true">
                          <div className="cell-title">{sc.name}</div>
                          {sc.last_error ? <span className="cell-note" data-tone="danger">{sc.last_error}</span> : null}
                        </td>
                        <td data-label="Interval" className="num">{sc.interval_minutes}m</td>
                        <td data-label="Next run" className="text-muted"><TimeAgo value={sc.next_run} /></td>
                        <td data-label="Enabled">
                          <Switch label="" checked={sc.enabled} onChange={(on) => toggleSchedule(sc, on)} />
                        </td>
                        <td data-label="Actions" className="num">
                          <Button variant="ghost" size="sm" onClick={() => deleteSchedule(sc)} aria-label={`Delete ${sc.name}`}>
                            <Trash2 className="icon icon--sm" />
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={<CalendarClock size={18} />} title="No schedules configured" text="Create a saved profile first, then schedule it on the right." />
            )}
          </Card>

          <Card title="Add schedule">
            <form className="form-stack" onSubmit={handleSaveSchedule}>
              <Field label="Schedule name" htmlFor="sch-name">
                <input id="sch-name" type="text" className="input" required placeholder="Nightly LAN sweep" value={schName} onChange={(e) => setSchName(e.target.value)} />
              </Field>
              <Field label="Scan profile" htmlFor="sch-prof">
                <select id="sch-prof" className="select" required value={schProfile} onChange={(e) => setSchProfile(e.target.value)}>
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>{p.name}</option>
                  ))}
                </select>
              </Field>
              <Field label="Interval (minutes)" htmlFor="sch-int" hint="60 = hourly, 1440 = daily, 10080 = weekly (min 15m).">
                <input id="sch-int" type="number" className="input" min={15} max={43200} required value={schInterval} onChange={(e) => setSchInterval(e.target.value)} />
              </Field>
              <Button type="submit" variant="primary" disabled={!profiles.length}>
                <CalendarClock className="icon" />
                Create schedule
              </Button>
            </form>
          </Card>
        </div>
      ) : null}
    </div>
  );
}
