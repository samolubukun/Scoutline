import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Copy,
  ExternalLink,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api/client';
import {
  Alert,
  Button,
  Callout,
  Card,
  Chip,
  ConfidenceText,
  CveLink,
  EmptyState,
  Field,
  FindingStateBadge,
  KpiTile,
  KvList,
  PageHeader,
  RiskMeter,
  SeverityMeter,
  TimeAgo,
} from '../components/Primitives';
import type { Finding, FindingState } from '../types';
import {
  cap,
  CONFIDENCE_INFO,
  fmtDate,
  hostPort,
  isZeroTime,
  pct,
  plural,
  STATE_LABEL,
} from '../lib/format';

function copyCurrentLink(onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void) {
  navigator.clipboard
    .writeText(window.location.href)
    .then(() => onToast('success', 'Link copied to clipboard.'))
    .catch(() => onToast('warning', 'Copy the URL from your browser address bar.'));
}

export function ExposureDetailPage({
  id,
  onToast,
  onRefreshShell,
}: {
  id: string;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
  onRefreshShell: () => void;
}) {
  const [all, setAll] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const list = (await api<Finding[]>('GET', '/api/v1/exposures?state=all')) || [];
      setAll(list);
      const match = list.find((f) => f.id === id);
      if (match) setNote(match.note || '');
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load exposure.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  const finding = useMemo(() => all.find((f) => f.id === id) || null, [all, id]);
  const related = useMemo(() => {
    if (!finding) return [];
    return all
      .filter((f) => f.id !== finding.id && ((finding.cve && f.cve === finding.cve) || f.title === finding.title))
      .sort((a, b) => b.risk_score - a.risk_score);
  }, [all, finding]);

  const applyState = async (state: FindingState) => {
    if (!finding) return;
    setBusy(true);
    try {
      await api('POST', '/api/v1/exposures/state', { ID: finding.id, State: state, Note: note });
      onToast('success', state === 'open' ? 'Exposure restored to active.' : `Marked as ${STATE_LABEL[state].toLowerCase()}.`);
      onRefreshShell();
      await load();
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Could not update exposure.');
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="stack">
        <PageHeader title="Exposure details" actions={<Button variant="secondary" href="#/exposures"><ArrowLeft className="icon icon--sm" />All exposures</Button>} />
        <Card><EmptyState icon={<ShieldAlert size={18} />} title="Loading exposure…" /></Card>
      </div>
    );
  }

  if (error || !finding) {
    return (
      <div className="stack">
        <PageHeader title="Exposure not found" actions={<Button variant="secondary" href="#/exposures"><ArrowLeft className="icon icon--sm" />All exposures</Button>} />
        <Alert tone="danger"><p>{error || `No exposure matched ID "${id}".`}</p></Alert>
      </div>
    );
  }

  const hostLabel = finding.ip && finding.host && finding.ip !== finding.host ? `${finding.host} (${finding.ip})` : finding.host || finding.ip || '—';

  return (
    <div className="stack">
      <PageHeader
        title={finding.title || '(untitled)'}
        desc={
          <div className="row" style={{ gap: 8, marginTop: 4 }}>
            <Chip kind="host">{hostPort(finding)}</Chip>
            {finding.cve ? (
              <a href={`#/cve/${encodeURIComponent(finding.cve)}`} className="chip" style={{ textDecoration: 'none' }}>
                {finding.cve}
              </a>
            ) : null}
            <FindingStateBadge state={finding.state} />
          </div>
        }
        actions={
          <div className="row">
            <Button variant="ghost" size="sm" onClick={() => copyCurrentLink(onToast)}>
              <Copy className="icon icon--sm" />
              Copy link
            </Button>
            {finding.cve ? (
              <Button variant="secondary" size="sm" href={`#/cve/${encodeURIComponent(finding.cve)}`}>
                View CVE breakdown
              </Button>
            ) : null}
            <Button variant="secondary" href="#/exposures">
              <ArrowLeft className="icon icon--sm" />
              Exposures
            </Button>
          </div>
        }
      />

      <div className="grid-kpi">
        <KpiTile
          label="Risk score"
          value={`${Math.round(Number(finding.risk_score) || 0)} / 100`}
          meta="composite priority"
          icon={<ShieldAlert size={14} />}
          tone={finding.risk_score >= 70 ? 'critical' : finding.risk_score >= 40 ? 'warning' : undefined}
          accentBar
        />
        <KpiTile
          label="Severity"
          value={finding.cvss ? `CVSS ${Number(finding.cvss).toFixed(1)}` : cap(finding.severity)}
          meta={cap(finding.severity)}
          icon={<AlertTriangle size={14} />}
          tone={finding.severity === 'critical' || finding.severity === 'high' ? 'critical' : undefined}
        />
        <KpiTile
          label="Exploit signal"
          value={finding.kev ? 'KEV' : Number(finding.epss) > 0 ? pct(finding.epss) : '—'}
          meta={finding.kev ? (finding.known_ransomware ? 'ransomware linked' : 'active exploitation') : Number(finding.epss) > 0 ? 'EPSS 30-day probability' : 'not listed'}
          icon={<Activity size={14} />}
          tone={finding.kev ? 'critical' : Number(finding.epss) >= 0.1 ? 'warning' : undefined}
        />
        <KpiTile
          label="Related instances"
          value={related.length + 1}
          meta={plural(related.length, 'other instance', 'other instances')}
          icon={<Server size={14} />}
        />
      </div>

      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="stack">
          {finding.note && finding.state !== 'open' ? (
            <Callout title="Current triage note">{finding.note}</Callout>
          ) : null}

          <Card title="Remediation" sub="Recommended guidance for resolving this exposure.">
            <p style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-2)', lineHeight: 1.6 }}>
              {finding.remediation || 'No specific remediation guidance was attached to this detection.'}
            </p>
          </Card>

          {finding.attack && finding.attack.length > 0 ? (
            <Card title="MITRE ATT&CK mapping" sub="Relevant Enterprise tactics and techniques linked to this exposure.">
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {finding.attack.map((tc) => (
                  <a
                    key={tc.id}
                    href={tc.url}
                    target="_blank"
                    rel="noreferrer"
                    className="badge"
                    style={{ textDecoration: 'none', gap: 6, height: 'auto', padding: '5px 9px' }}
                  >
                    <span className="mono" style={{ fontWeight: 600, color: 'var(--accent)' }}>{tc.id}</span>
                    <span>{tc.name}</span>
                    <span className="text-subtle">· {tc.tactic}</span>
                  </a>
                ))}
              </div>
            </Card>
          ) : null}

          {finding.evidence ? (
            <Card title="Observed evidence" sub="Raw output captured during the assessment.">
              <pre className="code-block">{finding.evidence}</pre>
            </Card>
          ) : null}

          <Card
            title="Other affected instances"
            sub={related.length ? `Matching ${finding.cve || 'detection title'} across your environment.` : 'Only observed on this asset.'}
            flush
          >
            {related.length ? (
              <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Asset</th>
                      <th>Status</th>
                      <th className="num">Risk</th>
                      <th className="num">Last observed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {related.map((r) => (
                      <tr key={r.id}>
                        <td data-no-label="true">
                          <a href={`#/exposure/${encodeURIComponent(r.id)}`} className="mono" style={{ fontWeight: 600 }}>
                            {hostPort(r)}
                          </a>
                        </td>
                        <td data-label="Status"><FindingStateBadge state={r.state} /></td>
                        <td data-label="Risk" className="num"><RiskMeter score={r.risk_score} /></td>
                        <td data-label="Last observed" className="num nowrap text-muted"><TimeAgo value={r.last_seen} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={<CheckCircle2 size={18} />} title="No other instances" text="This exposure is isolated to a single endpoint." />
            )}
          </Card>
        </div>

        <div className="stack">
          <Card title="Metadata">
            <KvList
              rows={[
                ['Exposure ID', <span className="mono">{finding.id}</span>],
                ['Asset', <a href={`#/assets/${encodeURIComponent(finding.ip || finding.host || '')}`} className="mono">{hostLabel}</a>],
                ['Port', Number(finding.port) === 0 ? 'Host-level' : String(finding.port)],
                ['Software', [finding.product, finding.product_version].filter(Boolean).join(' ')],
                ['CVE', finding.cve ? <CveLink cve={finding.cve} /> : ''],
                finding.kev ? ['CISA due date', finding.kev_due || '—'] : null,
                Number(finding.epss) > 0 ? ['EPSS percentile', finding.epss_percentile ? `Top ${pct(1 - finding.epss_percentile)}` : '—'] : null,
                ['Confidence', <span><ConfidenceText confidence={finding.confidence} />{finding.confidence && CONFIDENCE_INFO[finding.confidence] ? <span className="cell-note">{CONFIDENCE_INFO[finding.confidence][1]}</span> : null}</span>],
                finding.cpe ? ['CPE', <span className="mono">{finding.cpe}</span>] : null,
                ['Source', finding.source],
                ['First observed', fmtDate(finding.first_seen)],
                ['Last observed', fmtDate(finding.last_seen)],
                !isZeroTime(finding.fixed_at) ? ['Resolved', fmtDate(finding.fixed_at)] : null,
                finding.changed_by ? ['Updated by', finding.changed_by] : null,
                finding.scan_id ? ['Assessment', <a href={`#/assessments/${encodeURIComponent(finding.scan_id)}`}>{finding.scan_id}</a>] : null,
              ]}
            />
          </Card>

          <Card title="Triage">
            <div className="form-stack">
              <Field label="Reviewer note" htmlFor="exp-note">
                <textarea
                  id="exp-note"
                  className="textarea"
                  rows={3}
                  placeholder="Record rationale or remediation context"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </Field>
              <div className="row">
                {finding.state === 'open' ? (
                  <>
                    <Button variant="primary" disabled={busy} onClick={() => applyState('accepted')}>Defer</Button>
                    <Button variant="secondary" disabled={busy} onClick={() => applyState('false_positive')}>Dismiss</Button>
                  </>
                ) : (
                  <Button variant="primary" disabled={busy} onClick={() => applyState('open')}>Restore active</Button>
                )}
              </div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

export function CveDetailPage({
  cve,
  onToast,
}: {
  cve: string;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [matches, setMatches] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let alive = true;
    api<Finding[]>('GET', '/api/v1/exposures?state=all')
      .then((list) => {
        if (!alive) return;
        const target = cve.toUpperCase();
        setMatches((list || []).filter((f) => (f.cve || '').toUpperCase() === target).sort((a, b) => b.risk_score - a.risk_score));
      })
      .catch((e) => {
        if (alive) setError(e instanceof Error ? e.message : 'Failed to load CVE data.');
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [cve]);

  if (loading) {
    return (
      <div className="stack">
        <PageHeader title={cve} actions={<Button variant="secondary" href="#/exposures"><ArrowLeft className="icon icon--sm" />Exposures</Button>} />
        <Card><EmptyState icon={<ShieldAlert size={18} />} title="Loading advisory details…" /></Card>
      </div>
    );
  }

  if (error || matches.length === 0) {
    return (
      <div className="stack">
        <PageHeader title={cve} actions={<Button variant="secondary" href="#/exposures"><ArrowLeft className="icon icon--sm" />Exposures</Button>} />
        <Alert tone={error ? 'danger' : 'info'}>
          <p>{error || `No recorded exposures match ${cve} in your environment.`}</p>
        </Alert>
      </div>
    );
  }

  const top = matches[0];
  const uniqueAssets = new Set(matches.map((m) => m.ip || m.host)).size;
  const activeCount = matches.filter((m) => m.state === 'open').length;
  const products = [...new Set(matches.map((m) => [m.product, m.product_version].filter(Boolean).join(' ')).filter(Boolean))];
  const nvdUrl = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.toUpperCase())}`;

  return (
    <div className="stack">
      <PageHeader
        title={cve.toUpperCase()}
        desc={top.title}
        actions={
          <div className="row">
            <Button variant="ghost" size="sm" onClick={() => copyCurrentLink(onToast)}>
              <Copy className="icon icon--sm" />
              Copy link
            </Button>
            <a className="btn btn--secondary btn--sm" href={nvdUrl} target="_blank" rel="noopener noreferrer">
              NVD record
              <ExternalLink className="icon icon--sm" />
            </a>
            <Button variant="secondary" href="#/exposures">
              <ArrowLeft className="icon icon--sm" />
              Exposures
            </Button>
          </div>
        }
      />

      <div className="grid-kpi">
        <KpiTile label="Affected assets" value={uniqueAssets} meta={`${matches.length} total instance(s)`} icon={<Server size={14} />} accentBar />
        <KpiTile label="Active instances" value={activeCount} meta={`${matches.length - activeCount} triaged or resolved`} icon={<ShieldAlert size={14} />} tone={activeCount > 0 ? 'warning' : undefined} />
        <KpiTile label="Peak risk" value={`${Math.round(top.risk_score)} / 100`} meta={top.cvss ? `CVSS ${Number(top.cvss).toFixed(1)}` : cap(top.severity)} icon={<AlertTriangle size={14} />} tone={top.risk_score >= 70 ? 'critical' : undefined} />
        <KpiTile
          label="Exploit signal"
          value={top.kev ? 'KEV' : Number(top.epss) > 0 ? pct(top.epss) : 'Unlisted'}
          meta={top.kev ? (top.kev_due ? `due ${top.kev_due}` : 'CISA catalog') : 'EPSS 30-day probability'}
          icon={<Activity size={14} />}
          tone={top.kev ? 'critical' : undefined}
        />
      </div>

      <div className="grid-2" style={{ alignItems: 'start' }}>
        <Card title="Remediation" sub="Shared guidance across affected assets.">
          <p style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-2)', lineHeight: 1.6 }}>
            {top.remediation || 'Consult vendor advisories or the NVD entry above for remediation steps.'}
          </p>
        </Card>
        <Card title="Advisory profile">
          <KvList
            rows={[
              ['Severity', <SeverityMeter severity={top.severity} />],
              ['CVSS', top.cvss ? Number(top.cvss).toFixed(1) : '—'],
              ['CISA KEV', top.kev ? (top.known_ransomware ? 'Yes (ransomware)' : 'Yes') : 'No'],
              ['EPSS', Number(top.epss) > 0 ? `${pct(top.epss)} in 30d` : '—'],
              ['Observed products', products.length ? products.join(', ') : '—'],
              ['CPE', top.cpe ? <span className="mono">{top.cpe}</span> : '—'],
            ]}
          />
        </Card>
      </div>

      <Card title="Affected instances" sub={plural(matches.length, 'instance', 'instances')} flush>
        <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
          <table className="table table--stack">
            <thead>
              <tr>
                <th>Risk</th>
                <th>Asset</th>
                <th>Product</th>
                <th>Confidence</th>
                <th>Status</th>
                <th className="num">Last observed</th>
              </tr>
            </thead>
            <tbody>
              {matches.map((m) => (
                <tr key={m.id}>
                  <td data-label="Risk"><RiskMeter score={m.risk_score} /></td>
                  <td data-no-label="true">
                    <a href={`#/exposure/${encodeURIComponent(m.id)}`} className="mono" style={{ fontWeight: 600 }}>
                      {hostPort(m)}
                    </a>
                  </td>
                  <td data-label="Product">{[m.product, m.product_version].filter(Boolean).join(' ') || '—'}</td>
                  <td data-label="Confidence" className="text-muted"><ConfidenceText confidence={m.confidence} /></td>
                  <td data-label="Status"><FindingStateBadge state={m.state} /></td>
                  <td data-label="Last observed" className="num nowrap text-muted"><TimeAgo value={m.last_seen} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
