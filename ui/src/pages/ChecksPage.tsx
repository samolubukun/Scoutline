import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2, FileCode2, Plus, Search, ShieldCheck, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import {
  Alert,
  Button,
  Card,
  EmptyState,
  Field,
  PageHeader,
  Pagination,
} from '../components/Primitives';
import type { CatalogCheck, SignaturesCatalogResponse } from '../types';

const SAMPLE_CHECK_YAML = `- id: custom-example-check
  title: Example exposed status endpoint
  severity: low
  cvss: 3.1
  confidence: confirmed
  when:
    http: true
  request:
    method: GET
    path: /status
  match:
    status: [200]
    body: 'status'
  evidence: status endpoint responded publicly
  remediation: Restrict the endpoint to internal networks.
`;

const SAMPLE_SIG_YAML = `- product: Example App
  cpe: a:example:app
  match: 'ExampleApp/(\\d+\\.\\d+\\.\\d+)'
  in: banner
  confidence: 0.9
`;

export function ChecksPage({
  isAdmin,
  isOperator,
  onToast,
}: {
  isAdmin: boolean;
  isOperator: boolean;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [tab, setTab] = useState<'checks' | 'signatures' | 'editor'>('checks');
  const [checks, setChecks] = useState<CatalogCheck[]>([]);
  const [sigs, setSigs] = useState<SignaturesCatalogResponse | null>(null);
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | 'passive' | 'active'>('all');
  const [page, setPage] = useState(1);
  const [error, setError] = useState('');

  // Custom YAML Editor state
  const [editKind, setEditKind] = useState<'checks' | 'signatures'>('checks');
  const [files, setFiles] = useState<string[]>([]);
  const [bundleVer, setBundleVer] = useState('');
  const [fileName, setFileName] = useState('custom-checks.yaml');
  const [yamlText, setYamlText] = useState(SAMPLE_CHECK_YAML);
  const [validation, setValidation] = useState<{ valid: boolean; msg: string } | null>(null);
  const [saving, setSaving] = useState(false);

  const loadCatalog = useCallback(async () => {
    try {
      const [c, s] = await Promise.all([
        api<CatalogCheck[]>('GET', '/api/v1/detections/checks'),
        api<SignaturesCatalogResponse>('GET', '/api/v1/detections/signatures'),
      ]);
      setChecks(c || []);
      setSigs(s);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load catalog.');
    }
  }, []);

  const loadCustomFiles = useCallback(async (kind: 'checks' | 'signatures') => {
    try {
      const r = await api<{ files: string[]; version: string }>('GET', `/api/v1/detections/custom/${kind}`);
      setFiles(r.files || []);
      setBundleVer(r.version || '');
    } catch {
      setFiles([]);
    }
  }, []);

  useEffect(() => {
    loadCatalog();
  }, [loadCatalog]);

  useEffect(() => {
    if (tab === 'editor') loadCustomFiles(editKind);
  }, [tab, editKind, loadCustomFiles]);

  const filteredChecks = useMemo(() => {
    const q = query.trim().toLowerCase();
    return checks.filter((c) => {
      if (kindFilter === 'passive' && c.active) return false;
      if (kindFilter === 'active' && !c.active) return false;
      return !q || c.id.toLowerCase().includes(q) || c.title.toLowerCase().includes(q) || (c.cve || '').toLowerCase().includes(q);
    });
  }, [checks, query, kindFilter]);

  const filteredSigs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (sigs?.rules || []).filter(
      (r) => !q || r.product.toLowerCase().includes(q) || r.vendor.toLowerCase().includes(q) || r.cpe_product.toLowerCase().includes(q),
    );
  }, [sigs, query]);

  const handleValidate = async () => {
    setValidation(null);
    try {
      const res = await api<{ valid: boolean; count?: number; error?: string }>('POST', `/api/v1/detections/custom/${editKind}/validate`, {
        content: yamlText,
      });
      if (res.valid) setValidation({ valid: true, msg: `Valid YAML — ${res.count ?? 0} rule(s) compiled cleanly.` });
      else setValidation({ valid: false, msg: res.error || 'Invalid YAML rule.' });
    } catch (e) {
      setValidation({ valid: false, msg: e instanceof Error ? e.message : 'Validation failed.' });
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setValidation(null);
    try {
      const res = await api<{ saved: string; count: number; version: string }>(
        'PUT',
        `/api/v1/detections/custom/${editKind}/${encodeURIComponent(fileName.trim())}`,
        { content: yamlText },
      );
      setBundleVer(res.version);
      setValidation({ valid: true, msg: `Saved ${res.saved} (${res.count} rule(s)) and hot-reloaded.` });
      onToast('success', `Custom ${editKind} saved and synced (bundle ${res.version}).`);
      await Promise.all([loadCustomFiles(editKind), loadCatalog()]);
    } catch (e) {
      setValidation({ valid: false, msg: e instanceof Error ? e.message : 'Save failed.' });
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (name: string) => {
    if (!window.confirm(`Delete custom rule file "${name}"?`)) return;
    try {
      await api('DELETE', `/api/v1/detections/custom/${editKind}/${encodeURIComponent(name)}`);
      onToast('success', `Deleted "${name}".`);
      await Promise.all([loadCustomFiles(editKind), loadCatalog()]);
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Delete failed.');
    }
  };

  const openFile = async (name: string) => {
    try {
      const r = await api<{ name: string; content: string }>('GET', `/api/v1/detections/custom/${editKind}/${encodeURIComponent(name)}`);
      setFileName(r.name);
      setYamlText(r.content);
      setValidation(null);
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Could not open file.');
    }
  };

  const pageSize = 25;
  const checkRows = filteredChecks.slice((page - 1) * pageSize, page * pageSize);
  const sigRows = filteredSigs.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="stack">
      <PageHeader
        title="Detections"
        desc={`${checks.length} audit checks, ${sigs?.rules.length || 0} YAML signatures, and ${(sigs?.recog_used || 0).toLocaleString()} Recog patterns active.`}
      />

      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      <div className="tabs" role="tablist">
        <button type="button" role="tab" className="tab" aria-selected={tab === 'checks'} onClick={() => { setTab('checks'); setPage(1); }}>
          Audit Checks ({checks.length})
        </button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'signatures'} onClick={() => { setTab('signatures'); setPage(1); }}>
          Signatures ({sigs?.rules.length || 0})
        </button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'editor'} onClick={() => setTab('editor')}>
          Custom YAML Editor
        </button>
      </div>

      {tab === 'checks' ? (
        <Card flush>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--line-subtle)' }}>
            <div className="toolbar" style={{ justifyContent: 'space-between' }}>
              <div className="input-wrap toolbar__search">
                <Search className="icon icon--sm" />
                <input
                  type="search"
                  className="input"
                  placeholder="Search check ID, title, CVE…"
                  value={query}
                  onChange={(e) => { setQuery(e.target.value); setPage(1); }}
                />
              </div>
              <select
                className="select toolbar__select"
                value={kindFilter}
                onChange={(e) => { setKindFilter(e.target.value as typeof kindFilter); setPage(1); }}
              >
                <option value="all">All kinds</option>
                <option value="passive">Passive only</option>
                <option value="active">Active only</option>
              </select>
            </div>
          </div>
          <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
            <table className="table table--stack">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Kind</th>
                  <th>CVE</th>
                </tr>
              </thead>
              <tbody>
                {checkRows.map((c) => (
                  <tr key={c.id}>
                    <td data-label="ID" className="cell-mono">{c.id}</td>
                    <td data-no-label="true" className="cell-title">{c.title}</td>
                    <td data-label="Kind">
                      <span className={`badge ${c.active ? 'badge--warning' : 'badge--success'}`}>
                        {c.active ? 'Active' : 'Passive'}
                      </span>
                    </td>
                    <td data-label="CVE" className="cell-mono">{c.cve || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination total={filteredChecks.length} page={page} pageSize={pageSize} onPage={setPage} />
        </Card>
      ) : null}

      {tab === 'signatures' ? (
        <Card flush>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--line-subtle)' }}>
            <div className="toolbar" style={{ justifyContent: 'space-between' }}>
              <div className="input-wrap toolbar__search">
                <Search className="icon icon--sm" />
                <input
                  type="search"
                  className="input"
                  placeholder="Search product or vendor…"
                  value={query}
                  onChange={(e) => { setQuery(e.target.value); setPage(1); }}
                />
              </div>
              <span className="text-subtle" style={{ fontSize: 'var(--fs-xs)' }}>
                Plus {(sigs?.recog_used || 0).toLocaleString()} Recog XML patterns ({sigs?.recog_skipped || 0} skipped)
              </span>
            </div>
          </div>
          <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
            <table className="table table--stack">
              <thead>
                <tr>
                  <th>Product</th>
                  <th>CPE</th>
                  <th>Match In</th>
                  <th className="num">Confidence</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {sigRows.map((r, idx) => (
                  <tr key={`${r.vendor}-${r.cpe_product}-${idx}`}>
                    <td data-no-label="true" className="cell-title">{r.product}</td>
                    <td data-label="CPE" className="cell-mono">{`${r.part}:${r.vendor}:${r.cpe_product}`}</td>
                    <td data-label="Match In"><span className="chip">{r.in || 'banner'}</span></td>
                    <td data-label="Confidence" className="num">{Math.round(r.confidence * 100)}%</td>
                    <td data-label="Flags">
                      <div className="row" style={{ gap: 4 }}>
                        {r.component ? <span className="badge">Component</span> : null}
                        {r.has_probe ? <span className="badge badge--accent">Probe</span> : null}
                        {r.os ? <span className="badge">{r.os}</span> : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination total={filteredSigs.length} page={page} pageSize={pageSize} onPage={setPage} />
        </Card>
      ) : null}

      {tab === 'editor' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <Card
            title="Edit custom YAML"
            sub={bundleVer ? `Current worker sync bundle: ${bundleVer}` : 'Rules hot-reload immediately and sync to workers.'}
          >
            <div className="form-stack">
              <div className="grid-2">
                <Field label="Rule type" htmlFor="re-kind">
                  <select
                    id="re-kind"
                    className="select"
                    value={editKind}
                    onChange={(e) => {
                      const next = e.target.value as 'checks' | 'signatures';
                      setEditKind(next);
                      setFileName(next === 'checks' ? 'custom-checks.yaml' : 'custom-signatures.yaml');
                      setYamlText(next === 'checks' ? SAMPLE_CHECK_YAML : SAMPLE_SIG_YAML);
                      setValidation(null);
                    }}
                  >
                    <option value="checks">Audit Checks</option>
                    <option value="signatures">Signatures</option>
                  </select>
                </Field>
                <Field label="Filename" htmlFor="re-name" hint="Must end in .yaml">
                  <input
                    id="re-name"
                    type="text"
                    className="input mono"
                    value={fileName}
                    onChange={(e) => setFileName(e.target.value)}
                  />
                </Field>
              </div>

              <Field label="YAML content" htmlFor="re-yaml">
                <textarea
                  id="re-yaml"
                  className="textarea textarea--mono"
                  rows={16}
                  spellCheck={false}
                  value={yamlText}
                  onChange={(e) => setYamlText(e.target.value)}
                />
              </Field>

              {validation ? (
                <Alert tone={validation.valid ? 'success' : 'danger'}>
                  <p>{validation.msg}</p>
                </Alert>
              ) : null}

              <div className="form-actions">
                {isOperator ? (
                  <Button variant="secondary" onClick={handleValidate}>
                    <ShieldCheck className="icon" />
                    Validate
                  </Button>
                ) : null}
                {isAdmin ? (
                  <Button variant="primary" disabled={saving} onClick={handleSave}>
                    <CheckCircle2 className="icon" />
                    {saving ? 'Saving…' : 'Save & reload'}
                  </Button>
                ) : (
                  <span className="hint">Admin role required to save custom rules.</span>
                )}
              </div>
            </div>
          </Card>

          <Card
            title="Saved custom files"
            sub={`Loaded from <data>/custom_${editKind}/`}
            actions={
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setFileName(editKind === 'checks' ? 'new-checks.yaml' : 'new-signatures.yaml');
                  setYamlText(editKind === 'checks' ? SAMPLE_CHECK_YAML : SAMPLE_SIG_YAML);
                  setValidation(null);
                }}
              >
                <Plus className="icon icon--sm" />
                New template
              </Button>
            }
            flush
          >
            {files.length ? (
              <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                <table className="table">
                  <tbody>
                    {files.map((name) => (
                      <tr key={name}>
                        <td className="cell-mono">{name}</td>
                        <td className="num nowrap">
                          <Button variant="ghost" size="sm" onClick={() => openFile(name)}>Open</Button>
                          {isAdmin ? (
                            <Button variant="ghost" size="sm" onClick={() => handleDelete(name)} aria-label={`Delete ${name}`}>
                              <Trash2 className="icon icon--sm" />
                            </Button>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                icon={<FileCode2 size={18} />}
                title="No custom rule files yet"
                text="Validate and save YAML on the left to extend Scoutline and sync rules to remote scanners."
              />
            )}
          </Card>
        </div>
      ) : null}
    </div>
  );
}
