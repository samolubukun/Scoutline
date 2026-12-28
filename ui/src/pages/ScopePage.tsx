import React, { useEffect, useState } from 'react';
import { api } from '../api/client';
import { Alert, Button, Card, CheckField, Field, PageHeader, TimeAgo } from '../components/Primitives';
import type { ScopeConfig } from '../types';
import { isZeroTime, splitLines } from '../lib/format';

export function ScopePage({
  onToast,
}: {
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [networks, setNetworks] = useState('');
  const [domains, setDomains] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [meta, setMeta] = useState<{ updated?: string; updated_by?: string }>({});
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<ScopeConfig>('GET', '/api/v1/boundaries')
      .then((sc) => {
        setNetworks((sc?.networks || []).join('\n'));
        setDomains((sc?.domains || []).join('\n'));
        setMeta({ updated: sc?.updated, updated_by: sc?.updated_by });
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load scope.'));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!authorized) {
      setError('Confirm that you own these networks or have written permission to scan them.');
      return;
    }
    setBusy(true);
    try {
      const saved = await api<ScopeConfig>('PUT', '/api/v1/boundaries', {
        networks: splitLines(networks),
        domains: splitLines(domains),
        authorized: true,
      });
      setMeta({ updated: saved.updated, updated_by: saved.updated_by });
      setAuthorized(false);
      onToast('success', 'Boundaries updated. Assessments may now target these ranges.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save scope.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <PageHeader
        title="Boundaries"
        desc="Authorized CIDRs and DNS patterns. Out-of-boundary targets are blocked prior to network egress."
      />

      <Card title="Authorized target policy">
        <form className="form-stack" onSubmit={handleSubmit}>
          {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

          <div className="grid-2">
            <Field
              label="IP ranges (CIDR)"
              htmlFor="scope-networks"
              hint="Required. One entry per line (e.g. 10.20.0.0/16 or 192.168.10.5)."
            >
              <textarea
                id="scope-networks"
                className="textarea textarea--mono textarea--tall"
                spellCheck={false}
                placeholder={'10.20.0.0/16\n192.168.10.5'}
                value={networks}
                onChange={(e) => setNetworks(e.target.value)}
              />
            </Field>

            <Field
              label="Hostname allowlist"
              htmlFor="scope-domains"
              hint="Optional DNS rules. Wildcards (*.corp.local) match subdomains; resolved IPs must still match IP ranges above."
            >
              <textarea
                id="scope-domains"
                className="textarea textarea--mono textarea--tall"
                spellCheck={false}
                placeholder={'corp.local\n*.corp.local'}
                value={domains}
                onChange={(e) => setDomains(e.target.value)}
              />
            </Field>
          </div>

          <div className="attestation-box">
            <CheckField
              label="Authorization attested for all listed networks"
              hint="Confirm ownership or documented approval before enabling target discovery."
              checked={authorized}
              onChange={setAuthorized}
              required
            />
          </div>

          <div className="form-actions">
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Saving…' : 'Save boundaries'}
            </Button>
            <span className="text-subtle" style={{ fontSize: 'var(--fs-xs)' }}>
              {isZeroTime(meta.updated) ? (
                'Not configured yet.'
              ) : (
                <>
                  Last updated by {meta.updated_by || '—'} <TimeAgo value={meta.updated} />.
                </>
              )}
            </span>
          </div>
        </form>
      </Card>
    </div>
  );
}
