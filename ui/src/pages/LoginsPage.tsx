import React, { useCallback, useEffect, useState } from 'react';
import { KeyRound } from 'lucide-react';
import { api, optionalApi } from '../api/client';
import {
  Alert,
  Button,
  Callout,
  Card,
  CheckField,
  EmptyState,
  Field,
  PageHeader,
} from '../components/Primitives';
import type { Credential } from '../types';
import { plural } from '../lib/format';

export function LoginsPage({
  onToast,
}: {
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [missing, setMissing] = useState(false);
  const [list, setList] = useState<Credential[]>([]);
  const [editing, setEditing] = useState<Credential | null>(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const r = await optionalApi<Credential[]>('/api/v1/credentials');
      if (r.missing) {
        setMissing(true);
      } else {
        setList(r.data || []);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load logins.');
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleDelete = async (c: Credential) => {
    if (!window.confirm(`Remove credential "${c.name}"? Encrypted material will be erased.`)) return;
    try {
      await api('DELETE', `/api/v1/credentials/${encodeURIComponent(c.id)}`);
      onToast('success', `Deleted "${c.name}".`);
      if (editing?.id === c.id) setEditing(null);
      await load();
    } catch (e) {
      onToast('danger', e instanceof Error ? e.message : 'Could not delete login.');
    }
  };

  if (missing) {
    return (
      <div className="stack">
        <PageHeader title="Credentials" desc="Encrypted accounts for authenticated package and update audits." />
        <Card>
          <EmptyState
            icon={<KeyRound size={18} />}
            title="Credentials unavailable"
            text="This build operates in unauthenticated discovery mode only."
          />
        </Card>
      </div>
    );
  }

  return (
    <div className="stack">
      <PageHeader
        title="Credentials"
        desc="Read-only SSH and WinRM identities for package inventory checks. Secrets are encrypted at rest with AES-256-GCM."
      />
      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="stack">
          <Card title="Enrolled credentials" sub={plural(list.length, 'credential', 'credentials')} flush>
            {list.length ? (
              <div className="table-wrap" style={{ paddingTop: 12, paddingBottom: 12 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>User</th>
                      <th>Secret</th>
                      <th className="num">Port</th>
                      <th>Status</th>
                      <th className="num">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((c) => {
                      const secret =
                        [c.has_key ? 'SSH key' : null, c.has_password ? 'password' : null].filter(Boolean).join(' + ') || 'none';
                      return (
                        <tr key={c.id}>
                          <td data-no-label="true">
                            <div className="cell-title">{c.name}</div>
                            <span className="cell-note">{c.kind === 'winrm' ? 'Windows (WinRM)' : 'SSH'}</span>
                          </td>
                          <td data-label="User" className="cell-mono">{c.username}</td>
                          <td data-label="Secret">
                            {secret}
                            {c.kind === 'winrm' && c.insecure_skip_verify ? (
                              <span className="cell-note" data-tone="warning">TLS verification off</span>
                            ) : null}
                          </td>
                          <td data-label="Port" className="num">
                            {c.port ? c.port : <span className="text-subtle">{c.kind === 'winrm' ? '5986' : '22'}</span>}
                          </td>
                          <td data-label="Status">
                            {c.in_use ? <span className="badge badge--accent">In use</span> : <span className="text-subtle">—</span>}
                          </td>
                          <td data-label="Actions" className="num nowrap">
                            <Button variant="ghost" size="sm" onClick={() => setEditing(c)}>Edit</Button>
                            <Button variant="ghost" size="sm" onClick={() => handleDelete(c)}>Delete</Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                icon={<KeyRound size={18} />}
                title="No credentials enrolled"
                text="Store a read-only SSH or WinRM identity to audit installed packages and vendor patch levels."
              />
            )}
          </Card>

          <Callout title="Use dedicated read-only accounts">
            Provision minimal accounts limited to package listing commands. SSH key authentication is strongly preferred for Unix-like assets; Windows targets require WinRM over HTTPS (5986).
          </Callout>
        </div>

        <CredentialForm
          editing={editing}
          onCancel={() => setEditing(null)}
          onSaved={async (msg) => {
            onToast('success', msg);
            setEditing(null);
            await load();
          }}
        />
      </div>
    </div>
  );
}

function CredentialForm({
  editing,
  onCancel,
  onSaved,
}: {
  editing: Credential | null;
  onCancel: () => void;
  onSaved: (msg: string) => Promise<void>;
}) {
  const [name, setName] = useState('');
  const [kind, setKind] = useState<'ssh' | 'winrm'>('ssh');
  const [username, setUsername] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [password, setPassword] = useState('');
  const [port, setPort] = useState('');
  const [caPem, setCaPem] = useState('');
  const [insecure, setInsecure] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setName(editing?.name || '');
    setKind(editing?.kind || 'ssh');
    setUsername(editing?.username || '');
    setPrivateKey('');
    setPassphrase('');
    setPassword('');
    setPort(editing?.port ? String(editing.port) : '');
    setCaPem('');
    setInsecure(Boolean(editing?.insecure_skip_verify));
    setError('');
  }, [editing]);

  const isWin = kind === 'winrm';
  const keepNote = editing ? ' Leave blank to retain the current secret.' : '';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!name.trim() || !username.trim()) {
      setError('Enter both a name and username.');
      return;
    }
    const body: Record<string, unknown> = {
      name: name.trim(),
      kind,
      username: username.trim(),
    };
    if (editing) body.id = editing.id;
    if (!isWin) {
      if (privateKey.trim()) {
        body.auth = 'key';
        body.private_key = privateKey;
        if (passphrase) body.passphrase = passphrase;
      } else if (password) {
        body.auth = 'password';
      } else if (editing) {
        body.auth = editing.has_key ? 'key' : 'password';
      } else {
        body.auth = 'key';
      }
    }
    if (password) body.password = password;
    if (port.trim()) {
      const p = Number(port);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        setError('Port must be a whole number from 1 to 65535.');
        return;
      }
      body.port = p;
    }
    if (isWin) {
      body.insecure_skip_verify = insecure;
      if (caPem.trim()) body.ca_pem = caPem;
    }

    setBusy(true);
    try {
      await api('POST', '/api/v1/credentials', body);
      await onSaved(editing ? `Updated "${body.name}".` : `Added "${body.name}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save login.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title={editing ? `Edit "${editing.name}"` : 'Enroll credential'}>
      <form className="form-stack" onSubmit={handleSubmit}>
        {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

        <Field label="Label" htmlFor="cred-name" hint='Identifier such as "Prod Linux inventory".'>
          <input
            id="cred-name"
            type="text"
            className="input"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>

        <div className="grid-2">
          <Field label="Protocol" htmlFor="cred-kind">
            <select
              id="cred-kind"
              className="select"
              value={kind}
              onChange={(e) => setKind(e.target.value as 'ssh' | 'winrm')}
            >
              <option value="ssh">SSH (Linux, macOS, Unix)</option>
              <option value="winrm">Windows (WinRM HTTPS)</option>
            </select>
          </Field>

          <Field label="Username" htmlFor="cred-user">
            <input
              id="cred-user"
              type="text"
              className="input mono"
              required
              spellCheck={false}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </Field>
        </div>

        {!isWin ? (
          <>
            <Field label="Private key" htmlFor="cred-key" hint={`Paste the full PEM/OpenSSH key.${keepNote}`}>
              <textarea
                id="cred-key"
                className="textarea textarea--mono"
                rows={4}
                spellCheck={false}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                value={privateKey}
                onChange={(e) => setPrivateKey(e.target.value)}
              />
            </Field>
            <Field label="Key passphrase" htmlFor="cred-passphrase" hint={`Only if the key is encrypted.${keepNote}`}>
              <input
                id="cred-passphrase"
                type="password"
                className="input"
                autoComplete="new-password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            </Field>
          </>
        ) : null}

        <Field
          label="Password"
          htmlFor="cred-pass"
          hint={`${isWin ? 'Required for WinRM.' : 'Prefer an SSH key.'}${keepNote}`}
        >
          <input
            id="cred-pass"
            type="password"
            className="input"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>

        <Field label="Port" htmlFor="cred-port" hint={`Defaults to ${isWin ? '5986' : '22'}.`}>
          <input
            id="cred-port"
            type="number"
            className="input"
            min={1}
            max={65535}
            placeholder={isWin ? '5986' : '22'}
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
        </Field>

        {isWin ? (
          <>
            <Field label="CA certificate (PEM)" htmlFor="cred-ca" hint={`Optional certificate authority for WinRM TLS.${keepNote}`}>
              <textarea
                id="cred-ca"
                className="textarea textarea--mono"
                rows={3}
                spellCheck={false}
                placeholder="-----BEGIN CERTIFICATE-----"
                value={caPem}
                onChange={(e) => setCaPem(e.target.value)}
              />
            </Field>
            <CheckField
              label="Skip TLS certificate verification"
              hint="Testing only. Vulnerable to man-in-the-middle interception."
              checked={insecure}
              onChange={setInsecure}
            />
          </>
        ) : null}

        <div className="form-actions">
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? 'Saving…' : editing ? 'Save changes' : 'Enroll credential'}
          </Button>
          {editing ? (
            <Button variant="ghost" onClick={onCancel}>
              Cancel
            </Button>
          ) : null}
        </div>
      </form>
    </Card>
  );
}
