import React, { useCallback, useEffect, useState } from 'react';
import { Bell, Copy, KeyRound, Plus, Trash2, Users } from 'lucide-react';
import { api } from '../api/client';
import {
  Alert,
  Button,
  Callout,
  Card,
  CheckField,
  EmptyState,
  Field,
  Modal,
  PageHeader,
  Switch,
  TimeAgo,
} from '../components/Primitives';
import type { APIKeyMeta, UserAccount, UserRole, WebhookView } from '../types';

export function SettingsPage({
  currentUser,
  onToast,
}: {
  currentUser: string;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
}) {
  const [tab, setTab] = useState<'keys' | 'users' | 'webhooks'>('keys');
  const [keys, setKeys] = useState<APIKeyMeta[]>([]);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookView[]>([]);
  const [error, setError] = useState('');

  // API key form
  const [keyName, setKeyName] = useState('');
  const [keyRole, setKeyRole] = useState<UserRole>('operator');
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  // User form
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('viewer');

  // Webhook form
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whFormat, setWhFormat] = useState<'json' | 'slack' | 'discord'>('slack');
  const [whSecret, setWhSecret] = useState('');
  const [whEvComplete, setWhEvComplete] = useState(true);
  const [whEvCritical, setWhEvCritical] = useState(true);
  const [whEvDrift, setWhEvDrift] = useState(true);

  const loadKeys = useCallback(async () => {
    try {
      setKeys((await api<APIKeyMeta[]>('GET', '/api/v1/access/keys')) || []);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load API keys.');
    }
  }, []);

  const loadUsers = useCallback(async () => {
    try {
      setUsers((await api<UserAccount[]>('GET', '/api/v1/access/users')) || []);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load users.');
    }
  }, []);

  const loadWebhooks = useCallback(async () => {
    try {
      setWebhooks((await api<WebhookView[]>('GET', '/api/v1/access/webhooks')) || []);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load webhooks.');
    }
  }, []);

  useEffect(() => {
    if (tab === 'keys') loadKeys();
    else if (tab === 'users') loadUsers();
    else loadWebhooks();
  }, [tab, loadKeys, loadUsers, loadWebhooks]);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ key: APIKeyMeta; token: string }>('POST', '/api/v1/access/keys', {
        name: keyName.trim(),
        role: keyRole,
      });
      setCreatedToken(res.token);
      setKeyName('');
      await loadKeys();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not create API key.');
    }
  };

  const handleRevoke = async (k: APIKeyMeta) => {
    if (!window.confirm(`Revoke API key "${k.name}"? Scripts using it will fail immediately.`)) return;
    try {
      await api('DELETE', `/api/v1/access/keys/${encodeURIComponent(k.id)}`);
      onToast('success', `Revoked "${k.name}".`);
      await loadKeys();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not revoke key.');
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api('POST', '/api/v1/access/users', {
        user: newUsername.trim(),
        password: newPassword,
        role: newRole,
      });
      setNewUsername('');
      setNewPassword('');
      onToast('success', 'User account created.');
      await loadUsers();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not create user.');
    }
  };

  const handleChangeRole = async (u: UserAccount, role: UserRole) => {
    try {
      await api('PUT', `/api/v1/access/users/${encodeURIComponent(u.user)}`, { role });
      onToast('success', `Updated ${u.user} to ${role}.`);
      await loadUsers();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not update role.');
    }
  };

  const handleDeleteUser = async (u: UserAccount) => {
    if (!window.confirm(`Delete account "${u.user}"?`)) return;
    try {
      await api('DELETE', `/api/v1/access/users/${encodeURIComponent(u.user)}`);
      onToast('success', `Deleted "${u.user}".`);
      await loadUsers();
    } catch (err) {
      onToast('danger', err instanceof Error ? err.message : 'Could not delete user.');
    }
  };

  return (
    <div className="stack">
      <PageHeader title="Access" desc="Manage automation keys (X-API-Key) and role-based user permissions." />
      {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}

      <div className="tabs" role="tablist">
        <button type="button" role="tab" className="tab" aria-selected={tab === 'keys'} onClick={() => setTab('keys')}>
          API Keys
        </button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'users'} onClick={() => setTab('users')}>
          Users & Roles
        </button>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'webhooks'} onClick={() => setTab('webhooks')}>
          Webhooks ({webhooks.length})
        </button>
      </div>

      {tab === 'keys' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <div className="stack">
            <Card title="Issued API keys" sub="Stored as SHA-256 hashes. Plaintext tokens are shown once." flush>
              {keys.length ? (
                <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                  <table className="table table--stack">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Prefix</th>
                        <th>Role</th>
                        <th>Last used</th>
                        <th className="num">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {keys.map((k) => (
                        <tr key={k.id}>
                          <td data-no-label="true" className="cell-title">
                            {k.name}
                            {k.revoked ? <span className="badge badge--danger" style={{ marginLeft: 6 }}>Revoked</span> : null}
                          </td>
                          <td data-label="Prefix" className="cell-mono">{k.prefix}</td>
                          <td data-label="Role"><span className="badge">{k.role}</span></td>
                          <td data-label="Last used" className="text-muted"><TimeAgo value={k.last_used} /></td>
                          <td data-label="Actions" className="num">
                            {!k.revoked ? (
                              <Button variant="ghost" size="sm" onClick={() => handleRevoke(k)}>Revoke</Button>
                            ) : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <EmptyState icon={<KeyRound size={18} />} title="No API keys issued" text="Create a key to automate scans and exports via X-API-Key." />
              )}
            </Card>
            <Callout title="Example usage">
              <pre className="code-block" style={{ marginTop: 6 }}>
                {`curl -H "X-API-Key: sk_sl_..." ${window.location.origin}/api/v1/exposures`}
              </pre>
            </Callout>
          </div>

          <Card title="Create API key">
            <form className="form-stack" onSubmit={handleCreateKey}>
              <Field label="Name" htmlFor="ak-name" hint='e.g. "Nightly CI export"'>
                <input id="ak-name" type="text" className="input" required value={keyName} onChange={(e) => setKeyName(e.target.value)} />
              </Field>
              <Field label="Role" htmlFor="ak-role" hint="Viewer: read/export only. Operator: scans & findings. Admin: full access.">
                <select id="ak-role" className="select" value={keyRole} onChange={(e) => setKeyRole(e.target.value as UserRole)}>
                  <option value="viewer">Viewer (read-only)</option>
                  <option value="operator">Operator (scans & findings)</option>
                  <option value="admin">Admin (full access)</option>
                </select>
              </Field>
              <Button type="submit" variant="primary"><Plus className="icon" />Create key</Button>
            </form>
          </Card>
        </div>
      ) : tab === 'users' ? (
        <div className="grid-2" style={{ alignItems: 'start' }}>
          <Card title="User accounts" sub="Role enforcement runs server-side on every API route." flush>
            {users.length ? (
              <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Username</th>
                      <th>Role</th>
                      <th className="num">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((u) => (
                      <tr key={u.user}>
                        <td data-no-label="true" className="cell-mono">
                          {u.user}
                          {u.user === currentUser ? <span className="badge badge--accent" style={{ marginLeft: 6 }}>You</span> : null}
                        </td>
                        <td data-label="Role">
                          <select
                            className="select"
                            style={{ width: 132 }}
                            value={u.role}
                            onChange={(e) => handleChangeRole(u, e.target.value as UserRole)}
                          >
                            <option value="viewer">viewer</option>
                            <option value="operator">operator</option>
                            <option value="admin">admin</option>
                          </select>
                        </td>
                        <td data-label="Actions" className="num">
                          {u.user !== currentUser ? (
                            <Button variant="ghost" size="sm" onClick={() => handleDeleteUser(u)} aria-label={`Delete ${u.user}`}>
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
              <EmptyState icon={<Users size={18} />} title="No users found" />
            )}
          </Card>

          <Card title="Add user account">
            <form className="form-stack" onSubmit={handleCreateUser}>
              <Field label="Username" htmlFor="nu-user">
                <input id="nu-user" type="text" className="input mono" required value={newUsername} onChange={(e) => setNewUsername(e.target.value)} />
              </Field>
              <Field label="Password" htmlFor="nu-pass" hint="Minimum 12 characters.">
                <input id="nu-pass" type="password" className="input" required minLength={12} autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
              </Field>
              <Field label="Role" htmlFor="nu-role">
                <select id="nu-role" className="select" value={newRole} onChange={(e) => setNewRole(e.target.value as UserRole)}>
                  <option value="viewer">Viewer (read-only)</option>
                  <option value="operator">Operator (scans & findings)</option>
                  <option value="admin">Admin (full access)</option>
                </select>
              </Field>
              <Button type="submit" variant="primary"><Plus className="icon" />Create user</Button>
            </form>
          </Card>
        </div>
      ) : (
        <div className="grid-webhooks" style={{ alignItems: 'start' }}>
          <Card title="Configured webhooks" sub="Sent on assessment completion, critical/KEV findings, or attack-surface drift." flush>
            {webhooks.length ? (
              <div className="table-wrap" style={{ paddingTop: 10, paddingBottom: 10 }}>
                <table className="table table--stack">
                  <thead>
                    <tr>
                      <th>Webhook</th>
                      <th>Events</th>
                      <th>On</th>
                      <th className="num">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {webhooks.map((wh) => (
                      <tr key={wh.id}>
                        <td data-no-label="true">
                          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                            <span className="cell-title">{wh.name}</span>
                            <span className="badge">{wh.format}</span>
                          </div>
                          <span className="cell-note mono" style={{ wordBreak: 'break-all' }}>{wh.url}</span>
                          {wh.last_error ? <span className="cell-note" data-tone="danger">{wh.last_error}</span> : wh.last_status ? <span className="cell-note">HTTP {wh.last_status}</span> : null}
                        </td>
                        <td data-label="Events" className="text-muted" style={{ fontSize: 'var(--fs-xs)' }}>{(wh.events || []).join(', ')}</td>
                        <td data-label="Enabled">
                          <Switch
                            label=""
                            checked={wh.enabled}
                            onChange={async (on) => {
                              try {
                                await api('POST', '/api/v1/access/webhooks', { ...wh, enabled: on });
                                await loadWebhooks();
                              } catch (err) {
                                onToast('danger', err instanceof Error ? err.message : 'Update failed.');
                              }
                            }}
                          />
                        </td>
                        <td data-label="Actions" className="num nowrap">
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={async () => {
                              try {
                                const r = await api<{ status: number }>('POST', `/api/v1/access/webhooks/${encodeURIComponent(wh.id)}/test`, {});
                                onToast('success', `Test delivered (HTTP ${r.status}).`);
                                await loadWebhooks();
                              } catch (err) {
                                onToast('danger', err instanceof Error ? err.message : 'Test failed.');
                              }
                            }}
                          >
                            Test
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            aria-label={`Delete ${wh.name}`}
                            onClick={async () => {
                              if (!window.confirm(`Delete webhook "${wh.name}"?`)) return;
                              try {
                                await api('DELETE', `/api/v1/access/webhooks/${encodeURIComponent(wh.id)}`);
                                onToast('success', `Deleted "${wh.name}".`);
                                await loadWebhooks();
                              } catch (err) {
                                onToast('danger', err instanceof Error ? err.message : 'Delete failed.');
                              }
                            }}
                          >
                            <Trash2 className="icon icon--sm" />
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={<Bell size={18} />} title="No webhooks configured" text="Add a Slack, Discord, or JSON webhook on the right." />
            )}
          </Card>

          <Card title="Add webhook">
            <form
              className="form-stack"
              onSubmit={async (e) => {
                e.preventDefault();
                const events: string[] = [];
                if (whEvComplete) events.push('assessment.complete');
                if (whEvCritical) events.push('exposure.critical');
                if (whEvDrift) events.push('drift.detected');
                try {
                  await api('POST', '/api/v1/access/webhooks', {
                    name: whName.trim(),
                    url: whUrl.trim(),
                    format: whFormat,
                    secret: whSecret,
                    events,
                    enabled: true,
                  });
                  setWhName('');
                  setWhUrl('');
                  setWhSecret('');
                  onToast('success', 'Webhook saved.');
                  await loadWebhooks();
                } catch (err) {
                  onToast('danger', err instanceof Error ? err.message : 'Could not save webhook.');
                }
              }}
            >
              <Field label="Name" htmlFor="wh-name">
                <input id="wh-name" type="text" className="input" required placeholder="Security Slack" value={whName} onChange={(e) => setWhName(e.target.value)} />
              </Field>
              <Field label="Endpoint URL" htmlFor="wh-url">
                <input id="wh-url" type="url" className="input mono" required placeholder="https://hooks.slack.com/services/..." value={whUrl} onChange={(e) => setWhUrl(e.target.value)} />
              </Field>
              <Field label="Payload format" htmlFor="wh-fmt">
                <select id="wh-fmt" className="select" value={whFormat} onChange={(e) => setWhFormat(e.target.value as 'json' | 'slack' | 'discord')}>
                  <option value="slack">Slack</option>
                  <option value="discord">Discord</option>
                  <option value="json">Generic JSON</option>
                </select>
              </Field>
              <Field label="HMAC signing secret (optional)" htmlFor="wh-sec" hint="Adds X-Scoutline-Signature: sha256=... header.">
                <input id="wh-sec" type="password" className="input" autoComplete="new-password" value={whSecret} onChange={(e) => setWhSecret(e.target.value)} />
              </Field>
              <div className="stack-sm">
                <CheckField label="Assessment completed" checked={whEvComplete} onChange={setWhEvComplete} />
                <CheckField label="Critical / KEV exposure found" checked={whEvCritical} onChange={setWhEvCritical} />
                <CheckField label="Attack-surface drift detected" checked={whEvDrift} onChange={setWhEvDrift} />
              </div>
              <Button type="submit" variant="primary"><Plus className="icon" />Save webhook</Button>
            </form>
          </Card>
        </div>
      )}

      {createdToken ? (
        <Modal
          title="API key created"
          desc="Copy this key now. It cannot be shown again."
          onClose={() => setCreatedToken(null)}
          footer={<Button variant="primary" onClick={() => setCreatedToken(null)}>Done</Button>}
        >
          <div className="snippet-card">
            <pre>{createdToken}</pre>
            <div className="snippet-card__bar">
              <Button
                variant="ghost"
                size="sm"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(createdToken);
                    onToast('success', 'API key copied.');
                  } catch {
                    onToast('warning', 'Select and copy the key manually.');
                  }
                }}
              >
                <Copy className="icon icon--sm" />
                Copy
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}
