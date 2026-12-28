import React, { useState } from 'react';
import { api } from '../api/client';
import { Alert, Button, Card, Field, PageHeader } from '../components/Primitives';

export function PasswordPage({
  user,
  onToast,
  onDone,
}: {
  user: string;
  onToast: (tone: 'success' | 'danger' | 'warning' | 'info', text: string) => void;
  onDone: () => void;
}) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (next.length < 12) {
      setError('Password must be 12 characters or longer.');
      return;
    }
    if (next !== confirm) {
      setError('Confirmation does not match the new password.');
      return;
    }
    setBusy(true);
    try {
      await api('POST', '/api/v1/auth/password', { Current: current, New: next });
      onToast('success', 'Password updated.');
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not change password.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <PageHeader title="Password" desc="Updating your password rotates active browser sessions." />
      <div style={{ maxWidth: 460 }}>
        <Card title="Rotate credentials">
          <form className="form-stack" onSubmit={handleSubmit}>
            <input type="text" autoComplete="username" value={user} readOnly hidden aria-hidden="true" />
            {error ? <Alert tone="danger"><p>{error}</p></Alert> : null}
            <Field label="Current password" htmlFor="pw-cur">
              <input
                id="pw-cur"
                type="password"
                className="input"
                autoComplete="current-password"
                required
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            </Field>
            <Field label="New passphrase" htmlFor="pw-new" hint="Minimum 12 characters.">
              <input
                id="pw-new"
                type="password"
                className="input"
                autoComplete="new-password"
                required
                minLength={12}
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
            </Field>
            <Field label="Repeat passphrase" htmlFor="pw-confirm">
              <input
                id="pw-confirm"
                type="password"
                className="input"
                autoComplete="new-password"
                required
                minLength={12}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </Field>
            <div className="form-actions">
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Updating…' : 'Update password'}
              </Button>
              <Button variant="ghost" href="#/overview">Cancel</Button>
            </div>
          </form>
        </Card>
      </div>
    </div>
  );
}
