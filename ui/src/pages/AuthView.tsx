import React, { useState } from 'react';
import { ArrowRight, Eye, EyeOff, Lock, Moon, Sun, User } from 'lucide-react';
import { api, ApiError } from '../api/client';
import { AuthArtwork, LogoMark } from '../components/Logo';
import { Alert, Button, Field } from '../components/Primitives';
import type { ThemeChoice } from '../components/Shell';

function AuthShell({
  theme,
  onTheme,
  children,
}: {
  theme: ThemeChoice;
  onTheme: (t: ThemeChoice) => void;
  children: React.ReactNode;
}) {
  const effectiveDark =
    theme === 'dark' || (theme === '' && typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches);

  return (
    <main className="auth-split">
      <div className="auth-art-wrap">
        <section className="auth-art" aria-label="About Scoutline">
          <div className="auth-art__glow" aria-hidden="true" />
          <div style={{ position: 'relative', zIndex: 1 }}>
            <span className="brand" style={{ color: 'var(--art-text)' }}>
              <LogoMark className="brand__logo" />
              <span>Scoutline</span>
            </span>
          </div>

          <div className="auth-art__svg-wrap">
            <AuthArtwork />
          </div>

          <div style={{ position: 'relative', zIndex: 1 }}>
            <h2 className="auth-art__headline">
              Continuous clarity for your internal surface.
            </h2>
            <p className="auth-art__sub">
              Asset discovery, service telemetry, and advisory prioritization, scoped strictly to networks you authorize.
            </p>
          </div>
        </section>
      </div>

      <section className="auth-form-side">
        <div className="auth-form-top">
          <span className="brand auth-form-brand">
            <LogoMark className="brand__logo" />
            <span>Scoutline</span>
          </span>
          <Button
            variant="ghost"
            iconOnly
            aria-label="Toggle theme"
            title="Toggle theme"
            onClick={() => onTheme(effectiveDark ? 'light' : 'dark')}
          >
            {effectiveDark ? <Sun className="icon" /> : <Moon className="icon" />}
          </Button>
        </div>

        <div className="auth-form-center">{children}</div>

        <div className="auth-foot">
          Authorized infrastructure only. Activity is logged to the local server.
        </div>
      </section>
    </main>
  );
}

function PasswordInput({
  id,
  value,
  onChange,
  autoComplete,
  required,
  minLength,
  autoFocus,
}: {
  id: string;
  value: string;
  onChange: (val: string) => void;
  autoComplete?: string;
  required?: boolean;
  minLength?: number;
  autoFocus?: boolean;
}) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="input-wrap input-wrap--has-end">
      <Lock className="icon icon--sm" />
      <input
        id={id}
        type={visible ? 'text' : 'password'}
        className="input input--lg"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        required={required}
        minLength={minLength}
        autoFocus={autoFocus}
      />
      <div className="input-wrap__end">
        <Button
          variant="ghost"
          size="sm"
          iconOnly
          aria-pressed={visible}
          aria-label={visible ? 'Hide password' : 'Show password'}
          onClick={() => setVisible((v) => !v)}
        >
          {visible ? <EyeOff className="icon icon--sm" /> : <Eye className="icon icon--sm" />}
        </Button>
      </div>
    </div>
  );
}

export function SignInView({
  theme,
  onTheme,
  banner,
  onSignedIn,
}: {
  theme: ThemeChoice;
  onTheme: (t: ThemeChoice) => void;
  banner: { tone: 'success' | 'warning'; text: string } | null;
  onSignedIn: (user: string, mustChange: boolean) => void;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<{ tone: 'danger' | 'warning'; title: string; detail: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api<{ user: string; must_change: boolean }>('POST', '/api/v1/auth/login', {
        User: username.trim(),
        Password: password,
      });
      onSignedIn(res.user, Boolean(res.must_change));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Sign-in failed.';
      const status = err instanceof ApiError ? err.status : 0;
      const locked = status === 429 || /locked|too many/i.test(msg);
      setError({
        tone: locked ? 'warning' : 'danger',
        title: locked ? 'Account temporarily locked.' : 'Invalid username or password.',
        detail: msg,
      });
      setBusy(false);
    }
  };

  return (
    <AuthShell theme={theme} onTheme={onTheme}>
      <form className="form-stack" onSubmit={handleSubmit} noValidate>
        <div>
          <h1>Sign in</h1>
          <p className="auth-form-sub">Authenticate to access the Scoutline console.</p>
        </div>

        {banner && !error ? (
          <Alert tone={banner.tone}>
            <b>{banner.tone === 'success' ? 'Session closed.' : 'Re-authentication required.'}</b>
            <p>{banner.text}</p>
          </Alert>
        ) : null}

        {error ? (
          <Alert tone={error.tone}>
            <b>{error.title}</b>
            <p>{error.detail}</p>
          </Alert>
        ) : null}

        <Field label="Username" htmlFor="auth-user">
          <div className="input-wrap">
            <User className="icon icon--sm" />
            <input
              id="auth-user"
              type="text"
              className="input input--lg"
              autoComplete="username"
              spellCheck={false}
              autoCapitalize="none"
              required
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
        </Field>

        <Field label="Password" htmlFor="auth-pass">
          <PasswordInput
            id="auth-pass"
            value={password}
            onChange={setPassword}
            autoComplete="current-password"
            required
          />
        </Field>

        <Button type="submit" variant="primary" block className="auth-submit" disabled={busy}>
          <span>{busy ? 'Signing in…' : 'Sign in'}</span>
          <ArrowRight className="icon" />
        </Button>
      </form>
    </AuthShell>
  );
}

export function ForcedPasswordView({
  user,
  theme,
  onTheme,
  onDone,
  onSignOut,
}: {
  user: string;
  theme: ThemeChoice;
  onTheme: (t: ThemeChoice) => void;
  onDone: () => void;
  onSignOut: () => void;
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
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update password.');
      setBusy(false);
    }
  };

  return (
    <AuthShell theme={theme} onTheme={onTheme}>
      <form className="form-stack" onSubmit={handleSubmit} noValidate>
        <input type="text" autoComplete="username" value={user} readOnly hidden aria-hidden="true" />
        <div>
          <h1>Set permanent password</h1>
          <p className="auth-form-sub">
            The bootstrap password is single-purpose. Set a unique passphrase before running assessments.
          </p>
        </div>

        {error ? (
          <Alert tone="danger">
            <p>{error}</p>
          </Alert>
        ) : null}

        <Field label="Bootstrap password" htmlFor="fp-cur">
          <PasswordInput id="fp-cur" value={current} onChange={setCurrent} autoComplete="current-password" required autoFocus />
        </Field>

        <Field
          label="New passphrase"
          htmlFor="fp-new"
          hint="Minimum 12 characters. Mix words, numbers, or symbols."
        >
          <PasswordInput id="fp-new" value={next} onChange={setNext} autoComplete="new-password" required minLength={12} />
        </Field>

        <Field label="Repeat passphrase" htmlFor="fp-confirm">
          <PasswordInput id="fp-confirm" value={confirm} onChange={setConfirm} autoComplete="new-password" required minLength={12} />
        </Field>

        <Button type="submit" variant="primary" block className="auth-submit" disabled={busy}>
          <span>{busy ? 'Updating…' : 'Update password'}</span>
          <ArrowRight className="icon" />
        </Button>

        <Button variant="ghost" block onClick={onSignOut}>
          Sign out
        </Button>
      </form>
    </AuthShell>
  );
}
