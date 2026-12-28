import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, AlertCircle, AlertTriangle, Info, X } from 'lucide-react';
import { api, optionalApi, setAuthHandlers } from './api/client';
import { Shell, type ShellHealth, type ThemeChoice } from './components/Shell';
import { Button } from './components/Primitives';
import { ForcedPasswordView, SignInView } from './pages/AuthView';
import { DashboardPage } from './pages/DashboardPage';
import { FindingsPage } from './pages/FindingsPage';
import { CveDetailPage, ExposureDetailPage } from './pages/ExposureDetailPage';
import { HostsPage } from './pages/HostsPage';
import { HostDetailPage } from './pages/HostDetailPage';
import { ScansPage } from './pages/ScansPage';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { ScopePage } from './pages/ScopePage';
import { LoginsPage } from './pages/LoginsPage';
import { ChecksPage } from './pages/ChecksPage';
import { WorkersPage } from './pages/WorkersPage';
import { SettingsPage } from './pages/SettingsPage';
import { StatusPage } from './pages/StatusPage';
import { PasswordPage } from './pages/PasswordPage';
import type { Finding, MeResponse, ScanRecord, ServerStatus, UserRole, VulnDBSource, WorkersResponse } from './types';
import { ACTIVE_SCAN_STATUSES } from './lib/format';

interface RouteState {
  page: string;
  arg: string;
}

function parseHash(): RouteState {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const parts = raw.split('/');
  const page = parts.shift() || 'overview';
  let arg = parts.join('/');
  try {
    arg = decodeURIComponent(arg);
  } catch {
    arg = '';
  }
  return { page, arg };
}

interface ToastItem {
  id: number;
  tone: 'success' | 'danger' | 'warning' | 'info';
  text: string;
}

const PAGE_META: Record<string, { title: string; group: string }> = {
  overview: { title: 'Overview', group: 'Overview' },
  exposures: { title: 'Exposures', group: 'Overview' },
  exposure: { title: 'Exposure details', group: 'Overview' },
  cve: { title: 'CVE breakdown', group: 'Overview' },
  assets: { title: 'Assets', group: 'Overview' },
  assessments: { title: 'Assessments', group: 'Operations' },
  boundaries: { title: 'Boundaries', group: 'Operations' },
  sensors: { title: 'Sensors', group: 'Operations' },
  credentials: { title: 'Credentials', group: 'Operations' },
  detections: { title: 'Detections', group: 'Operations' },
  health: { title: 'Health', group: 'Platform' },
  access: { title: 'Access', group: 'Platform' },
  password: { title: 'Password', group: 'Account' },
};

const THEME_KEY = 'scoutline.theme';

export function App() {
  const [route, setRoute] = useState<RouteState>(parseHash);
  const [user, setUser] = useState<string | null>(null);
  const [role, setRole] = useState<UserRole>('admin');
  const [mustChange, setMustChange] = useState(false);
  const [authReady, setAuthReady] = useState(false);
  const [authBanner, setAuthBanner] = useState<{ tone: 'success' | 'warning'; text: string } | null>(null);
  const [globalQuery, setGlobalQuery] = useState<string | undefined>(undefined);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const [theme, setTheme] = useState<ThemeChoice>(() => {
    const attr = document.documentElement.dataset.theme;
    return attr === 'light' || attr === 'dark' ? attr : '';
  });

  const [health, setHealth] = useState<ShellHealth>({
    openCount: 0,
    hasCriticalOrKev: false,
    runningScans: 0,
    offlineScanners: 0,
  });

  const pushToast = useCallback((tone: ToastItem['tone'], text: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, tone, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 5200);
  }, []);

  const applyTheme = useCallback((t: ThemeChoice) => {
    setTheme(t);
    if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
    else delete document.documentElement.dataset.theme;
    try {
      if (t) localStorage.setItem(THEME_KEY, t);
      else localStorage.removeItem(THEME_KEY);
    } catch {
      // Ignore storage failures.
    }
  }, []);

  const refreshShell = useCallback(async () => {
    try {
      const [openRes, scansRes, vdbRes, flRes, stRes] = await Promise.all([
        api<Finding[]>('GET', '/api/v1/exposures?state=open'),
        api<ScanRecord[]>('GET', '/api/v1/assessments'),
        optionalApi<VulnDBSource[]>('/api/v1/feeds'),
        optionalApi<WorkersResponse>('/api/v1/sensors'),
        optionalApi<ServerStatus>('/api/v1/health'),
      ]);
      const openArr = openRes || [];
      setHealth({
        openCount: openArr.length,
        hasCriticalOrKev: openArr.some((f) => f.severity === 'critical' || f.kev),
        runningScans: (scansRes || []).filter((s) => ACTIVE_SCAN_STATUSES.has(s.status)).length,
        offlineScanners: (flRes.data?.scanners || []).filter((s) => s.state === 'offline').length,
        vulndbSources: vdbRes.data,
        vulndbMissing: vdbRes.missing,
        version: stRes.data?.version,
      });
    } catch {
      // Individual pages show errors.
    }
  }, []);

  useEffect(() => {
    setAuthHandlers({
      onUnauthorized: (msg) => {
        setUser(null);
        setMustChange(false);
        setAuthBanner(msg && msg !== 'sign in first' ? { tone: 'warning', text: msg } : null);
      },
      onMustChange: () => setMustChange(true),
    });

    api<MeResponse>('GET', '/api/v1/auth/me')
      .then((me) => {
        setUser(me.user);
        setRole(me.role || 'admin');
        setMustChange(Boolean(me.must_change));
      })
      .catch(() => setUser(null))
      .finally(() => setAuthReady(true));
  }, []);

  useEffect(() => {
    const onHash = () => setRoute(parseHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    if (user && !mustChange) refreshShell();
  }, [user, mustChange, route.page, refreshShell]);

  const meta = PAGE_META[route.page] || PAGE_META.overview;

  useEffect(() => {
    if (!authReady) return;
    if (!user) document.title = 'Sign in · Scoutline';
    else if (mustChange) document.title = 'Choose password · Scoutline';
    else document.title = `${meta.title} · Scoutline`;
  }, [authReady, user, mustChange, meta.title]);

  const handleSignOut = async () => {
    try {
      await api('POST', '/api/v1/auth/logout', {});
    } catch {
      // Clear local state regardless.
    }
    setUser(null);
    setMustChange(false);
    setAuthBanner({ tone: 'success', text: 'Your session has ended.' });
  };

  if (!authReady) return null;

  if (!user) {
    return (
      <SignInView
        theme={theme}
        onTheme={applyTheme}
        banner={authBanner}
        onSignedIn={(u, mc) => {
          setUser(u);
          setMustChange(mc);
          setAuthBanner(null);
          api<MeResponse>('GET', '/api/v1/auth/me').then((m) => setRole(m.role || 'admin')).catch(() => {});
        }}
      />
    );
  }

  if (mustChange) {
    return (
      <ForcedPasswordView
        user={user}
        theme={theme}
        onTheme={applyTheme}
        onDone={() => {
          setMustChange(false);
          pushToast('success', 'Password updated. Define your authorized network boundaries to begin.');
          window.location.hash = '#/overview';
        }}
        onSignOut={handleSignOut}
      />
    );
  }

  const activePage = PAGE_META[route.page] ? route.page : 'overview';
  const isAdmin = role === 'admin';
  const isOperator = role === 'admin' || role === 'operator';

  let pageNode = <DashboardPage />;
  if (activePage === 'exposures') {
    pageNode = (
      <FindingsPage
        selectedId={route.arg || undefined}
        initialQuery={globalQuery}
        onSelectId={(id) => {
          window.history.replaceState(null, '', id ? `#/exposures/${encodeURIComponent(id)}` : '#/exposures');
          setRoute({ page: 'exposures', arg: id });
        }}
        onToast={pushToast}
        onRefreshShell={refreshShell}
      />
    );
  } else if (activePage === 'exposure') {
    pageNode = <ExposureDetailPage id={route.arg} onToast={pushToast} onRefreshShell={refreshShell} />;
  } else if (activePage === 'cve') {
    pageNode = <CveDetailPage cve={route.arg} onToast={pushToast} />;
  } else if (activePage === 'assets') {
    pageNode = route.arg ? <HostDetailPage ip={route.arg} /> : <HostsPage />;
  } else if (activePage === 'assessments') {
    pageNode =
      route.arg && route.arg !== 'new' ? (
        <ScanDetailPage scanId={route.arg} onToast={pushToast} />
      ) : (
        <ScansPage focusNew={route.arg === 'new'} onToast={pushToast} onRefreshShell={refreshShell} />
      );
  } else if (activePage === 'boundaries') {
    pageNode = <ScopePage onToast={pushToast} />;
  } else if (activePage === 'credentials') {
    pageNode = <LoginsPage onToast={pushToast} />;
  } else if (activePage === 'detections') {
    pageNode = <ChecksPage isAdmin={isAdmin} isOperator={isOperator} onToast={pushToast} />;
  } else if (activePage === 'sensors') {
    pageNode = <WorkersPage onToast={pushToast} />;
  } else if (activePage === 'health') {
    pageNode = <StatusPage onToast={pushToast} onRefreshShell={refreshShell} />;
  } else if (activePage === 'access') {
    pageNode = <SettingsPage currentUser={user} onToast={pushToast} />;
  } else if (activePage === 'password') {
    pageNode = <PasswordPage user={user} onToast={pushToast} onDone={() => { window.location.hash = '#/overview'; }} />;
  }

  return (
    <>
      <Shell
        currentPage={activePage}
        pageTitle={meta.title}
        crumbGroup={meta.group}
        user={user}
        role={role}
        theme={theme}
        onTheme={applyTheme}
        onSignOut={handleSignOut}
        health={health}
        onGlobalSearch={(q) => {
          setGlobalQuery(q);
          window.location.hash = '#/exposures';
        }}
      >
        {pageNode}
      </Shell>

      <div className="toast-stack" aria-live="polite" aria-atomic="false">
        {toasts.map((t) => {
          const Icon =
            t.tone === 'success' ? CheckCircle2 : t.tone === 'danger' ? AlertCircle : t.tone === 'warning' ? AlertTriangle : Info;
          const color =
            t.tone === 'success' ? 'var(--success)' : t.tone === 'danger' ? 'var(--danger)' : t.tone === 'warning' ? 'var(--warning)' : 'var(--info)';
          return (
            <div key={t.id} className="toast" role={t.tone === 'danger' ? 'alert' : 'status'}>
              <Icon size={16} style={{ color, flexShrink: 0, marginTop: 1 }} />
              <span style={{ flex: 1 }}>{t.text}</span>
              <Button variant="ghost" size="sm" iconOnly aria-label="Dismiss notification" onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}>
                <X className="icon icon--sm" />
              </Button>
            </div>
          );
        })}
      </div>
    </>
  );
}
