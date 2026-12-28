import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  ChevronDown,
  ChevronRight,
  Crosshair,
  HelpCircle,
  Info,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Monitor,
  Moon,
  Network,
  Radar,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { LogoMark } from './Logo';
import { Button, Modal } from './Primitives';
import type { VulnDBSource } from '../types';
import { plural } from '../lib/format';

export type ThemeChoice = 'light' | 'dark' | '';

export interface ShellHealth {
  openCount: number;
  hasCriticalOrKev: boolean;
  runningScans: number;
  offlineScanners: number;
  vulndbSources?: VulnDBSource[];
  vulndbMissing?: boolean;
  version?: string;
}

interface NavItem {
  id: string;
  label: string;
  href: string;
  icon: React.ReactNode;
  badge?: string;
  badgeTone?: 'critical' | 'warning' | 'accent';
}

interface NavGroup {
  id: string;
  label: string;
  items: NavItem[];
}

export function Shell({
  currentPage,
  pageTitle,
  crumbGroup,
  user,
  role,
  theme,
  onTheme,
  onSignOut,
  onGlobalSearch,
  health,
  children,
}: {
  currentPage: string;
  pageTitle: string;
  crumbGroup: string;
  user: string;
  role?: string;
  theme: ThemeChoice;
  onTheme: (t: ThemeChoice) => void;
  onSignOut: () => void;
  onGlobalSearch: (q: string) => void;
  health: ShellHealth;
  children: React.ReactNode;
}) {
  const [navOpen, setNavOpen] = useState(false);
  const [jump, setJump] = useState('');
  const [globalQ, setGlobalQ] = useState('');
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [userOpen, setUserOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);

  const userRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (userOpen && userRef.current && !userRef.current.contains(e.target as Node)) setUserOpen(false);
      if (notifOpen && notifRef.current && !notifRef.current.contains(e.target as Node)) setNotifOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setUserOpen(false);
        setNotifOpen(false);
        setNavOpen(false);
      }
    };
    document.addEventListener('click', onDocClick);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('click', onDocClick);
      document.removeEventListener('keydown', onKey);
    };
  }, [userOpen, notifOpen]);

  const groups: NavGroup[] = useMemo(
    () => [
      {
        id: 'overview',
        label: 'Overview',
        items: [
          {
            id: 'overview',
            label: 'Overview',
            href: '#/overview',
            icon: <LayoutDashboard className="icon" />,
          },
          {
            id: 'exposures',
            label: 'Exposures',
            href: '#/exposures',
            icon: <ShieldAlert className="icon" />,
            badge: health.openCount > 0 ? health.openCount.toLocaleString() : undefined,
            badgeTone: health.hasCriticalOrKev ? 'critical' : undefined,
          },
          {
            id: 'assets',
            label: 'Assets',
            href: '#/assets',
            icon: <Server className="icon" />,
          },
        ],
      },
      {
        id: 'operations',
        label: 'Operations',
        items: [
          {
            id: 'assessments',
            label: 'Assessments',
            href: '#/assessments',
            icon: <Radar className="icon" />,
            badge: health.runningScans > 0 ? `${health.runningScans} active` : undefined,
            badgeTone: 'accent',
          },
          {
            id: 'boundaries',
            label: 'Boundaries',
            href: '#/boundaries',
            icon: <Crosshair className="icon" />,
          },
          {
            id: 'sensors',
            label: 'Sensors',
            href: '#/sensors',
            icon: <Network className="icon" />,
            badge: health.offlineScanners > 0 ? `${health.offlineScanners} down` : undefined,
            badgeTone: 'warning',
          },
          {
            id: 'credentials',
            label: 'Credentials',
            href: '#/credentials',
            icon: <KeyRound className="icon" />,
          },
          {
            id: 'detections',
            label: 'Detections',
            href: '#/detections',
            icon: <ShieldCheck className="icon" />,
          },
        ],
      },
      {
        id: 'platform',
        label: 'Platform',
        items: [
          {
            id: 'health',
            label: 'Health',
            href: '#/health',
            icon: <Activity className="icon" />,
            badge: (health.vulndbSources || []).some((d) => d.error) ? '!' : undefined,
            badgeTone: 'warning',
          },
          ...(role === 'admin' || !role
            ? [
                {
                  id: 'access',
                  label: 'Access',
                  href: '#/access',
                  icon: <Users className="icon" />,
                },
              ]
            : []),
        ],
      },
    ],
    [health, role],
  );

  const q = jump.trim().toLowerCase();
  const visibleGroups = useMemo(() => {
    if (!q) return groups;
    return groups
      .map((g) => ({
        ...g,
        items: g.items.filter((i) => i.label.toLowerCase().includes(q)),
      }))
      .filter((g) => g.items.length > 0);
  }, [groups, q]);

  const notifications = useMemo(() => {
    const items: Array<{ id: string; title: string; detail: string; href: string }> = [];
    if (health.runningScans > 0) {
      items.push({
        id: 'assessments',
        title: health.runningScans === 1 ? 'Assessment in progress' : `${health.runningScans} assessments active`,
        detail: 'Exposures refresh automatically on completion.',
        href: '#/assessments',
      });
    }
    if (health.offlineScanners > 0) {
      items.push({
        id: 'sensors',
        title: plural(health.offlineScanners, 'sensor unreachable', 'sensors unreachable'),
        detail: 'Queued slices reassign to available sensors.',
        href: '#/sensors',
      });
    }
    const failedDb = (health.vulndbSources || []).filter((d) => d.error);
    if (failedDb.length > 0) {
      items.push({
        id: 'vulndb',
        title: `${plural(failedDb.length, 'feed', 'feeds')} reported sync errors`,
        detail: 'Open Health to review feed logs and retry.',
        href: '#/health',
      });
    }
    return items;
  }, [health]);

  const effectiveDark =
    theme === 'dark' || (theme === '' && typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches);

  const initial = (user.match(/[A-Za-z0-9]/) || ['?'])[0].toUpperCase();

  return (
    <div className={`shell ${navOpen ? 'shell--nav-open' : ''}`.trim()}>
      <a className="skip-link" href="#content">
        Skip to content
      </a>

      <aside className="sidebar" aria-label="Primary navigation">
        <div className="sidebar__head">
          <a className="brand" href="#/overview" onClick={() => setNavOpen(false)}>
            <LogoMark className="brand__logo" />
            <span>Scoutline</span>
          </a>
          <Button
            variant="ghost"
            size="sm"
            iconOnly
            className="sidebar__close"
            onClick={() => setNavOpen(false)}
            aria-label="Close navigation"
          >
            <X className="icon" />
          </Button>
        </div>

        <div className="sidebar__jump">
          <div className="input-wrap">
            <Search className="icon icon--sm" />
            <input
              type="search"
              className="input"
              placeholder="Jump to…"
              aria-label="Filter navigation"
              value={jump}
              onChange={(e) => setJump(e.target.value)}
            />
          </div>
        </div>

        <nav className="sidebar__nav" aria-label="Main">
          {visibleGroups.map((g) => {
            const isCollapsed = !q && collapsed[g.id];
            return (
              <div key={g.id}>
                <button
                  type="button"
                  className="nav-group__trigger"
                  aria-expanded={!isCollapsed}
                  onClick={() => setCollapsed((prev) => ({ ...prev, [g.id]: !prev[g.id] }))}
                >
                  <span>{g.label}</span>
                  {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                </button>
                {!isCollapsed ? (
                  <div className="nav-group__list">
                    {g.items.map((item) => (
                      <a
                        key={item.id}
                        href={item.href}
                        className="nav-item"
                        aria-current={currentPage === item.id ? 'page' : undefined}
                        onClick={() => setNavOpen(false)}
                      >
                        {item.icon}
                        <span>{item.label}</span>
                        {item.badge ? (
                          <span className="nav-item__count" data-tone={item.badgeTone}>
                            {item.badge}
                          </span>
                        ) : null}
                      </a>
                    ))}
                  </div>
                ) : null}
              </div>
            );
          })}
        </nav>
      </aside>

      <div className="scrim" onClick={() => setNavOpen(false)} />

      <div className="main-col">
        <header className="topbar">
          <Button
            variant="ghost"
            iconOnly
            className="nav-toggle"
            aria-label="Open navigation"
            aria-expanded={navOpen}
            onClick={() => setNavOpen((v) => !v)}
          >
            <Menu className="icon" />
          </Button>

          <div className="topbar__title-block">
            <span className="topbar__crumb">{crumbGroup}</span>
            <span className="topbar__sep" aria-hidden="true">/</span>
            <h1 className="topbar__page">{pageTitle}</h1>
          </div>

          <div className="spacer" />

          <form
            className="topbar__search"
            role="search"
            onSubmit={(e) => {
              e.preventDefault();
              onGlobalSearch(globalQ);
            }}
          >
            <div className="input-wrap">
              <Search className="icon icon--sm" />
              <input
                type="search"
                className="input"
                placeholder="Search exposures…"
                aria-label="Search exposures globally"
                value={globalQ}
                onChange={(e) => setGlobalQ(e.target.value)}
              />
            </div>
          </form>

          <div className="topbar__actions">
            <Button
              variant="ghost"
              iconOnly
              aria-label="Help"
              title="Help"
              onClick={() => setHelpOpen(true)}
            >
              <HelpCircle className="icon" />
            </Button>

            <div className="menu-wrap" ref={notifRef}>
              <span className="icon-dot-wrap">
                <Button
                  variant="ghost"
                  iconOnly
                  aria-label="Notifications"
                  title="Notifications"
                  aria-expanded={notifOpen}
                  onClick={() => {
                    setNotifOpen((v) => !v);
                    setUserOpen(false);
                  }}
                >
                  <Bell className="icon" />
                </Button>
                {notifications.length > 0 ? <span className="notif-dot" aria-hidden="true" /> : null}
              </span>
              {notifOpen ? (
                <div className="popover" role="region" aria-label="Notifications">
                  <div style={{ padding: '6px 10px', fontSize: 'var(--fs-sm)', fontWeight: 600 }}>
                    Notifications
                  </div>
                  <div className="popover__sep" />
                  {notifications.length === 0 ? (
                    <div style={{ padding: '12px 10px', fontSize: 'var(--fs-sm)', color: 'var(--text-3)' }}>
                      No active alerts right now.
                    </div>
                  ) : (
                    notifications.map((n) => (
                      <a
                        key={n.id}
                        href={n.href}
                        className="popover__item"
                        style={{ height: 'auto', padding: '8px 10px', flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}
                        onClick={() => setNotifOpen(false)}
                      >
                        <b style={{ fontSize: 'var(--fs-sm)' }}>{n.title}</b>
                        <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>{n.detail}</span>
                      </a>
                    ))
                  )}
                </div>
              ) : null}
            </div>

            <Button
              variant="ghost"
              iconOnly
              aria-label="Toggle light and dark theme"
              title="Toggle theme"
              onClick={() => onTheme(effectiveDark ? 'light' : 'dark')}
            >
              {effectiveDark ? <Sun className="icon" /> : <Moon className="icon" />}
            </Button>

            <div className="menu-wrap" ref={userRef}>
              <button
                type="button"
                className="user-btn"
                aria-label="Account menu"
                aria-expanded={userOpen}
                onClick={() => {
                  setUserOpen((v) => !v);
                  setNotifOpen(false);
                }}
              >
                <span className="avatar" aria-hidden="true">{initial}</span>
                <span className="user-btn__name" style={{ fontSize: 'var(--fs-sm)', fontWeight: 500 }}>{user}</span>
                <ChevronDown size={14} className="text-subtle" />
              </button>

              {userOpen ? (
                <div className="popover">
                  <div className="popover__header">
                    <span className="avatar" style={{ width: 32, height: 32 }}>{initial}</span>
                    <div>
                      <b style={{ display: 'block', fontSize: 'var(--fs-sm)' }}>{user}</b>
                      <span style={{ fontSize: 'var(--fs-xs)', color: 'var(--text-3)' }}>Signed in</span>
                    </div>
                  </div>
                  <div className="popover__sep" />
                  <div className="popover__row">
                    <span>Theme</span>
                    <div className="seg" role="group" aria-label="Theme selection">
                      <button
                        type="button"
                        aria-pressed={theme === 'light'}
                        title="Light"
                        onClick={() => onTheme('light')}
                      >
                        <Sun size={13} />
                      </button>
                      <button
                        type="button"
                        aria-pressed={theme === 'dark'}
                        title="Dark"
                        onClick={() => onTheme('dark')}
                      >
                        <Moon size={13} />
                      </button>
                      <button
                        type="button"
                        aria-pressed={theme === ''}
                        title="Match system"
                        onClick={() => onTheme('')}
                      >
                        <Monitor size={13} />
                      </button>
                    </div>
                  </div>
                  <div className="popover__sep" />
                  <a href="#/password" className="popover__item" onClick={() => setUserOpen(false)}>
                    <KeyRound size={15} />
                    <span>Password</span>
                  </a>
                  <a href="#/health" className="popover__item" onClick={() => setUserOpen(false)}>
                    <Info size={15} />
                    <span>Platform info</span>
                    {health.version ? (
                      <span className="text-subtle" style={{ marginLeft: 'auto', fontSize: 'var(--fs-xs)' }}>
                        {health.version}
                      </span>
                    ) : null}
                  </a>
                  <div className="popover__sep" />
                  <button
                    type="button"
                    className="popover__item popover__item--danger"
                    onClick={() => {
                      setUserOpen(false);
                      onSignOut();
                    }}
                  >
                    <LogOut size={15} />
                    <span>Sign out</span>
                  </button>
                </div>
              ) : null}
            </div>
          </div>
        </header>

        <main className="content" id="content" tabIndex={-1}>
          {children}
        </main>
      </div>

      {helpOpen ? (
        <Modal
          title="Scoutline quick guide"
          desc="Non-destructive asset discovery and exposure prioritization."
          onClose={() => setHelpOpen(false)}
          footer={<Button variant="secondary" onClick={() => setHelpOpen(false)}>Close</Button>}
        >
          <p style={{ fontSize: 'var(--fs-sm)', color: 'var(--text-2)' }}>
            Every target is validated against your authorized Boundaries before any probe leaves the host.
            Audits are strictly read-only — no exploitation or credential guessing is performed.
          </p>
          <ol className="steps-list">
            <li><b>Boundaries:</b> declare authorized IP ranges and domain rules first.</li>
            <li><b>Assessments:</b> run standard, low-impact, or banner-only collections on demand or via schedules.</li>
            <li><b>Exposures:</b> prioritize remediation using CVSS severity, CISA KEV presence, and EPSS scoring.</li>
            <li><b>Credentials:</b> enroll read-only SSH or WinRM accounts for package-level verification.</li>
          </ol>
        </Modal>
      ) : null}
    </div>
  );
}
