import React, { useId } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Info,
  Server,
  FileCode2,
  User,
  Globe,
  X,
} from 'lucide-react';
import type { FindingState, ScanStatus, Severity } from '../types';
import { ago, cap, CONFIDENCE_INFO, CVE_RE, fmtDate, riskBand, SCAN_LABEL, SEVERITIES, STATE_LABEL } from '../lib/format';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
  size?: 'sm' | 'md' | 'lg';
  iconOnly?: boolean;
  block?: boolean;
  href?: string;
}

export function Button({
  variant = 'secondary',
  size = 'md',
  iconOnly = false,
  block = false,
  className = '',
  href,
  children,
  type = 'button',
  ...rest
}: ButtonProps) {
  const cls = [
    'btn',
    `btn--${variant}`,
    size !== 'md' ? `btn--${size}` : '',
    iconOnly ? 'btn--icon' : '',
    block ? 'btn--block' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  if (href) {
    return (
      <a className={cls} href={href} aria-label={rest['aria-label']} title={rest.title}>
        {children}
      </a>
    );
  }
  return (
    <button type={type} className={cls} {...rest}>
      {children}
    </button>
  );
}

export function Field({
  label,
  hint,
  htmlFor,
  children,
}: {
  label: string;
  hint?: React.ReactNode;
  htmlFor?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="field">
      <label className="label" htmlFor={htmlFor}>
        {label}
      </label>
      {children}
      {hint ? <p className="hint">{hint}</p> : null}
    </div>
  );
}

export function CheckField({
  label,
  hint,
  checked,
  onChange,
  disabled,
  required,
  id,
}: {
  label: string;
  hint?: React.ReactNode;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  required?: boolean;
  id?: string;
}) {
  const autoId = useId();
  const fieldId = id || autoId;
  return (
    <div className="check-row">
      <label className="check-label" htmlFor={fieldId}>
        <input
          id={fieldId}
          type="checkbox"
          className="checkbox"
          checked={checked}
          disabled={disabled}
          required={required}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span>{label}</span>
      </label>
      {hint ? <p className="hint" style={{ paddingLeft: 24 }}>{hint}</p> : null}
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  disabled,
  label,
  hint,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  label: string;
  hint?: React.ReactNode;
}) {
  const id = useId();
  return (
    <div className="check-row">
      <div className="check-label">
        <span className="switch">
          <input
            id={id}
            type="checkbox"
            checked={checked}
            disabled={disabled}
            onChange={(e) => onChange(e.target.checked)}
          />
          <span className="switch__track" />
        </span>
        <label htmlFor={id} style={{ cursor: 'pointer', fontWeight: 500 }}>
          {label}
        </label>
      </div>
      {hint ? <p className="hint" style={{ paddingLeft: 36 }}>{hint}</p> : null}
    </div>
  );
}

export function Card({
  title,
  sub,
  actions,
  flush = false,
  className = '',
  children,
}: {
  title?: React.ReactNode;
  sub?: React.ReactNode;
  actions?: React.ReactNode;
  flush?: boolean;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <section className={`card ${className}`.trim()}>
      {title ? (
        <div className="card__head">
          <div>
            <h2 className="card__title">{title}</h2>
            {sub ? <p className="card__sub">{sub}</p> : null}
          </div>
          {actions ? <div className="card__actions">{actions}</div> : null}
        </div>
      ) : null}
      {flush ? children : <div className="card__body">{children}</div>}
    </section>
  );
}

export function PageHeader({
  title,
  desc,
  actions,
}: {
  title: React.ReactNode;
  desc?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="page-header">
      <div>
        <h2 className="page-header__title">{title}</h2>
        {desc ? <p className="page-header__desc">{desc}</p> : null}
      </div>
      {actions ? <div className="page-header__actions">{actions}</div> : null}
    </div>
  );
}

export function KpiTile({
  label,
  value,
  meta,
  icon,
  tone,
  accentBar = false,
}: {
  label: string;
  value: string | number;
  meta?: React.ReactNode;
  icon?: React.ReactNode;
  tone?: 'critical' | 'high' | 'warning' | 'accent';
  accentBar?: boolean;
}) {
  const toneVar =
    tone === 'critical'
      ? 'var(--sev-critical)'
      : tone === 'high'
        ? 'var(--sev-high)'
        : tone === 'warning'
          ? 'var(--warning)'
          : tone === 'accent'
            ? 'var(--accent)'
            : undefined;

  const isSev = Boolean(tone && (typeof value === 'number' ? value > 0 : true));

  return (
    <div
      className={`kpi ${accentBar ? 'kpi--accent-bar' : ''} ${isSev ? 'kpi--sev' : ''}`.trim()}
      style={isSev && toneVar ? ({ '--kpi-tone': toneVar } as React.CSSProperties) : undefined}
    >
      <div className="kpi__label">
        {icon}
        <span>{label}</span>
      </div>
      <div className="kpi__value">{typeof value === 'number' ? value.toLocaleString() : value}</div>
      {meta ? <div className="kpi__meta">{meta}</div> : null}
    </div>
  );
}

export function SeverityMeter({ severity }: { severity: Severity | string }) {
  const s = SEVERITIES.includes(severity as Severity) ? (severity as Severity) : 'info';
  return (
    <span className="sev" data-sev={s}>
      <span className="sev__bars" aria-hidden="true">
        <i />
        <i />
        <i />
        <i />
      </span>
      <span>{s === 'info' ? 'Info' : cap(s)}</span>
    </span>
  );
}

export function RiskMeter({ score }: { score: number }) {
  const n = Math.round(Number(score) || 0);
  const band = riskBand(n);
  return (
    <span className="risk-meter" title={`Risk ${n} of 100: severity, known exploitation and EPSS`}>
      <b className="num">{n}</b>
      <span className="risk-meter__bar" aria-hidden="true">
        <span className="risk-meter__fill" data-band={band} style={{ width: `${Math.min(100, Math.max(0, n))}%` }} />
      </span>
    </span>
  );
}

type GlyphKind = 'new' | 'in_progress' | 'pending' | 'resolved' | 'closed' | 'failed';

export function StatusGlyph({ kind, label }: { kind: GlyphKind; label: string }) {
  let glyph: React.ReactNode = <span className="status__dashed" />;
  if (kind === 'new') glyph = <span className="status__dot" />;
  else if (kind === 'in_progress') glyph = <span className="status__half" />;
  else if (kind === 'resolved') glyph = <Check size={13} style={{ color: 'var(--success)' }} />;
  else if (kind === 'closed') glyph = <span className="status__struck" />;
  else if (kind === 'failed') glyph = <AlertCircle size={13} style={{ color: 'var(--danger)' }} />;

  return (
    <span className="status">
      <span className="status__glyph" aria-hidden="true">
        {glyph}
      </span>
      <span>{label}</span>
    </span>
  );
}

export function FindingStateBadge({ state }: { state: FindingState }) {
  const map: Record<FindingState, GlyphKind> = {
    open: 'new',
    fixed: 'resolved',
    accepted: 'closed',
    false_positive: 'closed',
  };
  return <StatusGlyph kind={map[state] || 'pending'} label={STATE_LABEL[state] || state} />;
}

export function ScanStateBadge({ status }: { status: ScanStatus }) {
  const map: Record<ScanStatus, GlyphKind> = {
    queued: 'pending',
    running: 'in_progress',
    stopping: 'in_progress',
    done: 'resolved',
    failed: 'failed',
    stopped: 'closed',
  };
  return <StatusGlyph kind={map[status] || 'pending'} label={SCAN_LABEL[status] || status} />;
}

export function Chip({
  kind,
  children,
}: {
  kind?: 'host' | 'user' | 'address' | 'file';
  children: React.ReactNode;
}) {
  let icon: React.ReactNode = null;
  if (kind === 'host') icon = <Server size={11} aria-hidden="true" />;
  else if (kind === 'user') icon = <User size={11} aria-hidden="true" />;
  else if (kind === 'address') icon = <Globe size={11} aria-hidden="true" />;
  else if (kind === 'file') icon = <FileCode2 size={11} aria-hidden="true" />;

  return (
    <span className="chip">
      {icon}
      <span>{children}</span>
    </span>
  );
}

export function CveLink({ cve }: { cve?: string }) {
  if (!cve) return null;
  if (!CVE_RE.test(cve)) return <span className="mono">{cve}</span>;
  return (
    <a
      href={`https://nvd.nist.gov/vuln/detail/${cve}`}
      target="_blank"
      rel="noopener noreferrer"
      className="mono"
      style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
    >
      {cve}
      <ExternalLink size={12} aria-hidden="true" />
    </a>
  );
}

export function ConfidenceText({ confidence }: { confidence?: string }) {
  const info = confidence ? CONFIDENCE_INFO[confidence] : undefined;
  if (!info) return <span>{confidence || '—'}</span>;
  return <span title={info[1]}>{info[0]}</span>;
}

export function TimeAgo({ value }: { value?: string }) {
  return (
    <time dateTime={value && !value.startsWith('0001-01-01') ? value : undefined} title={fmtDate(value)}>
      {ago(value)}
    </time>
  );
}

export function Alert({
  tone = 'info',
  children,
  onDismiss,
}: {
  tone?: 'info' | 'success' | 'warning' | 'danger';
  children: React.ReactNode;
  onDismiss?: () => void;
}) {
  const Icon =
    tone === 'danger' ? AlertCircle : tone === 'warning' ? AlertTriangle : tone === 'success' ? CheckCircle2 : Info;
  return (
    <div className="alert" data-tone={tone} role={tone === 'danger' ? 'alert' : 'status'}>
      <Icon className="icon" aria-hidden="true" />
      <div className="alert__body">{children}</div>
      {onDismiss ? (
        <Button variant="ghost" size="sm" iconOnly onClick={onDismiss} aria-label="Dismiss">
          <X className="icon icon--sm" />
        </Button>
      ) : null}
    </div>
  );
}

export function Callout({ title, children }: { title?: string; children: React.ReactNode }) {
  return (
    <div className="callout">
      <Info className="icon" aria-hidden="true" />
      <div>
        {title ? <b style={{ color: 'var(--text)', display: 'block', marginBottom: 2 }}>{title}</b> : null}
        {children}
      </div>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  text,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  text?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="empty">
      <div className="empty__icon">{icon}</div>
      <div className="empty__title">{title}</div>
      {text ? <p className="empty__text">{text}</p> : null}
      {action ? <div className="empty__actions">{action}</div> : null}
    </div>
  );
}

export function KvList({ rows }: { rows: Array<[string, React.ReactNode] | null | false | undefined> }) {
  const filtered = rows.filter((r): r is [string, React.ReactNode] => Boolean(r && r[1] !== null && r[1] !== undefined && r[1] !== ''));
  return (
    <dl className="kv">
      {filtered.map(([k, v]) => (
        <React.Fragment key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

export function Pagination({
  total,
  page,
  pageSize = 25,
  onPage,
}: {
  total: number;
  page: number;
  pageSize?: number;
  onPage: (p: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (total === 0) return null;
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);

  const visible: number[] = [];
  for (let i = 1; i <= pages; i++) {
    if (i === 1 || i === pages || Math.abs(i - page) <= 1) {
      visible.push(i);
    }
  }

  return (
    <div className="pagination" aria-live="polite">
      <span className="num">
        Showing {start.toLocaleString()}–{end.toLocaleString()} of {total.toLocaleString()}
      </span>
      {pages > 1 ? (
        <div className="pagination__btns">
          <button
            type="button"
            className="page-btn"
            disabled={page <= 1}
            onClick={() => onPage(page - 1)}
            aria-label="Previous page"
          >
            <ChevronLeft size={14} />
          </button>
          {visible.map((p, idx) => {
            const prev = visible[idx - 1];
            return (
              <React.Fragment key={p}>
                {prev && p - prev > 1 ? <span className="text-subtle" style={{ padding: '0 4px' }}>…</span> : null}
                <button
                  type="button"
                  className="page-btn"
                  aria-current={p === page ? 'page' : undefined}
                  onClick={() => onPage(p)}
                >
                  {p}
                </button>
              </React.Fragment>
            );
          })}
          <button
            type="button"
            className="page-btn"
            disabled={page >= pages}
            onClick={() => onPage(page + 1)}
            aria-label="Next page"
          >
            <ChevronRight size={14} />
          </button>
        </div>
      ) : null}
    </div>
  );
}

export function Modal({
  title,
  desc,
  wide = false,
  onClose,
  footer,
  children,
}: {
  title: string;
  desc?: string;
  wide?: boolean;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={`modal ${wide ? 'modal--wide' : ''}`.trim()}>
        <div className="modal__head">
          <div>
            <h2 className="modal__title">{title}</h2>
            {desc ? <p className="modal__desc">{desc}</p> : null}
          </div>
          <Button variant="ghost" size="sm" iconOnly onClick={onClose} aria-label="Close dialog">
            <X className="icon" />
          </Button>
        </div>
        <div className="modal__body">{children}</div>
        {footer ? <div className="modal__foot">{footer}</div> : null}
      </div>
    </div>
  );
}
