import type { Finding, FindingState, ScanStatus, Severity } from '../types';

export function isZeroTime(t?: string): boolean {
  return !t || t.startsWith('0001-01-01');
}

export function fmtDate(t?: string): string {
  if (isZeroTime(t)) return '—';
  const d = new Date(t!);
  if (Number.isNaN(d.getTime())) return String(t);
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function fmtDay(t?: string): string {
  if (isZeroTime(t)) return '—';
  const d = new Date(t!);
  if (Number.isNaN(d.getTime())) return String(t);
  return d.toLocaleDateString(undefined, { dateStyle: 'medium' });
}

export function ago(t?: string): string {
  if (isZeroTime(t)) return '—';
  const s = (Date.now() - new Date(t!).getTime()) / 1000;
  if (Number.isNaN(s)) return String(t);
  if (s < 0) return fmtDate(t);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 14) return `${Math.floor(s / 86400)}d ago`;
  return fmtDay(t);
}

export function duration(from?: string, to?: string): string {
  if (isZeroTime(from)) return '—';
  const end = isZeroTime(to) ? Date.now() : new Date(to!).getTime();
  let s = Math.max(0, Math.round((end - new Date(from!).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  s %= 60;
  if (m < 60) return `${m}m ${s}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

export function pct(x?: number): string {
  const p = (Number(x) || 0) * 100;
  return `${p < 10 ? p.toFixed(1) : p.toFixed(0)}%`;
}

export function plural(n: number, one: string, many: string): string {
  return `${Number(n).toLocaleString()} ${n === 1 ? one : many}`;
}

export function splitLines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function hostPort(f: Pick<Finding, 'host' | 'ip' | 'port'>): string {
  const host = f.host || f.ip || '?';
  return Number(f.port) === 0 ? host : `${host}:${f.port}`;
}

export function cap(s?: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : '';
}

export function riskBand(score: number): 'critical' | 'high' | 'medium' | 'low' {
  if (score >= 70) return 'critical';
  if (score >= 40) return 'high';
  if (score >= 20) return 'medium';
  return 'low';
}

export function platformLabel(os?: string, arch?: string): string {
  const map: Record<string, string> = { linux: 'Linux', windows: 'Windows', darwin: 'macOS' };
  const name = (os && map[os]) || os || '';
  return arch ? `${name} ${arch}` : name;
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const STATE_LABEL: Record<FindingState, string> = {
  open: 'Active',
  fixed: 'Resolved',
  accepted: 'Deferred',
  false_positive: 'Dismissed',
};

export const SCAN_LABEL: Record<ScanStatus, string> = {
  queued: 'Pending',
  running: 'In progress',
  stopping: 'Halting',
  done: 'Complete',
  failed: 'Error',
  stopped: 'Halted',
};

export const ACTIVE_SCAN_STATUSES = new Set<ScanStatus>(['queued', 'running', 'stopping']);

export const CONFIDENCE_INFO: Record<string, [string, string]> = {
  version: ['Banner match', 'Reported software version sits within the impacted range.'],
  version_only: [
    'Unverified build',
    'Banner version looks impacted, though Linux/OS vendors often backport fixes without changing it. Confirm the package build.',
  ],
  package: [
    'Package audit',
    'Collected package version is older than the vendor patch level reported in the advisory.',
  ],
  confirmed: ['Verified', 'Direct non-destructive probe confirmed this condition.'],
};

export const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
