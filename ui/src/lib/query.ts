import type { Finding, HostView } from '../types';

interface Clause {
  negate: boolean;
  key?: string;
  op?: ':' | '>=' | '>' | '<=' | '<';
  value: string;
}

function parseQuery(raw: string): Clause[] {
  const out: Clause[] = [];
  const tokens = raw.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
  for (const tok of tokens) {
    let s = tok;
    let negate = false;
    if (s.startsWith('-') && s.length > 1) {
      negate = true;
      s = s.slice(1);
    }
    const cmp = s.match(/^([a-zA-Z_]+)(>=|<=|>|<|:)(.+)$/);
    if (cmp) {
      out.push({
        negate,
        key: cmp[1].toLowerCase(),
        op: cmp[2] as Clause['op'],
        value: cmp[3].replace(/^"|"$/g, '').toLowerCase(),
      });
    } else {
      out.push({ negate, value: s.replace(/^"|"$/g, '').toLowerCase() });
    }
  }
  return out;
}

function cmpNum(actual: number, op: Clause['op'], targetRaw: string): boolean {
  const t = Number(targetRaw);
  if (Number.isNaN(t)) return false;
  if (op === '>=') return actual >= t;
  if (op === '>') return actual > t;
  if (op === '<=') return actual <= t;
  if (op === '<') return actual < t;
  return Math.round(actual) === Math.round(t);
}

/**
 * Matches an exposure against free-text terms and structured operators:
 *   severity:critical | sev:high | kev:true | state:open | port:443 | cve:2024 | host:10.0 | risk>=70
 * Prefix any term with `-` to negate (e.g. `-severity:info`).
 */
export function matchExposureQuery(f: Finding, rawQuery: string): boolean {
  const q = rawQuery.trim();
  if (!q) return true;
  const clauses = parseQuery(q);
  for (const c of clauses) {
    let ok = false;
    if (!c.key) {
      ok = [f.host, f.ip, f.title, f.cve, f.product, f.id, String(f.port)]
        .some((x) => x && String(x).toLowerCase().includes(c.value));
    } else if (c.key === 'sev' || c.key === 'severity') {
      ok = String(f.severity || '').toLowerCase() === c.value;
    } else if (c.key === 'kev') {
      const want = c.value === 'true' || c.value === 'yes' || c.value === '1';
      ok = Boolean(f.kev) === want;
    } else if (c.key === 'state' || c.key === 'status') {
      ok = String(f.state || '').toLowerCase().includes(c.value);
    } else if (c.key === 'port') {
      ok = cmpNum(Number(f.port) || 0, c.op, c.value);
    } else if (c.key === 'risk') {
      ok = cmpNum(Number(f.risk_score) || 0, c.op, c.value);
    } else if (c.key === 'cvss') {
      ok = cmpNum(Number(f.cvss) || 0, c.op, c.value);
    } else if (c.key === 'cve') {
      ok = String(f.cve || '').toLowerCase().includes(c.value);
    } else if (c.key === 'host' || c.key === 'ip' || c.key === 'asset') {
      ok = `${f.host || ''} ${f.ip || ''}`.toLowerCase().includes(c.value);
    } else if (c.key === 'product' || c.key === 'sw') {
      ok = `${f.product || ''} ${f.product_version || ''}`.toLowerCase().includes(c.value);
    } else if (c.key === 'confidence' || c.key === 'conf') {
      ok = String(f.confidence || '').toLowerCase().includes(c.value);
    } else {
      ok = `${f.title || ''} ${f.cve || ''} ${f.host || ''}`.toLowerCase().includes(c.value);
    }
    if (c.negate ? ok : !ok) return false;
  }
  return true;
}

/**
 * Matches an asset against free-text terms and structured operators:
 *   os:linux | port:22 | tag:prod | kev:true | risk>=40 | ip:10.0
 */
export function matchAssetQuery(h: HostView, osName: string, rawQuery: string): boolean {
  const q = rawQuery.trim();
  if (!q) return true;
  const clauses = parseQuery(q);
  const osLow = osName.toLowerCase();
  const ports = (h.services || []).map((s) => s.port);
  const tagsLow = (h.tags || []).map((t) => t.toLowerCase());
  for (const c of clauses) {
    let ok = false;
    if (!c.key) {
      ok = h.ip.toLowerCase().includes(c.value) ||
        (h.host || '').toLowerCase().includes(c.value) ||
        osLow.includes(c.value) ||
        tagsLow.some((t) => t.includes(c.value));
    } else if (c.key === 'os') {
      ok = osLow.includes(c.value);
    } else if (c.key === 'tag') {
      ok = tagsLow.some((t) => t === c.value || t.includes(c.value));
    } else if (c.key === 'port') {
      const target = Number(c.value);
      ok = !Number.isNaN(target) && ports.includes(target);
    } else if (c.key === 'kev') {
      const want = c.value === 'true' || c.value === 'yes' || c.value === '1';
      ok = (h.kev > 0) === want;
    } else if (c.key === 'risk') {
      ok = cmpNum(Number(h.max_risk) || 0, c.op, c.value);
    } else if (c.key === 'ip' || c.key === 'host' || c.key === 'asset') {
      ok = `${h.ip} ${h.host || ''}`.toLowerCase().includes(c.value);
    } else {
      ok = `${h.ip} ${h.host || ''} ${osLow}`.includes(c.value);
    }
    if (c.negate ? ok : !ok) return false;
  }
  return true;
}
