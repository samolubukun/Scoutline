export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingState = 'open' | 'fixed' | 'accepted' | 'false_positive';
export type ScanStatus = 'queued' | 'running' | 'stopping' | 'done' | 'failed' | 'stopped';

export type UserRole = 'admin' | 'operator' | 'viewer';

export interface MeResponse {
  user: string;
  role?: UserRole;
  must_change: boolean;
}

export interface ScopeConfig {
  networks: string[];
  domains: string[];
  updated_by?: string;
  updated?: string;
}

export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
  url: string;
}

export interface AttackTacticSummary {
  tactic: string;
  count: number;
  techniques: number;
  max_risk: number;
}

export interface AttackTechniqueSummary extends AttackTechnique {
  count: number;
  assets: number;
  max_risk: number;
  kev?: boolean;
  hosts?: string[];
}

export interface AttackSummary {
  total_mapped: number;
  tactics: AttackTacticSummary[];
  techniques: AttackTechniqueSummary[];
}

export interface DriftAnomaly {
  severity: 'critical' | 'high' | 'warning' | 'info';
  kind: string;
  title: string;
  detail: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  risk_score: number;
  cvss?: number;
  cve?: string;
  cpe?: string;
  product?: string;
  product_version?: string;
  host?: string;
  ip?: string;
  port: number;
  kev?: boolean;
  known_ransomware?: boolean;
  kev_due?: string;
  epss?: number;
  epss_percentile?: number;
  confidence?: string;
  source?: string;
  evidence?: string;
  remediation?: string;
  state: FindingState;
  note?: string;
  changed_by?: string;
  first_seen?: string;
  last_seen?: string;
  fixed_at?: string;
  scan_id?: string;
  attack?: AttackTechnique[];
}

export interface TLSInfo {
  version?: string;
  subject?: string;
  issuer?: string;
  not_after?: string;
}

export interface ComponentInfo {
  product?: string;
  version?: string;
}

export interface Service {
  ip: string;
  host?: string;
  port: number;
  protocol?: string;
  product?: string;
  version?: string;
  distro?: string;
  os?: string;
  banner?: string;
  components?: ComponentInfo[];
  tls?: TLSInfo;
}

export interface HostView {
  ip: string;
  host?: string;
  services: Service[];
  open_findings: number;
  kev: number;
  max_risk: number;
  tags?: string[];
}

export interface ScanRequest {
  targets: string[];
  ports?: string;
  skip?: string[];
  gentle?: boolean;
  passive?: boolean;
  network?: string;
  credentials?: string[];
  scanner?: string;
  disabled_checks?: string[];
}

export interface ScanPart {
  id: string;
  targets?: string[];
  worker?: string;
  workers?: string[];
  status: ScanStatus;
  attempts?: number;
  probes_done?: number;
  probes_all?: number;
  error?: string;
  started?: string;
  finished?: string;
}

export interface ScanRecord {
  id: string;
  created: string;
  started?: string;
  finished?: string;
  by?: string;
  status: ScanStatus;
  error?: string;
  request?: ScanRequest;
  probes_done?: number;
  probes_all?: number;
  hosts?: number;
  open_ports?: number;
  findings?: number;
  kev?: number;
  parts?: ScanPart[];
}

export interface ScanResult {
  findings?: Finding[];
  services?: Service[];
  warnings?: string[];
  cve_checked?: boolean;
}

export interface ScanDetailResponse {
  scan: ScanRecord;
  result?: ScanResult;
  narrative?: string[];
  attack?: AttackSummary;
}

export interface Credential {
  id: string;
  name: string;
  kind: 'ssh' | 'winrm';
  username: string;
  port?: number;
  has_key?: boolean;
  has_password?: boolean;
  insecure_skip_verify?: boolean;
  in_use?: boolean;
}

export interface WorkerNode {
  id: string;
  name: string;
  hostname?: string;
  os?: string;
  arch?: string;
  version?: string;
  state: 'ready' | 'busy' | 'offline';
  last_seen?: string;
  running?: number;
  slots?: number;
  from?: string;
  networks: string[];
  reach?: Record<string, string>;
}

export interface WorkerToken {
  id: string;
  expires: string;
  used_by?: string;
  lines: {
    linux: string;
    windows: string;
    manual: string;
    linux_needs_program?: boolean;
    windows_needs_program?: boolean;
  };
}

export interface WorkersResponse {
  scanners: WorkerNode[];
  tokens?: WorkerToken[];
  settings?: {
    local_scans?: boolean;
    server_url?: string;
  };
  server?: {
    os?: string;
    arch?: string;
    version?: string;
    loopback?: boolean;
  };
}

export interface VulnDBSource {
  name: string;
  records: number;
  synced?: string;
  error?: string;
  location?: string;
}

export interface ServerStatus {
  version?: string;
  scanners?: number;
  scanners_online?: number;
  this_server_scans?: boolean;
  data_folder?: string;
  cve_lookups?: boolean;
  nvd_api_key?: boolean;
  credentialed_scans?: boolean;
  [key: string]: unknown;
}

export interface PostureSnapshot {
  at: string;
  scan_id?: string;
  hosts: number;
  open: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  kev: number;
  likely: number;
}

export interface TopFinding {
  key: string;
  title: string;
  cve?: string;
  severity: Severity;
  hosts: number;
  max_risk: number;
  kev?: boolean;
}

export interface DashboardResponse {
  counts: Record<string, number>;
  top_hosts: HostView[];
  top_findings: TopFinding[];
  recent_scans: ScanRecord[];
  snapshots: PostureSnapshot[] | null;
  attack?: AttackSummary;
}

export interface ScanProfile {
  id: string;
  name: string;
  description?: string;
  targets: string[];
  skip?: string[];
  ports: string;
  gentle?: boolean;
  passive?: boolean;
  network?: string;
  credentials?: string[];
  scanner?: string;
  disabled_checks?: string[];
  created_at?: string;
  updated_at?: string;
  updated_by?: string;
}

export interface ScanSchedule {
  id: string;
  name: string;
  profile_id: string;
  interval_minutes: number;
  enabled: boolean;
  next_run?: string;
  last_run?: string;
  last_scan_id?: string;
  last_error?: string;
  created_by?: string;
  updated_at?: string;
}

export interface CatalogCheck {
  id: string;
  title: string;
  active: boolean;
  cve?: string;
}

export interface CatalogSignature {
  product: string;
  part: string;
  vendor: string;
  cpe_product: string;
  in: string;
  confidence: number;
  component?: boolean;
  os?: string;
  ports?: number[];
  has_probe?: boolean;
}

export interface SignaturesCatalogResponse {
  rules: CatalogSignature[];
  recog_used: number;
  recog_skipped: number;
}

export interface APIKeyMeta {
  id: string;
  name: string;
  prefix: string;
  role: UserRole;
  created_by: string;
  created_at: string;
  last_used?: string;
  revoked?: boolean;
}

export interface UserAccount {
  user: string;
  role: UserRole;
  must_change: boolean;
  created_at?: string;
}

export interface LogEntry {
  time: string;
  level: string;
  message: string;
  attrs?: Record<string, unknown>;
}

export interface RuntimeMetrics {
  uptime_seconds: number;
  go_version: string;
  os: string;
  arch: string;
  cpus: number;
  goroutines: number;
  heap_alloc_mb: number;
  sys_mem_mb: number;
  data_disk_mb: number;
  scans_active: number;
  scans_queued: number;
  scans_total: number;
  findings_open: number;
  bundle_version?: string;
}

export interface HostDetailResponse {
  ip: string;
  host?: string;
  services: Service[];
  findings: Finding[];
  open_findings: number;
  kev: number;
  max_risk: number;
  severity_counts?: Record<string, number>;
  tags?: string[];
  history?: Array<{
    scan_id: string;
    at: string;
    status: string;
    open_ports: number;
    findings: number;
  }>;
  inventory?: {
    distro_id?: string;
    version_id?: string;
    pretty_name?: string;
    windows_product?: string;
    windows_build?: string;
    packages?: Array<{ name: string; version: string; arch?: string }>;
    kbs?: string[];
  };
}

export interface DiffPort {
  ip: string;
  host?: string;
  port: number;
  protocol: string;
  product?: string;
  version?: string;
}

export interface AssessmentDiff {
  current_id: string;
  current_at: string;
  baseline_id?: string;
  baseline_at?: string;
  new_assets: string[];
  removed_assets: string[];
  new_ports: DiffPort[];
  removed_ports: DiffPort[];
  new_exposures: Finding[];
  resolved_exposures: Finding[];
  anomalies?: DriftAnomaly[];
  has_drift: boolean;
}

export interface WebhookView {
  id: string;
  name: string;
  url: string;
  format: 'json' | 'slack' | 'discord';
  has_secret: boolean;
  events: string[];
  enabled: boolean;
  created_at: string;
  last_sent?: string;
  last_status?: number;
  last_error?: string;
}
