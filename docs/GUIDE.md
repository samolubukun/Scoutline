# Scoutline Technical Reference

Operator and architecture handbook covering Scoutline's web console, versioned REST API, detection rules, credentialed audits, remote sensors, drift tracking, webhooks, reporting, and offline advisory feeds.

## Contents

1. [Web Console & Navigation](#web-console--navigation)
2. [Query Filter Syntax](#query-filter-syntax)
3. [REST API (`/api/v1`)](#rest-api-apiv1)
4. [Assessment Drift & Webhooks](#assessment-drift--webhooks)
5. [Custom Audit Checks & Built-in Audits](#custom-audit-checks)
6. [End-of-Support Tracking](#end-of-support-tracking)
7. [Service Signatures & Protocol Probes](#service-signatures--protocol-probes)
8. [Authenticated (Credentialed) Audits](#authenticated-credentialed-audits)
9. [Remote Sensors](#remote-sensors)
10. [Local Advisory Feeds & Air-Gapped Mirrors](#local-advisory-feeds--air-gapped-mirrors)

---

## Web Console & Navigation

The embedded React 19 + TypeScript console (`ui/`) uses a custom design system with light/dark `light-dark()` CSS tokens and three navigation groups:

| Group | Page | Route | Purpose |
| --- | --- | --- | --- |
| **Overview** | Overview | `#/overview` | Executive KPIs, severity donut, multi-severity trend chart, feed/sensor/check readiness, top assets & exposures |
| **Overview** | Exposures | `#/exposures` | Prioritized queue, structured query filters, bulk triage (`Defer`, `Dismiss`, `Restore`), `Table \| Grouped` view, sort controls, slide-over drawer, and `PDF`/`CSV`/`HTML`/`MD`/`TXT` exports |
| **Overview** | Exposure / CVE Detail | `#/exposure/<id>`, `#/cve/<cve>` | Shareable deep-link views with `Copy link`, remediation guidance, observed evidence, related instances, and inline triage |
| **Overview** | Assets | `#/assets`, `#/assets/<ip>` | Host inventory with KPI strip, quick filters, structured query filters, tags, CSV export, and per-asset detail view (5-tile strip, distribution bar, tabs, tag editor, `Assess now`, per-asset exports) |
| **Operations** | Assessments | `#/assessments`, `#/assessments/<id>` | On-demand runs, saved presets, recurring schedules, check toggles, live progress, work slices, `Changes (drift)` diff tab, and per-run exports |
| **Operations** | Boundaries | `#/boundaries` | Authorized IP ranges (CIDRs) and hostname allowlist with attestation checkbox |
| **Operations** | Sensors | `#/sensors` | Outbound-only remote sensor enrollment, zone pinning, and primary node toggle |
| **Operations** | Credentials | `#/credentials` | AES-256-GCM encrypted read-only SSH and WinRM identities |
| **Operations** | Detections | `#/detections` | Searchable audit/signature catalog plus in-app custom YAML rule editor and validator |
| **Platform** | Health | `#/health` | Primary node summary, 6-stage pipeline overview, advisory feed sync status, structured live logs, and Go runtime metrics |
| **Platform** | Access | `#/access` | Multi-user RBAC (`admin`, `operator`, `viewer`), SHA-256 hashed `X-API-Key` tokens, and HMAC-SHA256 webhooks |
| **Account** | Password | `#/password` | Rotate account passphrase |

**Terminology across the console:**
- **Exposure statuses:** `Active`, `Resolved`, `Deferred`, `Dismissed`.
- **Assessment statuses:** `Pending`, `In progress`, `Halting`, `Complete`, `Error`, `Halted`.
- **Confidence labels:** `Banner match`, `Unverified build`, `Package audit`, `Verified`.

---

## Query Filter Syntax

Both **Exposures** and **Assets** accept structured `key:value` terms combined with free text in the filter bar:

- **Exposures:** `severity:critical`, `severity:high`, `kev:true`, `port:443`, `host:edge-gw`, `cve:CVE-2023-44487`, `confidence:package`, `product:nginx`
- **Assets:** `os:linux`, `os:windows`, `tag:prod`, `port:445`, `risk:>60`, `kev:true`

Multiple terms combine with logical `AND`; unkeyed words match titles, hosts, IPs, banners, and CVE IDs.

---

## REST API (`/api/v1`)

Browser sessions authenticate via HttpOnly cookie paired with the `X-Scoutline: 1` CSRF header; scripts and CI jobs pass `X-API-Key: sk_sl_...`.

| Area | Endpoints |
| --- | --- |
| Auth | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/password` |
| Overview & Boundaries | `GET /api/v1/overview`, `GET/PUT /api/v1/boundaries` |
| Assessments | `GET/POST /api/v1/assessments`, `GET /api/v1/assessments/{id}`, `GET /api/v1/assessments/{id}/diff`, `POST /api/v1/assessments/{id}/stop` |
| Exposures | `GET /api/v1/exposures`, `POST /api/v1/exposures/state`, `POST /api/v1/exposures/bulk-state` |
| Assets | `GET /api/v1/assets`, `GET /api/v1/assets/{ip}`, `PUT /api/v1/assets/{ip}/tags` |
| Presets & Schedules | `GET/POST /api/v1/presets`, `PUT/DELETE /api/v1/presets/{id}`, `POST /api/v1/presets/{id}/run`, `GET/POST /api/v1/schedules`, `PUT/DELETE /api/v1/schedules/{id}` |
| Detections | `GET /api/v1/detections/checks`, `GET /api/v1/detections/signatures`, `GET/PUT/DELETE /api/v1/detections/custom/{kind}[/{name}]`, `POST /api/v1/detections/custom/{kind}/validate` |
| Exports | `GET /api/v1/exports/{exposures,assessments/{id},assets/{ip}}?format=pdf\|csv\|html\|md\|txt\|stix\|navigator` |
| Threat Intel | `GET /api/v1/attack` |
| Credentials & Sensors | `GET/POST /api/v1/credentials`, `DELETE /api/v1/credentials/{id}`, `GET /api/v1/sensors`, `POST /api/v1/sensors/tokens`, `PUT /api/v1/sensors/settings`, `PUT/DELETE /api/v1/sensors/{id}` |
| Feeds & Health | `GET /api/v1/feeds`, `POST /api/v1/feeds/sync`, `GET /api/v1/health`, `GET /api/v1/health/logs`, `GET /api/v1/health/metrics` |
| Access & Webhooks | `GET/POST /api/v1/access/keys`, `DELETE /api/v1/access/keys/{id}`, `GET/POST /api/v1/access/users`, `PUT/DELETE /api/v1/access/users/{user}`, `GET/POST /api/v1/access/webhooks`, `DELETE /api/v1/access/webhooks/{id}`, `POST /api/v1/access/webhooks/{id}/test` |
| Sensor Link | `POST /api/v1/sensor-link/{join,poll,progress,result}`, `GET /api/v1/sensor-link/bundle` |

**Export formats:**
- `pdf` — pure-Go branded report (dark cover hero, vector Scoutline emblem, KPI tiles, stacked severity bar, prioritized summary table, remediation cards, running header and page numbers)
- `csv` — formula-injection neutralized spreadsheet export
- `html` — standalone styled HTML report
- `md` — Markdown report for pull requests and wikis
- `txt` — severity-grouped plain-text advisory digest with executive summary and ATT&CK IDs ready for email or ticketing
- `stix` — STIX 2.1 JSON bundle (`identity`, `infrastructure`, `vulnerability`, `attack-pattern`, `relationship`, and executive summary `note`) for SIEM/TIP ingestion (OpenCTI, MISP, Splunk, Sentinel)
- `navigator` — MITRE ATT&CK Navigator v4.5 Enterprise heatmap layer weighted by peak risk score (0–100)

---

## Assessment Drift & Webhooks

- **Drift comparison (`GET /api/v1/assessments/{id}/diff`):** every completed assessment automatically compares against the preceding run on overlapping targets, surfacing new/removed assets, new/closed ports, new/resolved exposures, and baseline anomaly hints (newly exposed sensitive services, new or persistent CISA KEVs, and critical/high spikes) in the **`Changes (drift)`** tab.
- **Webhooks (`Access → Webhooks`):** configure Slack, Discord, or generic JSON endpoints subscribed to `assessment.complete`, `exposure.critical`, and `drift.detected`. When an HMAC signing secret is configured, every delivery carries an `X-Scoutline-Signature: sha256=<hex>` header computed over the raw JSON body.

---

## Custom Audit Checks

Each audit inspects one discovered service and emits exposures when a weakness is confirmed. Checks live either in Go (`internal/engine/audits/`) for stateful protocol handshakes or as declarative YAML rules (`internal/engine/audits/rules/`).

To load additional YAML rules alongside the built-in set, pass `--checks DIR` (or set `SCOUTLINE_CHECKS`) to `scoutline scan` or `scoutline serve`, or edit them live under **Detections → Custom YAML Editor**. Run `scoutline checks` to print every active rule.

### Guardrails & Rate Limiting

Rule evaluation enforces strict safety boundaries:

- Targets must pass the **Boundaries** allowlist before any packet leaves the host.
- **Per-IP rate limiting:** `probe.Pacer` enforces both a global rate limit and a per-target-IP token bucket (`PerHostRatePerSecond`, defaulting to `min(RatePerSecond, 50)`) across port probes, TLS handshakes, and active checks so concurrent requests never overload an individual host.
- Requests stay strictly on the discovered IP/port; HTTP redirects are never followed.
- HTTP rules allow only `GET`, `HEAD`, or `OPTIONS` and reject custom `Host` headers.
- Raw TCP rules transmit a single payload capped at 1 KB.
- Checks never brute-force credentials. Anonymous protocol handshakes (anonymous FTP, unauthenticated MQTT) are permitted, and SNMP communities are only tested when explicitly supplied via `--snmp-community`.
- Recorded evidence describes what matched without leaking sensitive contents (for example, `.env` and SQL backup exposure report presence without copying secrets).
- Passing `--passive` skips rules that send follow-up requests as well as DNS/email posture checks.

### Built-in Web Exposure, Header & DNS/Email Audits

Alongside protocol checks (SSH, TLS, SMB, RDP, VNC, X11, Redis, MongoDB, memcached, ZooKeeper, MQTT, Docker, UDP reflection, IPMI), Scoutline includes:

- **Web exposure & backup YAML rules** (`internal/engine/audits/rules/web_exposure.yaml`): `.git`, `.svn`, `.hg`, `.bzr`, `.env`, `.DS_Store`, `composer.lock`, `package.json`, `crossdomain.xml`, `backup.sql` & `dump.sql` (safe `HEAD` check), Apache/nginx status pages, `phpinfo.php`, Spring Actuator `env`/`heapdump`, Jolokia, Go `pprof`, Swagger, Tomcat Manager, and WordPress/Drupal/Joomla disclosure & debug log checks.
- **Passive web security headers & cookie hygiene** (`internal/engine/audits/web_headers.go`): inspects captured discovery headers with zero extra requests. Flags missing `X-Content-Type-Options`, clickjacking protection (honoring both `X-Frame-Options` and CSP `frame-ancestors`), `Content-Security-Policy`, and `Referrer-Policy` on `text/html` / `application/xhtml+xml` responses (skipping JSON APIs), plus `Set-Cookie` headers missing `Secure` (over HTTPS) or `HttpOnly`.
- **DNS & email posture checks** (`internal/engine/audits/dns_email.go`): runs via stdlib `net` for explicit non-IP, non-CIDR hostnames listed in targets (skips IPs, CIDRs, IPv6, wildcards, `localhost`, and passive-only runs). Checks SPF (missing, multiple, `+all`/`?all`), DMARC (missing, `p=none`), and dangling CNAME records (elevated severity for known PaaS/cloud takeover suffixes).

### YAML Rule Schema

```yaml
- id: scoutline-http-git-exposed     # unique slug: lowercase, digits, hyphens
  title: Git repository exposed on the web server
  severity: medium                   # critical | high | medium | low | info
  cvss: 5.3                          # optional base score
  cve: CVE-2020-1938                 # optional CVE identifier
  confidence: confirmed              # confirmed (default) | version | version_only
  when: { http: true }               # service selection criteria
  request: { method: GET, path: '/.git/HEAD' }
  match: { status: [200], body: '^ref: refs/' }
  evidence: exposed Git HEAD reference detected
  remediation: Remove the .git directory from the public web root.
  references: [https://example.com/advisory]
```

**Selection (`when`)** — every specified condition must match:

| Key | Description |
| --- | --- |
| `http`, `tls` | Boolean flags indicating HTTP responsiveness or TLS transport |
| `protocol` | `tcp` or `udp` |
| `ports` | Allowed port list |
| `product` | Regex tested against the primary product or any detected component |
| `banner`, `body`, `title` | Regexes tested against collected discovery data |
| `fact` | Probe-recorded `key=regex` pair (e.g., `smb.signing=not-required`) |

**Request (`request`)** — omit for passive rules. Otherwise specify either:
- HTTP: `method`, `path`, optional `headers`.
- Raw TCP: `send` (string; use double quotes for escape sequences such as `\x00`).

**Matching (`match`)** — every specified condition must pass:
- HTTP: `status` (code list), `body`, `not_body`, `header`, `not_header` (line-oriented regexes).
- Raw TCP: `response`, `not_response`.

Add unit tests in `internal/engine/audits/` and verify with `go test ./internal/engine/audits/`.

---

## End-of-Support Tracking

End-of-life definitions live in `internal/engine/audits/eol/` (`operating_systems.yaml` and `runtimes_and_apps.yaml`). Each entry records vendor-sourced sunset dates; once a product series passes its cutoff date, Scoutline emits a high-severity exposure. Keep every date tied to an official vendor source.

---

## Service Signatures & Protocol Probes

Software identification combines declarative YAML signature rules (`internal/engine/signatures/data/`), optional operator rules loaded via `--fingerprints DIR` (or `SCOUTLINE_FINGERPRINTS`), and the bundled Recog XML corpus. Custom rules run ahead of built-in rules. Use `scoutline checks` to confirm total loaded counts.

### Signature Rule Format

```yaml
- product: Grafana                 # display label
  cpe: a:grafana:grafana           # NVD CPE format: part:vendor:product
  match: '(?i)<title>Grafana</title>'
  in: body                         # banner (default) | body | title | cert | any
  confidence: 0.85                 # 0.0 – 1.0
  probe:                           # optional single GET for version extraction
    path: /api/health
    version: '"version"\s*:\s*"(\d+\.\d+\.\d+)'
```

Patterns use Go RE2 syntax (`regexp/syntax`). The first matching capture group is captured as the version string if it starts with a digit and contains only safe characters (`[A-Za-z0-9._+~:-]`).

| Key | Purpose |
| --- | --- |
| `in` | Target text: `banner` (initial reply / HTTP status+headers), `body` (first 32 KB), `title` (`<title>` text), `cert` (TLS subject/issuer), or `any` |
| `component` | Marks embedded software (e.g., OpenSSL, PHP) so it still matches CVEs without overriding the primary service |
| `ports` | Restrict rule evaluation to listed ports |
| `os` | OS label inferred on match (e.g., `Windows`); more specific banner OS values take precedence |
| `cve: false` | Identifies software and EOL status while skipping NVD version-range queries (useful for products keyed by year/update) |
| `fallback: true` | Generic label applied only when no specific rule matches |
| `probe` | Issues one read-only HTTP GET to `path` and parses `version`; skipped in `--passive` runs |

Multiple matching rules accumulate on a single port. Duplicate CPE matches merge and retain any discovered version.

### Opening-Handshake Probes

For silent protocols, `internal/engine/probe/` sends a safe opening handshake (no login, no state changes) and formats the response for signature matching:

| Protocol | Normalized Output Example |
| --- | --- |
| SQL Server (TCP) | `MSSQL prelogin version=15.0.2000 encryption=off` |
| MongoDB (TCP) | `MongoDB buildInfo version=6.0.5` |
| SMB (TCP) | `SMB dialect=3.0.2 signing=required` + `NTLM os=10.0.17763 name=FS01 domain=CORP` |
| RDP (TCP) | `RDP negotiation selected=1` / `RDP negotiation failure=hybrid-required` |
| AMQP (TCP) | `AMQP product=RabbitMQ version=3.12.1` |
| MQTT (TCP) | `MQTT CONNACK return=0` |
| X11 (TCP) | `X11 vendor=The X.Org Foundation release=12101004 open` |
| PostgreSQL (TCP) | `PostgreSQL SSLRequest answer=S` |
| Redis (TCP) | `Redis +PONG` |
| DNS (UDP) | `DNS version.bind: 9.18.24-1-Debian` |
| NTP (UDP) | `NTP version="ntpd 4.2.8p15@1.3728-o" system="Linux/5.15.0"` |
| SNMP (UDP) | `SNMPv3 engine enterprise=9 vendor=Cisco` / `SNMP sysDescr: ...` |
| SSDP (UDP) | `SSDP SERVER: Linux/3.14 UPnP/1.0 MiniUPnPd/2.1` |
| SIP (UDP) | `SIP User-Agent: Asterisk PBX 18.2.0` |
| IPMI (UDP) | `IPMI version=2.0` |
| NetBIOS (UDP) | `NetBIOS name=WS01 group=WORKGROUP` |
| Memcached (UDP) | `memcached UDP version=1.6.9` |

Probes also attach structured facts (such as `smb.signing=not-required` and `rdp.nla=not-required`) consumed by audit checks.

### Recog Integration

Built-in XML signatures in `internal/engine/signatures/recog/` supply 3,685 patterns covering mail/shell/file banners, HTTP headers, titles, TLS certificates, DNS/NTP/SNMP/SIP/RTSP/X11/MySQL, and web favicons. At startup, patterns are translated to Go RE2 and accepted only when they pass Recog's bundled sample tests. Scoutline's own YAML rules take priority, and active web assessments hash `/favicon.ico` (MD5) once for lookup.

### Testing Signatures

Add sample banners to `internal/engine/signatures/data_test.go` and run `go test ./internal/engine/signatures/`. Malformed rules fail startup immediately with the offending file and entry identified.

---

## Authenticated (Credentialed) Audits

Network banners often cannot distinguish patched distribution backports from vulnerable upstream versions, so banner-matched exposures from distribution builds are flagged **Unverified build** (`version_only`). With enrolled read-only credentials, Scoutline inspects installed packages directly without deploying an agent.

| Platform | Transport | Fixed Read-Only Inspection |
| --- | --- | --- |
| Debian / Ubuntu | SSH | `uname`, `/etc/os-release`, `dpkg-query -W` |
| RHEL / AlmaLinux / Rocky / Fedora | SSH | `uname`, `/etc/os-release`, `rpm -qa` |
| Alpine | SSH | `uname`, `/etc/os-release`, `/lib/apk/db/installed` |
| macOS | SSH | `sw_vers`, `brew list --versions` (if installed) |
| Windows 10 / 11 / Server 2016–2025 | WinRM HTTPS (5986) | Read-only PowerShell: OS build/UBR, `Get-HotFix`, registry installed apps |

Commands are fixed constants in code; user input is never interpolated into shell commands.

### Matching & Settlement

- Linux packages are evaluated against [OSV.dev](https://osv.dev) advisories using native `dpkg`, `rpm`, and `apk` version comparisons. Unfixed CVEs without an advisory patch are suppressed.
- Windows hosts are matched against Microsoft Security Updates by OS build/UBR.
- Confirmed findings are labeled **Package audit** (`package`). Any **Unverified build** banner exposures proven patched by package inventory are automatically cleared.
- macOS inventory is collected for visibility.

### Setup & Account Guidance

1. Enroll credentials under **Credentials** and select them when launching an assessment. Scoutline attempts selected credentials in order per matching port (`22` for SSH, `5986` for WinRM) and stops at the first success.
2. **Linux / macOS:** use a minimal non-privileged account (no `sudo`, `wheel`, or `adm`) with an SSH key restricted by `from=` in `authorized_keys`. Prefer keys over passwords, since passwords are sent to each target tried.
3. **Windows:** enable WinRM over HTTPS (`5986`) with a valid certificate and grant read access to update history and uninstall registry keys. Authentication uses NTLM, falling back to Basic only when TLS verification succeeds. For **workgroup** (non-domain-joined) Windows hosts such as standalone EC2 instances, local admin accounts hit UAC remote token filtering (`Access is denied`) unless `LocalAccountTokenFilterPolicy` is set to `1`:
   ```powershell
   New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force
   ```
4. SSH host keys are stored on first connection in `<data>/known_hosts` (TOFU). Any subsequent key mismatch aborts authentication.

### Credential Vault Security

- Secrets (private keys, passphrases, passwords) are encrypted at rest with AES-256-GCM bound to each credential ID using `<data>/master.key` (override path with `SCOUTLINE_MASTER_KEY_FILE`).
- Secrets are never returned to the browser, written to logs, or embedded in assessment outputs. Updating a credential preserves existing secrets unless replaced.
- Credentials referenced by queued or running assessments cannot be deleted.

---

## Remote Sensors

By default, a single Scoutline primary node executes all assessments locally. Remote sensors (`scoutline scanner`) can be enrolled to reach segmented networks behind firewalls or distribute large target ranges across multiple hosts.

### Enrolling a Sensor

1. Start the primary node on a reachable interface (e.g., `--listen :8443` or `SCOUTLINE_LISTEN=:8443`).
2. Open **Sensors** → **Enroll sensor**, confirm the server URL reachable by the sensor (e.g., `https://scoutline.example.com:8443`), pick **Linux** or **Windows**, and issue a single-use enrollment command.
3. Run the generated command on the target host. Tokens expire after **60 minutes**, work **once**, and pass via stdin so they stay out of process listings.

**Linux (systemd):**
Downloads the server's binary with pinned TLS key and SHA-256 checks, stores credentials in `/var/lib/scoutline-scanner`, installs `/usr/local/bin/scoutline`, creates an unprivileged `scoutline` system user, and starts `scoutline-scanner` (logs: `journalctl -u scoutline-scanner`).

**Windows (PowerShell as Administrator):**
Downloads `scoutline.exe` with hash verification, stores credentials in `C:\ProgramData\Scoutline\scanner` (restricted ACLs), installs `C:\Program Files\Scoutline\scoutline.exe`, and starts the `ScoutlineScanner` service under `LocalService` (log: `scanner.log`).

**Manual / Other OS:**
```sh
echo 'SC1....' | scoutline join -
scoutline scanner
```
Optional flags: `--data FOLDER` (or `SCOUTLINE_SCANNER_DATA`), `--name NAME`, and `--jobs N` (up to 16 concurrent slices). If the primary node runs a different OS/architecture than the sensor, copy a matching `scoutline` binary to the sensor before running `join`.

### Target Distribution & Failover

- Sensors without assigned CIDRs join the shared pool alongside the primary node (unless **Execute assessments on primary node** is toggled off).
- Sensors assigned network CIDRs become zone sensors: matching targets route exclusively to the most specific matching zone.
- Shared ranges split into ~64-address slices (up to two slices per sensor), dynamically pulled as sensors free up.
- Hostnames route by initial lookup and resolve again locally on the sensor against its zone DNS, still constrained by **Boundaries**.
- Silent sensors (>90 s without heartbeat) release their slices for retry. After three failed attempts a slice fails and never marks prior exposures as resolved.

### Sensor Security Model

- All traffic is outbound HTTPS from sensor to primary node; no inbound ports are required on remote sensors.
- Join tokens embed the SHA-256 pin of the primary node's TLS public key (certificates issued by a system-trusted CA are also accepted).
- The primary node retains only hashes of join tokens and sensor keys. Removing a sensor revokes its key immediately and prevents service restart.
- **Boundaries** validation runs both on the primary node when queuing and on the sensor before probing.
- Sensors perform collection only and store no assessment results or advisory databases. For credentialed runs, required secrets travel in memory for the active slice only and are never written to disk on the sensor (pin execution to the primary node to keep credentials strictly central).
- Maximum 500 sensors per primary node.

---

## Local Advisory Feeds & Air-Gapped Mirrors

`scoutline serve` maintains an offline advisory store under `<data>/vulndb/` and refreshes it daily. Inspect feed counts, timestamps, and errors under **Health → Advisory Sources**, or trigger an immediate refresh with **Sync feeds**.

| Feed | Purpose | Upstream Host |
| --- | --- | --- |
| NVD CVE API 2.0 | CVEs, CVSS scores, affected CPE version ranges | `services.nvd.nist.gov` |
| CISA KEV | Actively exploited CVEs | `www.cisa.gov` |
| FIRST EPSS | 30-day exploitation probability | `epss.empiricalsecurity.com` |
| OSV.dev | Distribution advisories (Debian, Ubuntu, RHEL, AlmaLinux, Rocky, Alpine) | `osv-vulnerabilities.storage.googleapis.com` |
| Microsoft MSRC | Windows 10/11 and Server 2016–2025 updates (last 36 months) | `api.msrc.microsoft.com` |

The initial NVD sync takes roughly an hour without an API key; subsequent runs fetch incremental changes. Set `SCOUTLINE_NVD_API_KEY` for faster downloads. Until a feed completes its first sync, assessments fall back to live lookups. Feeds download in bulk so target IPs and hostnames are never transmitted.

### Offline / Mirror Configuration

Override feed locations via `SCOUTLINE_NVD_URL`, `SCOUTLINE_KEV_URL`, `SCOUTLINE_EPSS_URL`, `SCOUTLINE_OSV_URL`, and `SCOUTLINE_MSRC_URL`. Each accepts an HTTPS URL, a local directory/file path, or `off`. For local OSV mirrors, store archives at `<Ecosystem>/all.zip` (e.g., `Debian:12/all.zip`, or `Debian_12/all.zip` on Windows where colons are disallowed in folder names).
