<p align="center">
  <img src="docs/banner.png" alt="Scoutline — Single-binary vulnerability scanner &amp; exposure manager" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.26" />
  <img src="https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React 19" />
  <img src="https://img.shields.io/badge/TypeScript-5.8-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript 5.8" />
  <img src="https://img.shields.io/badge/Vite-6-646CFF?style=for-the-badge&logo=vite&logoColor=white" alt="Vite 6" />
  <img src="https://img.shields.io/badge/Single_Binary-Linux_%7C_Windows_%7C_macOS-7F1D3A?style=for-the-badge" alt="Single Binary" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/CISA_KEV-Exploit_Intel-C4271B?style=flat-square" alt="CISA KEV" />
  <img src="https://img.shields.io/badge/FIRST_EPSS-Probability_Scoring-E8591A?style=flat-square" alt="FIRST EPSS" />
  <img src="https://img.shields.io/badge/Feeds-NVD_%7C_OSV_%7C_MSRC-1D5FBF?style=flat-square" alt="Advisory Feeds" />
  <img src="https://img.shields.io/badge/Agentless-SSH_%7C_WinRM_HTTPS-0E7A46?style=flat-square" alt="SSH and WinRM" />
  <img src="https://img.shields.io/badge/Exports-PDF_%7C_STIX_%7C_NAV_%7C_CSV_%7C_HTML_%7C_MD_%7C_TXT-8A3FB8?style=flat-square" alt="Exports" />
  <img src="https://img.shields.io/badge/Webhooks-HMAC--SHA256-0E8A7E?style=flat-square" alt="Webhooks" />
  <img src="https://img.shields.io/badge/Checks-Read--Only_%26_Safe-2B181B?style=flat-square" alt="Read-Only Safe" />
  <img src="https://img.shields.io/badge/License-Apache_2.0-D22128?style=flat-square" alt="Apache 2.0 License" />
</p>

<p align="center">
  <strong>Zero-setup exposure discovery, prioritized by real-world exploit risk.</strong><br />
  <br />
  <a href="https://samolubukun.github.io/Scoutline/">Live Site</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#highlights">Highlights</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#how-an-assessment-works">Pipeline</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#building">Building</a> ·
  <a href="docs/GUIDE.md">Full Guide</a>
</p>

---

Scoutline discovers assets and services on networks you are authorized to assess, fingerprints software on every port, matches versions against local **NVD**, **OSV**, **CISA KEV**, **FIRST EPSS**, and **Microsoft** advisories, executes non-destructive configuration and exposure checks, and ranks every issue into a **0–100 risk score** so actively exploited weaknesses surface immediately.

> **Early active software.** See the [technical guide](docs/GUIDE.md) for architecture, API reference, rule schemas, and deployment guidance. Only assess infrastructure you own or have written authorization to test.

---

## Screenshots

<p align="center">
  <img src="docs/screenshots/02-overview-dark.png" alt="Scoutline Overview Dashboard" width="100%" /><br />
  <sub><b>Overview</b> — Executive posture KPIs, severity donut, multi-severity trend chart, advisory feed sync, sensor fleet, and detection coverage.</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/01-sign-in.png" alt="Sign in" width="100%" /><br />
      <sub><b>Sign in</b> — Minimal dual-column authentication screen with theme toggle.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/04-overview-light.png" alt="Overview (Light theme)" width="100%" /><br />
      <sub><b>Overview (Light theme)</b> — Full light/dark design system powered by CSS <code>light-dark()</code> tokens.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/05-exposures.png" alt="Exposures queue" width="100%" /><br />
      <sub><b>Exposures</b> — Ranked by risk, KEV, and EPSS with structured query filters, bulk triage, and branded PDF/CSV/HTML/MD/TXT exports.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/06-exposures-grouped.png" alt="Exposures grouped view" width="100%" /><br />
      <sub><b>Exposures (Grouped)</b> — Collapse recurring CVEs and misconfigurations across multiple hosts.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/07-exposure-detail.png" alt="Exposure detail" width="100%" /><br />
      <sub><b>Exposure Detail</b> — Shareable <code>#/exposure/&lt;id&gt;</code> view with evidence, remediation, metadata, triage notes, and related instances.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/08-cve-breakdown.png" alt="CVE breakdown" width="100%" /><br />
      <sub><b>CVE Breakdown</b> — Shareable <code>#/cve/&lt;cve&gt;</code> cross-asset impact view with EPSS, KEV due date, and CPE profile.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/09-assets.png" alt="Assets inventory" width="100%" /><br />
      <sub><b>Assets</b> — Discovered host inventory with OS fingerprints, open ports, environment tags, filters, and CSV export.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/10-asset-detail.png" alt="Asset detail" width="100%" /><br />
      <sub><b>Asset Detail</b> — Per-host severity strip, distribution bar, tags, service inventory, history, and one-click PDF report.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/11-assessments.png" alt="Assessments" width="100%" /><br />
      <sub><b>Assessments</b> — Launch scoped runs, reuse presets, manage recurring schedules, and route slices to sensors.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/12-assessment-drift.png" alt="Assessment drift" width="100%" /><br />
      <sub><b>Assessment Drift</b> — Compare runs automatically to surface new/closed ports and new/resolved exposures.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/13-boundaries.png" alt="Boundaries" width="100%" /><br />
      <sub><b>Boundaries</b> — Strict CIDR and hostname allowlists enforced before any packet leaves the host.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/14-sensors.png" alt="Remote sensors" width="100%" /><br />
      <sub><b>Sensors</b> — Enroll outbound-only HTTPS sensors with pinned TLS to reach segmented subnets.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/15-credentials.png" alt="Credentials" width="100%" /><br />
      <sub><b>Credentials</b> — AES-256-GCM encrypted read-only SSH and WinRM (HTTPS) identities for package audits.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/16-detections.png" alt="Detections" width="100%" /><br />
      <sub><b>Detections</b> — Browse 92 audit checks, 220 YAML rules, 3,685 Recog patterns, and edit custom YAML live.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/17-health.png" alt="Health" width="100%" /><br />
      <sub><b>Health</b> — Node readiness, advisory feed sync status, structured live logs, and runtime telemetry.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="docs/screenshots/18-access-webhooks.png" alt="Access &amp; webhooks" width="100%" /><br />
      <sub><b>Access &amp; Webhooks</b> — Multi-user RBAC, <code>X-API-Key</code> tokens, and HMAC-SHA256 Slack/Discord/JSON webhooks.</sub>
    </td>
  </tr>
</table>

---

## Highlights

| Capability | What you get |
| --- | --- |
| **Single binary** | One Go executable for Linux, Windows, and macOS — embedded React UI, no database server, no packet-capture driver, no admin rights required. |
| **Real-world risk ranking** | CISA KEV active exploits first, then FIRST EPSS ≥ 10%, then CVSS into a composite **0–100** score. |
| **Backport awareness** | Linux distribution banners with package builds are marked `Unverified build` (`version_only`) until verified by SSH inventory, preventing noisy false positives. |
| **Agentless package audits** | Read-only SSH (Linux, macOS) and WinRM over HTTPS (Windows) run fixed package-listing commands matched against OSV & Microsoft advisories ([guide](docs/GUIDE.md#authenticated-credentialed-scans)). |
| **Remote sensors** | Same binary connects outbound over pinned TLS into isolated VLANs or VPCs — no inbound firewall rules or internet access needed on sensors ([guide](docs/GUIDE.md#remote-sensors)). |
| **Safe by design** | Strict **Boundaries** allowlist checked before egress, non-destructive read-only checks only, global + per-IP token-bucket rate limiting (`--gentle`). |
| **Drift & alerting** | Automatic assessment-to-assessment diff (`Changes (drift)`) and HMAC-SHA256 signed Slack, Discord, and JSON webhooks on completion, critical/KEV findings, or drift. |
| **MITRE ATT&CK & STIX 2.1** | Maps exposures to Enterprise ATT&CK tactics & techniques (`GET /api/v1/attack`), exporting valid **STIX 2.1** bundles and **ATT&CK Navigator v4.5** heatmaps. |
| **Branded reporting** | Export exposures, assessments, or individual assets as styled **PDF reports** (cover hero, executive narrative, vector logo, KPI cards, severity bar, ATT&CK summary, remediation cards) plus `CSV`, `HTML`, `MD`, `TXT`, `STIX`, and `NAV`. |
| **Offline-ready feeds** | NVD, CISA KEV, EPSS, OSV (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux, Alpine), and MSRC cached locally with air-gapped mirror overrides ([guide](docs/GUIDE.md#local-advisory-database--air-gapped-mirrors)). |
| **Role-based access** | Multi-user RBAC (`admin`, `operator`, `viewer`), hashed `X-API-Key` automation tokens, and AES-256-GCM credential storage at rest. |

---

## Quick Start

Requires [Go](https://go.dev/dl/) (version in [`go.mod`](go.mod) or newer), Node.js, and [pnpm](https://pnpm.io/) to build the embedded web console.

```sh
git clone https://github.com/samolubukun/Scoutline.git
cd Scoutline

# Build the embedded React UI (outputs to web/dist/)
cd ui && pnpm install && pnpm run build && cd ..

# Compile the single binary and start locally
go build -o scoutline ./cmd/scoutline
./scoutline serve --http
```

1. Open <http://127.0.0.1:8443> *(omit `--http` for HTTPS with a self-signed cert on <https://localhost:8443>)*.
2. Sign in with the initial `scoutlineadmin` account using the bootstrap password printed on first start (`./scoutline initial-password` shows it again), then set your permanent passphrase.
3. Add authorized IP ranges and hostnames under **Boundaries**, then launch your first run from **Assessments**.

| Flag | Purpose |
| --- | --- |
| `--http` | Serve plain HTTP on loopback for local development (no TLS warning) |
| `--listen ADDR` | Bind address (default `127.0.0.1:8443`; non-loopback requires HTTPS) |
| `--cert FILE`, `--key FILE` | Supply your own TLS certificate and private key |
| `--data DIR` | Data directory (default: OS user config dir or `SCOUTLINE_DATA`) |

---

## CLI Reference

Declare authorized targets in a scope file (see [examples/scope.yaml](examples/scope.yaml)), then scan:

```sh
./scoutline scan --scope scope.yaml 10.24.10.0/24 10.24.20.0/24
```

Example output (illustrative):

```text
Scanned 2 target(s) in 28.4s: 6 host(s) with open ports, 16 open port(s), 20 finding(s) (2 known exploited, 5 likely exploited).

RISK  SEVERITY  HOST:PORT         FINDING                                                 EXPLOITED           CONFIDENCE
97.0  critical  10.24.20.18:2375  Docker Engine API exposed without TLS or authentication likely (EPSS 72%)   confirmed
93.0  high      10.24.10.11:443   CVE-2023-44487 in nginx 1.24.0 (HTTP/2 Rapid Reset)     known (KEV)         version
78.0  high      10.24.10.12:443   Exposed Git repository metadata (/.git/HEAD)            likely (EPSS 31%)   confirmed
62.0  high      10.24.20.14:445   SMB message signing not required                        likely (EPSS 14%)   confirmed
```

| Option | What it does |
| --- | --- |
| `--scope FILE` | Authorized networks and domains (required) |
| `--ports top\|LIST` | Ports to scan (default: ~140 common TCP ports) |
| `--udp default\|off\|LIST` | UDP services to probe (`DNS`, `NTP`, `NetBIOS`, `SNMP`, `IPMI`, `SSDP`, `SIP`, `memcached`) |
| `--snmp-community LIST` | SNMP communities to check (none by default) |
| `--fingerprints DIR`, `--checks DIR` | Load custom YAML signatures and audit checks |
| `--skip LIST` | Addresses or CIDR ranges to exclude |
| `--rate N`, `--gentle` | Global speed limit; `--gentle` paces serially at 20 req/s |
| `--passive` | Read-only discovery only; skips active follow-up checks |
| `--no-cve` | Disable NVD/CVE correlation |
| `--format text\|json`, `-o FILE` | Output format and destination path |

> **Optional environment variables:** Set `SCOUTLINE_NVD_API_KEY` for faster NVD syncs ([free key](https://nvd.nist.gov/developers/request-an-api-key)). For air-gapped mirrors, override `SCOUTLINE_NVD_URL`, `SCOUTLINE_KEV_URL`, `SCOUTLINE_EPSS_URL`, `SCOUTLINE_OSV_URL`, and `SCOUTLINE_MSRC_URL` (or set to `off`).

---

## How an Assessment Works

```text
1. Boundary Gate ──► 2. Service Discovery ──► 3. Fingerprinting ──► 4. Safe Audits ──► 5. Advisory Match ──► 6. Risk Scoring
```

1. **Boundary gate** — Every IP, CIDR (up to `/16` IPv4 / `/112` IPv6), and hostname must match the allowlist. Unknown YAML keys fail fast.
2. **Service discovery** — Unprivileged TCP connect probes paced by both global (`--rate`) and **per-target-IP token-bucket** rate limiters, plus 8 UDP services. Raw printer ports (`9100–9107`) receive no payload; ICS ports are skipped unless explicitly listed.
3. **Fingerprinting** — Banners, HTTP headers/body, TLS certificates, and silent protocol handshakes (SMB, SQL Server, MongoDB, RDP, AMQP, MQTT, X11, PostgreSQL, ZooKeeper, memcached, Redis) matched against **220 YAML rules** and **3,685 Recog XML patterns**.
4. **Read-only audits** — 92 Go + YAML checks covering:
   - **Network & crypto:** SSH weak algorithms & Terrapin, TLS old versions / weak ciphers / expiry, SMBv1 & signing, RDP without NLA, open VNC & X11, IPMI, UDP reflection
   - **Databases & control planes:** MongoDB, Redis, Elasticsearch, memcached, CouchDB, Solr, Kubernetes, etcd, Consul, Hadoop YARN, Docker Engine API
   - **Web exposures & hygiene:** `.git`, `.svn`, `.hg`, `.bzr`, `.env`, `.DS_Store`, `composer.lock`, `package.json`, `crossdomain.xml`, `backup.sql`/`dump.sql` (`HEAD`), `nginx_status`, `server-status`, `phpinfo.php`, Spring Actuator, Jolokia, Go `pprof`, Swagger, Tomcat Manager, WordPress/Drupal/Joomla files, plus passive HTML security headers & cookie flags
   - **DNS & email posture:** SPF, DMARC, and dangling CNAME / takeover hints for explicit hostnames
   - **Lifecycle:** End-of-support tracking for operating systems, runtimes, and applications
5. **Advisory correlation** — Matches CPEs and authenticated package inventories against local NVD, OSV, and MSRC stores. External NVD fallback only sends product names, never target IPs or hostnames.
6. **Risk prioritization** — Ranks every exposure `0–100` using CISA KEV presence, FIRST EPSS 30-day probability, and CVSS base score.

---

## Design Trade-Offs

| Area | Scoutline | Heavyweight suites (e.g., OpenVAS) |
| --- | --- | --- |
| **Deployment** | Single binary, no external DB or broker | Multi-container stack and lengthy initial feed sync |
| **Matching model** | CPE correlation + 3,685 Recog rules + live-editable YAML | Individual per-CVE plugin library (100k+ NVTs) |
| **Breadth** | Core Linux/Windows inventories, web hygiene, DNS/email posture, drift, webhooks, PDF reports | Broader authenticated coverage for desktop and niche distributions |
| **Safety** | Read-only checks, strict allowlist gate, per-IP rate limiting | Configurable, including intrusive active testing |

---

## Building

Build the embedded React console (outputs to `web/dist/`), compile the Go binary, and run the test suite:

```sh
cd ui
pnpm install
pnpm run build
cd ..
go build -o scoutline ./cmd/scoutline
go test ./...
```

The frontend in [`ui/`](ui) uses **React 19 + TypeScript + Vite** with a custom dark/light design system (`ui/src/styles/tokens.css`), communicating with the versioned REST API under `/api/v1/` (see [API reference](docs/GUIDE.md#rest-api-apiv1)).

---

## License & Third-Party Notices

Licensed under the [Apache License 2.0](LICENSE).

Scoutline bundles signature patterns from [Rapid7 Recog](https://github.com/rapid7/recog) (`BSD-2-Clause`), icons from [Lucide](https://lucide.dev) (`ISC`), and the **Montserrat** & **JetBrains Mono** fonts (`OFL-1.1`), and fetches advisory data at runtime from NVD, CISA KEV, FIRST EPSS, OSV.dev, and Microsoft MSRC.

Full license texts and dependency attributions live in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

> *This product uses the NVD API but is not endorsed or certified by the NVD.*

---

<p align="center">
  <sub>Read the complete operator &amp; architecture handbook in <a href="docs/GUIDE.md">docs/GUIDE.md</a>.</sub>
</p>
