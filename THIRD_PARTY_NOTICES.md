# Third-Party Notices & Attributions

Scoutline includes or interacts with the following third-party open-source software, fingerprint datasets, fonts, and public vulnerability feeds. All trademarks and copyrights belong to their respective owners.

---

## Bundled Datasets & Fonts

### Rapid7 Recog (`internal/engine/signatures/recog/`)
- **Source:** <https://github.com/rapid7/recog>
- **License:** BSD-2-Clause License
- **Usage:** 26 XML fingerprint files (service banners, HTTP headers/titles, TLS certificates, SNMP/DNS/NTP/SIP/RTSP/X11/MySQL, and web favicons) translated into Go RE2 patterns at startup.

> Copyright (c) Rapid7, Inc. and contributors.
>
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
>
> 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
> 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### Embedded Fonts (`web/dist/assets/`)
| Package | Font Family | License | Upstream |
| --- | --- | --- | --- |
| `@fontsource/montserrat` (`5.3.1`) | Montserrat | SIL Open Font License 1.1 (`OFL-1.1`) | <https://github.com/JulietaUla/Montserrat> |
| `@fontsource/jetbrains-mono` (`5.3.1`) | JetBrains Mono | SIL Open Font License 1.1 (`OFL-1.1`) | <https://github.com/JetBrains/JetBrainsMono> |

---

## Go Dependencies (`go.mod`)

| Module | Version | License | Copyright / Notes |
| --- | --- | --- | --- |
| `github.com/Azure/go-ntlmssp` | `v0.1.1` | MIT | Copyright (c) 2016 Microsoft |
| `github.com/go-pdf/fpdf` | `v0.9.0` | MIT | Copyright (c) 2021 The Go-PDF authors, (c) 2020 David Barnes, (c) 2017 Kurt Jung |
| `golang.org/x/crypto` | `v0.60.0` | BSD-3-Clause | Copyright 2009 The Go Authors |
| `golang.org/x/sys` | `v0.50.0` | BSD-3-Clause | Copyright 2009 The Go Authors |
| `golang.org/x/time` | `v0.16.0` | BSD-3-Clause | Copyright 2009 The Go Authors |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT / Apache-2.0 | Copyright (c) 2011–2019 Canonical Ltd |

---

## Web Console Dependencies (`ui/package.json`)

| Package | Version | License |
| --- | --- | --- |
| `react` | `19.3.1` | MIT |
| `react-dom` | `19.3.1` | MIT |
| `lucide-react` | `0.511.0` | ISC |
| `typescript` *(build-time)* | `^5.8.3` | Apache-2.0 |
| `vite` *(build-time)* | `^6.3.5` | MIT |

---

## External Vulnerability & Advisory Feeds (Fetched at Runtime)

These datasets are **not** bundled in the repository. When enabled, Scoutline downloads them directly from the upstream publisher into the local data folder.

- **National Vulnerability Database (NVD)** — <https://nvd.nist.gov>
  > *This product uses the NVD API but is not endorsed or certified by the NVD.*
- **CISA Known Exploited Vulnerabilities (KEV) Catalog** — <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
  > Published by the U.S. Cybersecurity and Infrastructure Security Agency (public domain).
- **FIRST Exploit Prediction Scoring System (EPSS)** — <https://www.first.org/epss/>
  > Exploitation probability scores provided by FIRST.org / Empirical Security.
- **OSV.dev** — <https://osv.dev>
  > Linux distribution security advisories (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux, Alpine) aggregated under OSV's open data terms.
- **Microsoft Security Response Center (MSRC)** — <https://api.msrc.microsoft.com>
  > Windows security update metadata fetched via Microsoft's Security Updates API.

---

## End-of-Support Dates (`internal/engine/audits/eol/`)

Product lifecycle cutoff dates are compiled from official vendor support pages (referenced per entry in `operating_systems.yaml` and `runtimes_and_apps.yaml`).
