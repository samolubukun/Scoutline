package app

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"scoutline/internal/attack"
	"scoutline/internal/storage"
)

func (s *Server) exportFindings(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "all" {
		state = ""
	} else if state == "" {
		state = storage.StateOpen
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "csv"
	}
	list := s.Store.Findings(state)
	title := "Scoutline Exposure Report"
	if state != "" {
		title += " (" + state + ")"
	}
	writeReport(w, format, title, "scoutline-findings", list)
}

func (s *Server) exportScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, ok := s.Store.Scan(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such scan")
		return
	}
	res, err := s.Store.Result(id)
	if err != nil || res == nil {
		writeErr(w, http.StatusNotFound, "scan results are not available")
		return
	}
	list := make([]storage.Tracked, 0, len(res.Findings))
	for _, f := range res.Findings {
		list = append(list, storage.Tracked{Finding: f, State: storage.StateOpen, LastSeen: sc.Finished, ScanID: sc.ID})
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "csv"
	}
	writeReport(w, format, "Scoutline Scan Report — "+sc.ID, "scoutline-scan-"+sc.ID, list)
}

func (s *Server) exportHost(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	all := s.Store.Findings("")
	var list []storage.Tracked
	for _, f := range all {
		if f.IP == ip || f.Host == ip {
			list = append(list, f)
		}
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "csv"
	}
	safe := strings.ReplaceAll(strings.ReplaceAll(ip, ":", "-"), "/", "-")
	writeReport(w, format, "Scoutline Host Report — "+ip, "scoutline-host-"+safe, list)
}

// csvSafe neutralizes spreadsheet formula injection (=, +, -, @, tab, CR).
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func writeReport(w http.ResponseWriter, format, title, baseName string, list []storage.Tracked) {
	switch format {
	case "csv":
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{"Risk", "Severity", "CVSS", "CVE", "Title", "Host", "IP", "Port", "Product", "Version", "KEV", "EPSS", "Confidence", "State", "Remediation"})
		for _, f := range list {
			kev := "no"
			if f.KEV {
				kev = "yes"
			}
			_ = cw.Write([]string{
				fmt.Sprintf("%.1f", f.RiskScore),
				csvSafe(string(f.Severity)),
				fmt.Sprintf("%.1f", f.CVSS),
				csvSafe(f.CVE),
				csvSafe(f.Title),
				csvSafe(f.Host),
				csvSafe(f.IP),
				fmt.Sprintf("%d", f.Port),
				csvSafe(f.Product),
				csvSafe(f.Version),
				kev,
				fmt.Sprintf("%.4f", f.EPSS),
				csvSafe(f.Confidence),
				csvSafe(f.State),
				csvSafe(f.Remediation),
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.csv"`, baseName))
		_, _ = w.Write(buf.Bytes())

	case "md", "markdown":
		var b strings.Builder
		fmt.Fprintf(&b, "# %s\n\nGenerated: %s | Total findings: %d\n\n", title, time.Now().UTC().Format(time.RFC3339), len(list))
		b.WriteString("| Risk | Severity | Host:Port | Finding | CVE | Exploited | State |\n")
		b.WriteString("| ---: | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range list {
			hp := f.Host
			if hp == "" {
				hp = f.IP
			}
			if f.Port > 0 {
				hp = fmt.Sprintf("%s:%d", hp, f.Port)
			}
			exp := "—"
			if f.KEV {
				exp = "Known exploited (KEV)"
			} else if f.EPSS >= 0.10 {
				exp = fmt.Sprintf("EPSS %.1f%%", f.EPSS*100)
			}
			fmt.Fprintf(&b, "| %.1f | %s | `%s` | %s | %s | %s | %s |\n",
				f.RiskScore, f.Severity, hp, strings.ReplaceAll(f.Title, "|", "/"), f.CVE, exp, f.State)
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.md"`, baseName))
		_, _ = w.Write([]byte(b.String()))

	case "html":
		var b strings.Builder
		b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
		fmt.Fprintf(&b, "<title>%s</title>", html.EscapeString(title))
		b.WriteString(`<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:32px;color:#161318;background:#F8F6F7;line-height:1.45}
h1{margin:0 0 6px;font-size:22px;color:#6E142E}
.meta{color:#6C616F;font-size:13px;margin-bottom:20px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 0 0 1px #E0D8DC}
th,td{padding:9px 12px;border-bottom:1px solid #ECE6E9;font-size:12px;text-align:left;vertical-align:top}
th{background:#F0EAEC;font-weight:600}
.num{text-align:right;font-variant-numeric:tabular-nums}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.badge{display:inline-block;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;background:#EFECEF}
.crit{background:#FCE8E8;color:#B91C1C}.high{background:#FEF0E6;color:#C2410C}.med{background:#FEF6DF;color:#92400E}.low{background:#E8F2FC;color:#1E5FAD}
@media print{body{margin:12px;background:#fff}}
</style></head><body>`)
		fmt.Fprintf(&b, "<h1>%s</h1><p class=\"meta\">Generated %s · %d finding(s)</p>",
			html.EscapeString(title), time.Now().UTC().Format("2006-01-02 15:04 UTC"), len(list))
		b.WriteString("<table><thead><tr><th class=\"num\">Risk</th><th>Severity</th><th>Host:Port</th><th>Finding</th><th>CVE</th><th>Exploited</th><th>State</th></tr></thead><tbody>")
		for _, f := range list {
			hp := f.Host
			if hp == "" {
				hp = f.IP
			}
			if f.Port > 0 {
				hp = fmt.Sprintf("%s:%d", hp, f.Port)
			}
			cls := ""
			switch f.Severity {
			case "critical":
				cls = "crit"
			case "high":
				cls = "high"
			case "medium":
				cls = "med"
			case "low":
				cls = "low"
			}
			exp := "—"
			if f.KEV {
				exp = "KEV"
			} else if f.EPSS >= 0.10 {
				exp = fmt.Sprintf("EPSS %.1f%%", f.EPSS*100)
			}
			fmt.Fprintf(&b, "<tr><td class=\"num\"><b>%.0f</b></td><td><span class=\"badge %s\">%s</span></td><td class=\"mono\">%s</td><td>%s</td><td class=\"mono\">%s</td><td>%s</td><td>%s</td></tr>",
				f.RiskScore, cls, html.EscapeString(string(f.Severity)), html.EscapeString(hp), html.EscapeString(f.Title),
				html.EscapeString(f.CVE), html.EscapeString(exp), html.EscapeString(f.State))
		}
		b.WriteString("</tbody></table></body></html>")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.html"`, baseName))
		_, _ = w.Write([]byte(b.String()))

	case "txt", "text":
		var b strings.Builder
		fmt.Fprintf(&b, "%s\n", title)
		fmt.Fprintf(&b, "%s\n", strings.Repeat("=", len(title)))
		fmt.Fprintf(&b, "Generated: %s | Total exposures: %d\n\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"), len(list))
		b.WriteString("[EXECUTIVE SUMMARY]\n")
		b.WriteString(strings.Repeat("-", 40) + "\n")
		for _, para := range buildNarrative(title, list) {
			b.WriteString(para + "\n\n")
		}
		if len(list) == 0 {
			b.WriteString("No matching exposures recorded.\n")
		} else {
			order := []string{"critical", "high", "medium", "low", "info"}
			bySev := map[string][]storage.Tracked{}
			for _, f := range list {
				k := strings.ToLower(string(f.Severity))
				bySev[k] = append(bySev[k], f)
			}
			for _, sev := range order {
				items := bySev[sev]
				if len(items) == 0 {
					continue
				}
				fmt.Fprintf(&b, "[%s] (%d)\n", strings.ToUpper(sev), len(items))
				fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 40))
				for _, f := range items {
					hp := f.Host
					if hp == "" {
						hp = f.IP
					}
					if f.Port > 0 {
						hp = fmt.Sprintf("%s:%d", hp, f.Port)
					}
					meta := fmt.Sprintf("Risk %.0f/100", f.RiskScore)
					if f.CVE != "" {
						meta += " | " + f.CVE
					}
					if f.KEV {
						meta += " | KEV"
					} else if f.EPSS >= 0.10 {
						meta += fmt.Sprintf(" | EPSS %.1f%%", f.EPSS*100)
					}
					if techs := attack.FormatIDs(attack.MapFinding(f.Finding)); techs != "" {
						meta += " | ATT&CK: " + techs
					}
					fmt.Fprintf(&b, "- %s (%s)\n", f.Title, hp)
					fmt.Fprintf(&b, "  %s | State: %s\n", meta, f.State)
					if f.Remediation != "" {
						fmt.Fprintf(&b, "  Fix: %s\n", f.Remediation)
					}
					b.WriteString("\n")
				}
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.txt"`, baseName))
		_, _ = w.Write([]byte(b.String()))

	case "stix", "stix2":
		data, err := buildSTIXBundle(title, list)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not generate STIX bundle: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/stix+json;version=2.1")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.stix.json"`, baseName))
		_, _ = w.Write(data)

	case "navigator", "attack-navigator":
		data, err := buildNavigatorLayer(title, list)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not generate ATT&CK Navigator layer: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.navigator.json"`, baseName))
		_, _ = w.Write(data)

	case "pdf":
		data, err := buildPDFReport(title, list)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not generate PDF: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.pdf"`, baseName))
		_, _ = w.Write(data)

	default:
		writeErr(w, http.StatusBadRequest, "format must be pdf, csv, html, md, txt, stix, or navigator")
	}
}
