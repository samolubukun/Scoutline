package app

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"

	"scoutline/internal/attack"
	"scoutline/internal/storage"
	"scoutline/internal/types"
)

type rgb struct{ r, g, b int }

// Brand design palette matching ui/src/styles/tokens.css
var (
	colOxbloodDark = rgb{24, 12, 17}    // #180C11 cover hero
	colOxblood     = rgb{110, 20, 46}   // #6E142E primary brand fill
	colOxbloodSoft = rgb{242, 234, 237} // #F2EAED table head / soft pill
	colBlush       = rgb{238, 141, 167} // #EE8DA7 logo diamond
	colPupil       = rgb{88, 15, 36}    // #580F24 logo center
	colSheet       = rgb{250, 248, 249} // #FAF8F9 subtle surface
	colLine        = rgb{226, 218, 222} // #E2DADE hairline divider
	colText        = rgb{22, 19, 24}    // #161318 primary ink
	colText2       = rgb{78, 70, 82}    // #4E4652 secondary ink
	colText3       = rgb{118, 108, 122} // #766C7A muted ink
	colWhite       = rgb{255, 255, 255}

	sevColor = map[string]rgb{
		"critical": {195, 35, 28},
		"high":     {214, 88, 24},
		"medium":   {204, 138, 0},
		"low":      {34, 110, 196},
		"info":     {122, 116, 130},
	}
	sevSoftBg = map[string]rgb{
		"critical": {252, 235, 234},
		"high":     {254, 240, 230},
		"medium":   {254, 246, 223},
		"low":      {232, 242, 252},
		"info":     {240, 237, 242},
	}
)

var utf8Replacer = strings.NewReplacer(
	"—", "-", "–", "-", "•", "*", "·", "|",
	"≥", ">=", "≤", "<=", "→", "->", "…", "...",
	"“", `"`, "”", `"`, "‘", "'", "’", "'",
	"\u00a0", " ", "\r\n", "\n", "\r", "\n",
)

// pdfText keeps core PDF built-in fonts clean and free of Latin-1 mojibake.
func pdfText(s string) string {
	s = utf8Replacer.Replace(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 32 && r <= 126) || (r >= 160 && r <= 255) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func setFill(pdf *fpdf.Fpdf, c rgb) { pdf.SetFillColor(c.r, c.g, c.b) }
func setDraw(pdf *fpdf.Fpdf, c rgb) { pdf.SetDrawColor(c.r, c.g, c.b) }
func setText(pdf *fpdf.Fpdf, c rgb) { pdf.SetTextColor(c.r, c.g, c.b) }

// drawScoutlineLogo renders the vector aperture-diamond emblem at (x, y) with side size mm.
func drawScoutlineLogo(pdf *fpdf.Fpdf, x, y, size float64) {
	// Rounded brand square
	setFill(pdf, colOxblood)
	pdf.RoundedRect(x, y, size, size, size*0.24, "1234", "F")

	u := size / 32.0
	// Diagonal sightline
	pdf.SetDrawColor(232, 185, 198)
	pdf.SetLineWidth(size * 0.04)
	pdf.Line(x+10.5*u, y+21.5*u, x+21.5*u, y+10.5*u)

	// Precision aperture brackets (top-left & bottom-right)
	pdf.SetDrawColor(253, 247, 248)
	pdf.SetLineWidth(size * 0.068)
	pdf.Line(x+8.5*u, y+14*u, x+8.5*u, y+8.5*u)
	pdf.Line(x+8.5*u, y+8.5*u, x+14*u, y+8.5*u)
	pdf.Line(x+23.5*u, y+18*u, x+23.5*u, y+23.5*u)
	pdf.Line(x+23.5*u, y+23.5*u, x+18*u, y+23.5*u)

	// Focal diamond beacon
	cx, cy := x+16*u, y+16*u
	r := 4.4 * u
	setFill(pdf, colBlush)
	pdf.Polygon([]fpdf.PointType{
		{X: cx, Y: cy - r},
		{X: cx + r, Y: cy},
		{X: cx, Y: cy + r},
		{X: cx - r, Y: cy},
	}, "F")

	// Center pupil dot
	setFill(pdf, colPupil)
	pdf.Circle(cx, cy, 1.45*u, "F")
}

func formatHostPort(f storage.Tracked) string {
	hp := f.Host
	if hp == "" {
		hp = f.IP
	}
	if f.Port > 0 {
		return fmt.Sprintf("%s:%d", hp, f.Port)
	}
	return hp
}

func sevShort(sev string) string {
	switch sev {
	case "critical":
		return "CRIT"
	case "high":
		return "HIGH"
	case "medium":
		return "MED"
	case "low":
		return "LOW"
	default:
		return "INFO"
	}
}

func stateDisplay(s string) string {
	switch s {
	case storage.StateOpen:
		return "Active"
	case storage.StateFixed:
		return "Resolved"
	case storage.StateAccepted:
		return "Deferred"
	case storage.StateFalsePositive:
		return "Dismissed"
	default:
		return s
	}
}

// buildPDFReport renders a sleek, branded Scoutline PDF report using pure Go vectors.
func buildPDFReport(title string, list []storage.Tracked) ([]byte, error) {
	sorted := make([]storage.Tracked, len(list))
	copy(sorted, list)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].RiskScore > sorted[j].RiskScore
	})

	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	assets := map[string]bool{}
	kevCount, likelyCount := 0, 0
	for _, f := range sorted {
		k := strings.ToLower(string(f.Severity))
		if _, ok := sevCounts[k]; !ok {
			k = "info"
		}
		sevCounts[k]++
		hostKey := f.IP
		if hostKey == "" {
			hostKey = f.Host
		}
		if hostKey != "" {
			assets[hostKey] = true
		}
		if f.KEV {
			kevCount++
		} else if f.EPSS >= 0.10 {
			likelyCount++
		}
	}

	nowStr := time.Now().UTC().Format("2006-01-02 15:04 UTC")
	cleanTitle := pdfText(title)

	const (
		marginX = 14.0
		pageW   = 210.0
		content = pageW - marginX*2 // 182 mm
	)

	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.AliasNbPages("")
	pdf.SetMargins(marginX, 18, marginX)
	pdf.SetAutoPageBreak(true, 18)

	// Running header on pages 2+
	pdf.SetHeaderFuncMode(func() {
		if pdf.PageNo() == 1 {
			return
		}
		drawScoutlineLogo(pdf, marginX, 7.2, 6.2)
		setText(pdf, colText)
		pdf.SetFont("Helvetica", "B", 8.5)
		pdf.SetXY(marginX+8, 7.5)
		pdf.CellFormat(90, 5, "Scoutline", "", 0, "L", false, 0, "")
		setText(pdf, colText3)
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetXY(marginX+26, 7.5)
		pdf.CellFormat(110, 5, "|  "+truncate(cleanTitle, 64), "", 0, "L", false, 0, "")
		pdf.SetXY(pageW-marginX-46, 7.5)
		pdf.CellFormat(46, 5, nowStr, "", 0, "R", false, 0, "")
		setDraw(pdf, colLine)
		pdf.SetLineWidth(0.25)
		pdf.Line(marginX, 14.8, pageW-marginX, 14.8)
		pdf.SetY(18)
	}, true)

	// Running footer on every page
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		setDraw(pdf, colLine)
		pdf.SetLineWidth(0.25)
		pdf.Line(marginX, 283.5, pageW-marginX, 283.5)
		setText(pdf, colText3)
		pdf.SetFont("Helvetica", "", 7.5)
		pdf.SetX(marginX)
		pdf.CellFormat(130, 5, "CONFIDENTIAL  -  Scoutline Authorized Security Assessment", "", 0, "L", false, 0, "")
		pdf.CellFormat(content-130, 5, fmt.Sprintf("Page %d of {nb}", pdf.PageNo()), "", 0, "R", false, 0, "")
	})

	pdf.AddPage()

	// ── Cover Banner ────────────────────────────────────────────────────
	setFill(pdf, colOxbloodDark)
	pdf.Rect(0, 0, pageW, 44, "F")
	// Bottom accent stripe
	setFill(pdf, colOxblood)
	pdf.Rect(0, 44, pageW, 2.2, "F")

	drawScoutlineLogo(pdf, marginX, 9.5, 11.5)
	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "B", 14.5)
	pdf.SetXY(marginX+14.5, 10)
	pdf.CellFormat(60, 6.5, "Scoutline", "", 0, "L", false, 0, "")
	setText(pdf, colBlush)
	pdf.SetFont("Helvetica", "B", 7)
	pdf.SetXY(marginX+14.5, 16)
	pdf.CellFormat(90, 4, "EXPOSURE & SECURITY POSTURE REPORT", "", 0, "L", false, 0, "")

	// Right metadata pill inside hero
	setText(pdf, rgb{200, 186, 193})
	pdf.SetFont("Helvetica", "", 8)
	pdf.SetXY(pageW-marginX-58, 10.5)
	pdf.CellFormat(58, 4.5, "GENERATED", "", 2, "R", false, 0, "")
	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "B", 8.5)
	pdf.CellFormat(58, 4.5, nowStr, "", 0, "R", false, 0, "")

	// Main title
	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "B", 17)
	pdf.SetXY(marginX, 27.5)
	pdf.CellFormat(content, 8, truncate(cleanTitle, 58), "", 0, "L", false, 0, "")

	setText(pdf, rgb{204, 190, 197})
	pdf.SetFont("Helvetica", "", 8.5)
	pdf.SetXY(marginX, 35.5)
	pdf.CellFormat(content, 5, fmt.Sprintf("%d exposure(s) across %d asset(s)  |  Prioritized by CVSS, CISA KEV, and EPSS", len(sorted), len(assets)), "", 0, "L", false, 0, "")

	// ── Executive KPI Strip ─────────────────────────────────────────────
	y := 54.0
	gap := 4.0
	cardW := (content - gap*3) / 4.0
	cardH := 20.5

	kpis := []struct {
		label string
		value string
		sub   string
		tone  rgb
		bar   bool
	}{
		{"TOTAL EXPOSURES", fmt.Sprintf("%d", len(sorted)), "recorded in report", colText, true},
		{"AFFECTED ASSETS", fmt.Sprintf("%d", len(assets)), "unique endpoints", colText, false},
		{"CRITICAL / HIGH", fmt.Sprintf("%d", sevCounts["critical"]+sevCounts["high"]), fmt.Sprintf("%d crit  |  %d high", sevCounts["critical"], sevCounts["high"]), sevColor["critical"], false},
		{"EXPLOIT SIGNALS", fmt.Sprintf("%d", kevCount), fmt.Sprintf("%d KEV  |  %d EPSS >=10%%", kevCount, likelyCount), colOxblood, false},
	}

	for i, k := range kpis {
		cx := marginX + float64(i)*(cardW+gap)
		setFill(pdf, colWhite)
		setDraw(pdf, colLine)
		pdf.SetLineWidth(0.25)
		pdf.RoundedRect(cx, y, cardW, cardH, 2.2, "1234", "FD")
		if k.bar {
			setFill(pdf, colOxblood)
			pdf.Rect(cx, y+2.5, 1.4, cardH-5, "F")
		}
		setText(pdf, colText3)
		pdf.SetFont("Helvetica", "B", 6.5)
		pdf.SetXY(cx+4, y+3)
		pdf.CellFormat(cardW-8, 3.5, k.label, "", 2, "L", false, 0, "")
		setText(pdf, k.tone)
		pdf.SetFont("Helvetica", "B", 15.5)
		pdf.SetX(cx + 4)
		pdf.CellFormat(cardW-8, 7.5, k.value, "", 2, "L", false, 0, "")
		setText(pdf, colText3)
		pdf.SetFont("Helvetica", "", 6.8)
		pdf.SetX(cx + 4)
		pdf.CellFormat(cardW-8, 4, k.sub, "", 0, "L", false, 0, "")
	}

	// ── Severity Distribution Bar ───────────────────────────────────────
	y += cardH + 6
	setFill(pdf, colSheet)
	setDraw(pdf, colLine)
	pdf.RoundedRect(marginX, y, content, 20.5, 2.2, "1234", "FD")

	setText(pdf, colText)
	pdf.SetFont("Helvetica", "B", 8)
	pdf.SetXY(marginX+4, y+3)
	pdf.CellFormat(80, 4, "Severity distribution", "", 0, "L", false, 0, "")

	barX, barY, barW, barH := marginX+4, y+8.5, content-8, 4.2
	setFill(pdf, rgb{232, 226, 229})
	pdf.Rect(barX, barY, barW, barH, "F")

	order := []struct{ key, label string }{
		{"critical", "Critical"},
		{"high", "High"},
		{"medium", "Medium"},
		{"low", "Low"},
		{"info", "Info"},
	}
	if total := len(sorted); total > 0 {
		curX := barX
		for _, s := range order {
			cnt := sevCounts[s.key]
			if cnt <= 0 {
				continue
			}
			segW := (float64(cnt) / float64(total)) * barW
			setFill(pdf, sevColor[s.key])
			pdf.Rect(curX, barY, segW, barH, "F")
			curX += segW
		}
	}

	lx := barX
	pdf.SetFont("Helvetica", "", 7)
	for _, s := range order {
		cnt := sevCounts[s.key]
		pct := 0
		if len(sorted) > 0 {
			pct = int(float64(cnt)/float64(len(sorted))*100 + 0.5)
		}
		setFill(pdf, sevColor[s.key])
		pdf.Rect(lx, y+15.2, 2.4, 2.4, "F")
		setText(pdf, colText2)
		txt := fmt.Sprintf("%s: %d (%d%%)", s.label, cnt, pct)
		pdf.SetXY(lx+3.5, y+14.5)
		pdf.CellFormat(32, 3.8, txt, "", 0, "L", false, 0, "")
		lx += 34.5
	}

	// ── Executive Summary & ATT&CK Coverage ─────────────────────────────
	y += 26.0
	narrativeParas := buildNarrative(cleanTitle, sorted)
	rawFindings := make([]types.Finding, 0, len(sorted))
	for _, tf := range sorted {
		rawFindings = append(rawFindings, tf.Finding)
	}
	atkSum := attack.Summarize(rawFindings)
	atkLine := ""
	if len(atkSum.Tactics) > 0 {
		parts := make([]string, 0, len(atkSum.Tactics))
		for i, ts := range atkSum.Tactics {
			if i >= 6 {
				break
			}
			parts = append(parts, fmt.Sprintf("%s (%d)", ts.Tactic, ts.Count))
		}
		atkLine = "MITRE ATT&CK Tactics: " + strings.Join(parts, "  |  ")
	}
	briefText := pdfText(strings.Join(narrativeParas, " "))
	pdf.SetFont("Helvetica", "", 7.3)
	briefLines := pdf.SplitLines([]byte(briefText), content-8)
	briefH := 9.0 + float64(len(briefLines))*3.6
	if atkLine != "" {
		briefH += 5.5
	}
	setFill(pdf, colWhite)
	setDraw(pdf, colLine)
	pdf.RoundedRect(marginX, y, content, briefH, 2.2, "1234", "FD")
	setFill(pdf, colOxblood)
	pdf.Rect(marginX, y+2.5, 1.4, briefH-5, "F")
	setText(pdf, colText)
	pdf.SetFont("Helvetica", "B", 8)
	pdf.SetXY(marginX+4.5, y+3)
	pdf.CellFormat(content-9, 4, "Executive summary", "", 2, "L", false, 0, "")
	setText(pdf, colText2)
	pdf.SetFont("Helvetica", "", 7.3)
	pdf.SetX(marginX + 4.5)
	pdf.MultiCell(content-9, 3.6, briefText, "", "L", false)
	if atkLine != "" {
		setText(pdf, colOxblood)
		pdf.SetFont("Helvetica", "B", 6.8)
		pdf.SetXY(marginX+4.5, y+briefH-5.2)
		pdf.CellFormat(content-9, 3.5, pdfText(truncate(atkLine, 128)), "", 0, "L", false, 0, "")
	}

	// ── Summary Table ───────────────────────────────────────────────────
	y += briefH + 5.5
	if y > 245 {
		pdf.AddPage()
		y = 20
	}
	pdf.SetXY(marginX, y)
	setText(pdf, colText)
	pdf.SetFont("Helvetica", "B", 10.5)
	pdf.CellFormat(content, 6, "Prioritized exposure summary", "", 1, "L", false, 0, "")

	if len(sorted) == 0 {
		pdf.Ln(4)
		setFill(pdf, colSheet)
		setDraw(pdf, colLine)
		pdf.RoundedRect(marginX, pdf.GetY(), content, 18, 2, "1234", "FD")
		setText(pdf, colText2)
		pdf.SetFont("Helvetica", "", 9.5)
		pdf.SetY(pdf.GetY() + 6)
		pdf.CellFormat(content, 6, "No matching exposures were recorded for this report.", "", 1, "C", false, 0, "")
	} else {
		cols := []float64{13, 18, 36, 62, 23, 16, 14} // sums to 182 mm
		drawTableHead := func() {
			setFill(pdf, colOxbloodSoft)
			setDraw(pdf, colLine)
			setText(pdf, colOxblood)
			pdf.SetFont("Helvetica", "B", 7.2)
			pdf.SetLineWidth(0.2)
			headers := []string{"RISK", "SEV", "ASSET:PORT", "EXPOSURE", "CVE", "EXPLOIT", "STATE"}
			aligns := []string{"R", "C", "L", "L", "L", "C", "C"}
			pdf.SetX(marginX)
			for i, h := range headers {
				pdf.CellFormat(cols[i], 6.8, h, "TB", 0, aligns[i], true, 0, "")
			}
			pdf.Ln(6.8)
		}

		pdf.Ln(1.5)
		drawTableHead()

		for idx, f := range sorted {
			if pdf.GetY() > 268 {
				pdf.AddPage()
				drawTableHead()
			}
			rowH := 6.6
			ry := pdf.GetY()
			if idx%2 == 1 {
				setFill(pdf, colSheet)
				pdf.Rect(marginX, ry, content, rowH, "F")
			}

			sev := strings.ToLower(string(f.Severity))
			if _, ok := sevColor[sev]; !ok {
				sev = "info"
			}
			pdf.SetX(marginX)

			// Risk
			setText(pdf, colText)
			pdf.SetFont("Helvetica", "B", 7.5)
			pdf.CellFormat(cols[0], rowH, fmt.Sprintf("%.0f", f.RiskScore), "B", 0, "R", false, 0, "")

			// Severity pill inside cell
			sx := marginX + cols[0] + 1.5
			setFill(pdf, sevSoftBg[sev])
			pdf.RoundedRect(sx, ry+1.4, cols[1]-3, 3.8, 0.9, "1234", "F")
			setText(pdf, sevColor[sev])
			pdf.SetFont("Helvetica", "B", 6.2)
			pdf.SetXY(sx, ry+1.4)
			pdf.CellFormat(cols[1]-3, 3.8, sevShort(sev), "", 0, "C", false, 0, "")
			setDraw(pdf, colLine)
			pdf.Line(marginX+cols[0], ry+rowH, marginX+cols[0]+cols[1], ry+rowH)
			pdf.SetXY(marginX+cols[0]+cols[1], ry)

			// Asset:Port
			setText(pdf, colText2)
			pdf.SetFont("Courier", "", 6.7)
			pdf.CellFormat(cols[2], rowH, truncate(pdfText(formatHostPort(f)), 24), "B", 0, "L", false, 0, "")

			// Title
			setText(pdf, colText)
			pdf.SetFont("Helvetica", "", 7.3)
			pdf.CellFormat(cols[3], rowH, truncate(pdfText(f.Title), 44), "B", 0, "L", false, 0, "")

			// CVE
			setText(pdf, colText2)
			pdf.SetFont("Courier", "", 6.5)
			cve := f.CVE
			if cve == "" {
				cve = "-"
			}
			pdf.CellFormat(cols[4], rowH, truncate(pdfText(cve), 16), "B", 0, "L", false, 0, "")

			// Exploit
			exp := "-"
			setText(pdf, colText3)
			pdf.SetFont("Helvetica", "", 6.5)
			if f.KEV {
				exp = "KEV"
				setText(pdf, sevColor["critical"])
				pdf.SetFont("Helvetica", "B", 6.5)
			} else if f.EPSS >= 0.10 {
				exp = fmt.Sprintf("%.0f%%", f.EPSS*100)
				setText(pdf, sevColor["high"])
				pdf.SetFont("Helvetica", "B", 6.5)
			}
			pdf.CellFormat(cols[5], rowH, exp, "B", 0, "C", false, 0, "")

			// State
			setText(pdf, colText2)
			pdf.SetFont("Helvetica", "", 6.6)
			pdf.CellFormat(cols[6], rowH, stateDisplay(f.State), "B", 0, "C", false, 0, "")
			pdf.Ln(rowH)
		}

		// ── Detailed Findings & Remediation ─────────────────────────────
		detailLimit := len(sorted)
		if detailLimit > 150 {
			detailLimit = 150
		}
		pdf.AddPage()
		setText(pdf, colText)
		pdf.SetFont("Helvetica", "B", 11)
		pdf.CellFormat(content, 6.5, "Detailed exposures & remediation guidance", "", 1, "L", false, 0, "")
		setText(pdf, colText3)
		pdf.SetFont("Helvetica", "", 7.5)
		pdf.CellFormat(content, 4.5, fmt.Sprintf("Showing top %d of %d exposure(s) ordered by risk score.", detailLimit, len(sorted)), "", 1, "L", false, 0, "")
		pdf.Ln(3)

		for _, f := range sorted[:detailLimit] {
			sev := strings.ToLower(string(f.Severity))
			if _, ok := sevColor[sev]; !ok {
				sev = "info"
			}
			fix := pdfText(truncate(f.Remediation, 420))
			if fix == "" {
				fix = "Review vendor advisory guidance and update or restrict the affected service."
			}
			ev := ""
			if f.Evidence != "" {
				ev = pdfText(truncate(strings.ReplaceAll(f.Evidence, "\n", " "), 200))
			}

			estH := 25.0
			if len(fix) > 130 {
				estH += 6
			}
			if len(fix) > 260 {
				estH += 6
			}
			if ev != "" {
				estH += 9
			}
			if pdf.GetY()+estH > 276 {
				pdf.AddPage()
			}

			sy := pdf.GetY()
			// Soft card shell
			setFill(pdf, colWhite)
			setDraw(pdf, colLine)
			pdf.SetLineWidth(0.25)
			pdf.RoundedRect(marginX, sy, content, estH, 1.8, "1234", "FD")
			// Severity left stripe
			setFill(pdf, sevColor[sev])
			pdf.Rect(marginX, sy+1.5, 1.6, estH-3, "F")

			// Title + right risk pill
			setText(pdf, colText)
			pdf.SetFont("Helvetica", "B", 8.8)
			pdf.SetXY(marginX+4.5, sy+2.6)
			pdf.CellFormat(content-34, 4.8, truncate(pdfText(f.Title), 78), "", 0, "L", false, 0, "")

			setFill(pdf, sevSoftBg[sev])
			pdf.RoundedRect(pageW-marginX-27, sy+2.4, 24, 5, 1, "1234", "F")
			setText(pdf, sevColor[sev])
			pdf.SetFont("Helvetica", "B", 6.8)
			pdf.SetXY(pageW-marginX-27, sy+2.4)
			pdf.CellFormat(24, 5, fmt.Sprintf("%s  %.0f", sevShort(sev), f.RiskScore), "", 0, "C", false, 0, "")

			// Metadata line
			metaParts := []string{formatHostPort(f)}
			if f.CVE != "" {
				metaParts = append(metaParts, f.CVE)
			}
			if f.Product != "" {
				sw := f.Product
				if f.Version != "" {
					sw += " " + f.Version
				}
				metaParts = append(metaParts, sw)
			}
			if f.CVSS > 0 {
				metaParts = append(metaParts, fmt.Sprintf("CVSS %.1f", f.CVSS))
			}
			if f.KEV {
				metaParts = append(metaParts, "CISA KEV")
			} else if f.EPSS >= 0.10 {
				metaParts = append(metaParts, fmt.Sprintf("EPSS %.1f%%", f.EPSS*100))
			}
			metaParts = append(metaParts, "State: "+stateDisplay(f.State))

			setText(pdf, colText3)
			pdf.SetFont("Helvetica", "", 6.9)
			pdf.SetXY(marginX+4.5, sy+7.8)
			pdf.CellFormat(content-8, 3.8, truncate(pdfText(strings.Join(metaParts, "  |  ")), 118), "", 1, "L", false, 0, "")

			// Remediation block
			setText(pdf, colOxblood)
			pdf.SetFont("Helvetica", "B", 6.8)
			pdf.SetXY(marginX+4.5, sy+12.6)
			pdf.CellFormat(22, 3.8, "REMEDIATION:", "", 0, "L", false, 0, "")
			setText(pdf, colText2)
			pdf.SetFont("Helvetica", "", 7.2)
			pdf.SetXY(marginX+24.5, sy+12.6)
			pdf.MultiCell(content-28, 3.6, fix, "", "L", false)

			if ev != "" {
				ey := sy + estH - 8.2
				setFill(pdf, colSheet)
				pdf.Rect(marginX+4.5, ey, content-8, 5.8, "F")
				setText(pdf, colText3)
				pdf.SetFont("Courier", "", 6.1)
				pdf.SetXY(marginX+6, ey+1.2)
				pdf.CellFormat(content-11, 3.5, "Evidence: "+ev, "", 0, "L", false, 0, "")
			}

			pdf.SetY(sy + estH + 3.2)
		}
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
