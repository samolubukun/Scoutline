package app

import (
	"fmt"
	"sort"
	"strings"

	"scoutline/internal/attack"
	"scoutline/internal/storage"
	"scoutline/internal/types"
)

// buildNarrative produces a concise, deterministic executive summary for UI
// views, plain-text digests, STIX notes, and branded PDF reports without any
// external LLM or API key.
func buildNarrative(title string, list []storage.Tracked) []string {
	if len(list) == 0 {
		return []string{
			fmt.Sprintf("%s recorded zero active exposures across the evaluated scope.", title),
			"Continue scheduled assessments to detect newly exposed services or configuration drift.",
		}
	}

	assets := map[string]float64{}
	var crit, high, med, low, info, kev, likely, pkgCount int
	raw := make([]types.Finding, 0, len(list))
	for _, t := range list {
		raw = append(raw, t.Finding)
		h := t.Host
		if h == "" {
			h = t.IP
		}
		if h != "" && t.RiskScore > assets[h] {
			assets[h] = t.RiskScore
		}
		switch strings.ToLower(string(t.Severity)) {
		case "critical":
			crit++
		case "high":
			high++
		case "medium":
			med++
		case "low":
			low++
		default:
			info++
		}
		if t.KEV {
			kev++
		} else if t.EPSS >= 0.10 {
			likely++
		}
		if t.Confidence == types.ConfidencePackage {
			pkgCount++
		}
	}

	p1 := fmt.Sprintf(
		"Scoutline identified %d exposure(s) across %d asset(s): %d critical, %d high, %d medium, %d low, and %d informational.",
		len(list), len(assets), crit, high, med, low, info,
	)
	if kev > 0 || likely > 0 {
		p1 += fmt.Sprintf(" %d issue(s) appear in the CISA Known Exploited Vulnerabilities (KEV) catalog, and %d additional issue(s) carry elevated EPSS exploitation probability (>= 10%%).", kev, likely)
	} else {
		p1 += " No exposures matched the CISA KEV catalog or crossed the 10% EPSS threshold."
	}

	type pair struct {
		host string
		risk float64
	}
	ranked := make([]pair, 0, len(assets))
	for h, r := range assets {
		ranked = append(ranked, pair{h, r})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].risk != ranked[j].risk {
			return ranked[i].risk > ranked[j].risk
		}
		return ranked[i].host < ranked[j].host
	})
	topN := len(ranked)
	if topN > 3 {
		topN = 3
	}
	topNames := make([]string, 0, topN)
	for i := 0; i < topN; i++ {
		topNames = append(topNames, fmt.Sprintf("%s (%.0f)", ranked[i].host, ranked[i].risk))
	}

	atk := attack.Summarize(raw)
	tacticNames := make([]string, 0, 3)
	for i := 0; i < len(atk.Tactics) && i < 3; i++ {
		tacticNames = append(tacticNames, atk.Tactics[i].Tactic)
	}

	p2 := ""
	if len(topNames) > 0 {
		p2 = fmt.Sprintf("Highest-risk assets: %s.", strings.Join(topNames, ", "))
	}
	if len(tacticNames) > 0 {
		if p2 != "" {
			p2 += " "
		}
		p2 += fmt.Sprintf("Mapped exposures most strongly touch %s (%d unique ATT&CK technique(s)).", strings.Join(tacticNames, ", "), len(atk.Techniques))
	}
	if pkgCount > 0 {
		p2 += fmt.Sprintf(" %d finding(s) were verified directly via authenticated package inventory.", pkgCount)
	}

	var action string
	switch {
	case kev > 0:
		action = "Prioritize immediate remediation for CISA KEV exposures first, followed by critical/high services reachable from untrusted segments and unauthenticated control planes."
	case crit > 0:
		action = "Remediate critical exposures immediately (especially exposed control planes, cleartext remote administration, and unauthenticated data stores), then schedule high-severity updates."
	case high > 0:
		action = "Focus next on high-severity findings and exposed sensitive files or weak transport controls, confirming resolution with a follow-up assessment."
	default:
		action = "Address remaining medium and low hardening items during routine maintenance and continue monitoring for attack-surface drift."
	}

	out := []string{p1}
	if p2 != "" {
		out = append(out, p2)
	}
	out = append(out, action)
	return out
}
