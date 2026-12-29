package app

import (
	"net/http"
	"sort"

	"scoutline/internal/attack"
	"scoutline/internal/storage"
	"scoutline/internal/types"
)

type topFinding struct {
	Key      string  `json:"key"`
	Title    string  `json:"title"`
	CVE      string  `json:"cve,omitempty"`
	Severity string  `json:"severity"`
	Hosts    int     `json:"hosts"`
	MaxRisk  float64 `json:"max_risk"`
	KEV      bool    `json:"kev,omitempty"`
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	open := s.Store.Findings(storage.StateOpen)
	scans := s.Store.Scans()
	svcs, _ := s.Store.Hosts()

	counts := map[string]int{
		"open":     len(open),
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
		"kev":      0,
		"likely":   0,
		"hosts":    0,
		"ports":    len(svcs),
		"scans":    len(scans),
		"active":   0,
	}

	hostMap := map[string]*hostView{}
	for _, sv := range svcs {
		if _, ok := hostMap[sv.IP]; !ok {
			hostMap[sv.IP] = &hostView{IP: sv.IP, Host: sv.Host}
		}
	}

	type agg struct {
		item  topFinding
		hosts map[string]bool
	}
	byTitle := map[string]*agg{}

	for _, f := range open {
		switch f.Severity {
		case "critical":
			counts["critical"]++
		case "high":
			counts["high"]++
		case "medium":
			counts["medium"]++
		case "low":
			counts["low"]++
		default:
			counts["info"]++
		}
		if f.KEV {
			counts["kev"]++
		} else if f.EPSS >= 0.10 {
			counts["likely"]++
		}

		ip := f.IP
		if ip == "" {
			ip = f.Host
		}
		h, ok := hostMap[ip]
		if !ok {
			h = &hostView{IP: ip, Host: f.Host}
			hostMap[ip] = h
		}
		h.Open++
		if f.KEV {
			h.KEV++
		}
		if f.RiskScore > h.MaxRisk {
			h.MaxRisk = f.RiskScore
		}

		key := f.CVE
		if key == "" {
			key = f.Title
		}
		a, ok := byTitle[key]
		if !ok {
			a = &agg{
				item:  topFinding{Key: key, Title: f.Title, CVE: f.CVE, Severity: string(f.Severity), MaxRisk: f.RiskScore, KEV: f.KEV},
				hosts: map[string]bool{},
			}
			byTitle[key] = a
		}
		a.hosts[ip] = true
		if f.RiskScore > a.item.MaxRisk {
			a.item.MaxRisk = f.RiskScore
		}
		if f.KEV {
			a.item.KEV = true
		}
	}
	counts["hosts"] = len(hostMap)

	for _, sc := range scans {
		if sc.Status == storage.ScanQueued || sc.Status == storage.ScanRunning || sc.Status == storage.ScanStopping {
			counts["active"]++
		}
	}

	topHosts := make([]*hostView, 0, len(hostMap))
	for _, h := range hostMap {
		if h.Open > 0 {
			topHosts = append(topHosts, h)
		}
	}
	sort.Slice(topHosts, func(i, j int) bool {
		if topHosts[i].KEV != topHosts[j].KEV {
			return topHosts[i].KEV > topHosts[j].KEV
		}
		if topHosts[i].MaxRisk != topHosts[j].MaxRisk {
			return topHosts[i].MaxRisk > topHosts[j].MaxRisk
		}
		return topHosts[i].Open > topHosts[j].Open
	})
	if len(topHosts) > 8 {
		topHosts = topHosts[:8]
	}

	topFindings := make([]topFinding, 0, len(byTitle))
	for _, a := range byTitle {
		a.item.Hosts = len(a.hosts)
		topFindings = append(topFindings, a.item)
	}
	sort.Slice(topFindings, func(i, j int) bool {
		if topFindings[i].KEV != topFindings[j].KEV {
			return topFindings[i].KEV
		}
		if topFindings[i].Hosts != topFindings[j].Hosts {
			return topFindings[i].Hosts > topFindings[j].Hosts
		}
		return topFindings[i].MaxRisk > topFindings[j].MaxRisk
	})
	if len(topFindings) > 8 {
		topFindings = topFindings[:8]
	}

	recentScans := scans
	if len(recentScans) > 5 {
		recentScans = recentScans[:5]
	}

	rawOpen := make([]types.Finding, 0, len(open))
	for _, f := range open {
		rawOpen = append(rawOpen, f.Finding)
	}
	atkSummary := attack.Summarize(rawOpen)

	writeJSON(w, map[string]any{
		"counts":       counts,
		"top_hosts":    topHosts,
		"top_findings": topFindings,
		"recent_scans": recentScans,
		"snapshots":    s.Store.Snapshots(),
		"attack":       atkSummary,
	})
}
