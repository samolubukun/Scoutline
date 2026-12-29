package app

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"scoutline/internal/storage"
	"scoutline/internal/types"
)

type diffPort struct {
	IP       string `json:"ip"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
}

type driftAnomaly struct {
	Severity string `json:"severity"` // "critical" | "high" | "warning" | "info"
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type assessmentDiff struct {
	CurrentID         string          `json:"current_id"`
	CurrentAt         time.Time       `json:"current_at"`
	BaselineID        string          `json:"baseline_id,omitempty"`
	BaselineAt        time.Time       `json:"baseline_at,omitzero"`
	NewAssets         []string        `json:"new_assets"`
	RemovedAssets     []string        `json:"removed_assets"`
	NewPorts          []diffPort      `json:"new_ports"`
	RemovedPorts      []diffPort      `json:"removed_ports"`
	NewExposures      []types.Finding `json:"new_exposures"`
	ResolvedExposures []types.Finding `json:"resolved_exposures"`
	Anomalies         []driftAnomaly  `json:"anomalies"`
	HasDrift          bool            `json:"has_drift"`
}

func portKey(s types.Service) string {
	proto := s.Protocol
	if proto == "" {
		proto = "tcp"
	}
	return fmt.Sprintf("%s:%d/%s", s.IP, s.Port, proto)
}

func exposureKey(f types.Finding) string {
	host := f.IP
	if host == "" {
		host = f.Host
	}
	if f.CVE != "" {
		return fmt.Sprintf("%s:%d:%s", host, f.Port, f.CVE)
	}
	return fmt.Sprintf("%s:%d:%s", host, f.Port, f.Title)
}

// computeAssessmentDiff compares two ScanResults and returns added/removed assets, ports, and exposures.
func computeAssessmentDiff(currScan storage.Scan, curr *types.ScanResult, baseScan *storage.Scan, base *types.ScanResult) assessmentDiff {
	d := assessmentDiff{
		CurrentID:         currScan.ID,
		CurrentAt:         currScan.Finished,
		NewAssets:         []string{},
		RemovedAssets:     []string{},
		NewPorts:          []diffPort{},
		RemovedPorts:      []diffPort{},
		NewExposures:      []types.Finding{},
		ResolvedExposures: []types.Finding{},
		Anomalies:         []driftAnomaly{},
	}
	if baseScan != nil {
		d.BaselineID = baseScan.ID
		d.BaselineAt = baseScan.Finished
	}
	if curr == nil {
		return d
	}

	currAssets := map[string]bool{}
	currPorts := map[string]diffPort{}
	for _, s := range curr.Services {
		currAssets[s.IP] = true
		proto := s.Protocol
		if proto == "" {
			proto = "tcp"
		}
		currPorts[portKey(s)] = diffPort{
			IP: s.IP, Host: s.Host, Port: s.Port, Protocol: proto,
			Product: s.Product, Version: s.Version,
		}
	}
	currExps := map[string]types.Finding{}
	for _, f := range curr.Findings {
		currExps[exposureKey(f)] = f
	}

	baseAssets := map[string]bool{}
	basePorts := map[string]diffPort{}
	baseExps := map[string]types.Finding{}
	if base != nil {
		for _, s := range base.Services {
			baseAssets[s.IP] = true
			proto := s.Protocol
			if proto == "" {
				proto = "tcp"
			}
			basePorts[portKey(s)] = diffPort{
				IP: s.IP, Host: s.Host, Port: s.Port, Protocol: proto,
				Product: s.Product, Version: s.Version,
			}
		}
		for _, f := range base.Findings {
			baseExps[exposureKey(f)] = f
		}
	}

	for ip := range currAssets {
		if !baseAssets[ip] {
			d.NewAssets = append(d.NewAssets, ip)
		}
	}
	for ip := range baseAssets {
		if !currAssets[ip] {
			d.RemovedAssets = append(d.RemovedAssets, ip)
		}
	}
	sort.Strings(d.NewAssets)
	sort.Strings(d.RemovedAssets)

	for k, p := range currPorts {
		if _, ok := basePorts[k]; !ok {
			d.NewPorts = append(d.NewPorts, p)
		}
	}
	for k, p := range basePorts {
		if _, ok := currPorts[k]; !ok {
			d.RemovedPorts = append(d.RemovedPorts, p)
		}
	}
	sort.Slice(d.NewPorts, func(i, j int) bool {
		if d.NewPorts[i].IP != d.NewPorts[j].IP {
			return d.NewPorts[i].IP < d.NewPorts[j].IP
		}
		return d.NewPorts[i].Port < d.NewPorts[j].Port
	})
	sort.Slice(d.RemovedPorts, func(i, j int) bool {
		if d.RemovedPorts[i].IP != d.RemovedPorts[j].IP {
			return d.RemovedPorts[i].IP < d.RemovedPorts[j].IP
		}
		return d.RemovedPorts[i].Port < d.RemovedPorts[j].Port
	})

	for k, f := range currExps {
		if _, ok := baseExps[k]; !ok {
			d.NewExposures = append(d.NewExposures, f)
		}
	}
	for k, f := range baseExps {
		if _, ok := currExps[k]; !ok {
			d.ResolvedExposures = append(d.ResolvedExposures, f)
		}
	}
	sort.Slice(d.NewExposures, func(i, j int) bool { return d.NewExposures[i].RiskScore > d.NewExposures[j].RiskScore })
	sort.Slice(d.ResolvedExposures, func(i, j int) bool { return d.ResolvedExposures[i].RiskScore > d.ResolvedExposures[j].RiskScore })

	d.HasDrift = len(d.NewAssets) > 0 || len(d.RemovedAssets) > 0 ||
		len(d.NewPorts) > 0 || len(d.RemovedPorts) > 0 ||
		len(d.NewExposures) > 0 || len(d.ResolvedExposures) > 0

	// Lightweight baseline anomaly hints
	if base != nil {
		sensitivePorts := map[int]string{
			21: "FTP", 23: "Telnet", 1433: "SQL Server", 2375: "Docker Engine API",
			2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC",
			6000: "X11", 6379: "Redis", 6443: "Kubernetes API", 8500: "Consul",
			9200: "Elasticsearch", 27017: "MongoDB",
		}
		for _, p := range d.NewPorts {
			if label, ok := sensitivePorts[p.Port]; ok {
				host := p.Host
				if host == "" {
					host = p.IP
				}
				d.Anomalies = append(d.Anomalies, driftAnomaly{
					Severity: "high",
					Kind:     "sensitive_port",
					Title:    fmt.Sprintf("Newly exposed %s service (port %d)", label, p.Port),
					Detail:   fmt.Sprintf("%s started listening on %d/%s since baseline %s.", host, p.Port, p.Protocol, d.BaselineID),
				})
			}
		}
		newKEV := 0
		for _, f := range d.NewExposures {
			if f.KEV {
				newKEV++
			}
		}
		if newKEV > 0 {
			d.Anomalies = append(d.Anomalies, driftAnomaly{
				Severity: "critical",
				Kind:     "new_kev",
				Title:    fmt.Sprintf("%d new CISA KEV exposure(s) introduced", newKEV),
				Detail:   "Actively exploited vulnerability appeared since the previous assessment.",
			})
		}
		persistentKEV := 0
		for k, f := range currExps {
			if _, existed := baseExps[k]; existed && f.KEV {
				persistentKEV++
			}
		}
		if persistentKEV > 0 {
			d.Anomalies = append(d.Anomalies, driftAnomaly{
				Severity: "warning",
				Kind:     "persistent_kev",
				Title:    fmt.Sprintf("%d CISA KEV exposure(s) remain unresolved", persistentKEV),
				Detail:   "Known exploited issues carried over from the baseline assessment.",
			})
		}
		var currCH, baseCH int
		for _, f := range curr.Findings {
			if f.Severity == types.SevCritical || f.Severity == types.SevHigh {
				currCH++
			}
		}
		for _, f := range base.Findings {
			if f.Severity == types.SevCritical || f.Severity == types.SevHigh {
				baseCH++
			}
		}
		if delta := currCH - baseCH; delta >= 2 {
			d.Anomalies = append(d.Anomalies, driftAnomaly{
				Severity: "high",
				Kind:     "severity_spike",
				Title:    fmt.Sprintf("Critical/High exposure spike (+%d)", delta),
				Detail:   fmt.Sprintf("Combined critical and high exposures increased from %d to %d.", baseCH, currCH),
			})
		}
	}
	return d
}

func (s *Server) assessmentDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	currScan, ok := s.Store.Scan(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "assessment not found")
		return
	}
	currRes, err := s.Store.Result(id)
	if err != nil || currRes == nil {
		writeErr(w, http.StatusNotFound, "assessment results are not available")
		return
	}

	against := r.URL.Query().Get("against")
	var baseScan *storage.Scan
	var baseRes *types.ScanResult
	if against != "" {
		sc, found := s.Store.Scan(against)
		if !found {
			writeErr(w, http.StatusNotFound, "baseline assessment not found")
			return
		}
		if res, err := s.Store.Result(against); err == nil && res != nil {
			baseScan = &sc
			baseRes = res
		}
	} else {
		// Pick the most recent earlier completed assessment.
		for _, sc := range s.Store.Scans() {
			if sc.ID == id || sc.Status != storage.ScanDone {
				continue
			}
			if !currScan.Created.IsZero() && !sc.Created.IsZero() && sc.Created.After(currScan.Created) {
				continue
			}
			if res, err := s.Store.Result(sc.ID); err == nil && res != nil {
				cp := sc
				baseScan = &cp
				baseRes = res
				break
			}
		}
	}

	writeJSON(w, computeAssessmentDiff(currScan, currRes, baseScan, baseRes))
}
