package app

import (
	"net/http"
	"sort"
	"time"

	"scoutline/internal/storage"
	"scoutline/internal/types"
)

type hostScanEntry struct {
	ScanID    string    `json:"scan_id"`
	At        time.Time `json:"at"`
	Status    string    `json:"status"`
	OpenPorts int       `json:"open_ports"`
	Findings  int       `json:"findings"`
}

func (s *Server) hostDetail(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	svcs, _ := s.Store.Hosts()
	var hostSvcs []modelServiceAlias
	hostName := ""
	for _, sv := range svcs {
		if sv.IP == ip || sv.Host == ip {
			hostSvcs = append(hostSvcs, sv)
			if hostName == "" && sv.Host != "" && sv.Host != sv.IP {
				hostName = sv.Host
			}
		}
	}

	allFindings := s.Store.Findings("")
	var hostFindings []storage.Tracked
	openCount, kevCount := 0, 0
	maxRisk := 0.0
	for _, f := range allFindings {
		if f.IP == ip || f.Host == ip {
			hostFindings = append(hostFindings, f)
			if f.State == storage.StateOpen {
				openCount++
				if f.KEV {
					kevCount++
				}
				if f.RiskScore > maxRisk {
					maxRisk = f.RiskScore
				}
			}
			if hostName == "" && f.Host != "" && f.Host != f.IP {
				hostName = f.Host
			}
		}
	}

	if len(hostSvcs) == 0 && len(hostFindings) == 0 {
		writeErr(w, http.StatusNotFound, "host not found")
		return
	}

	sort.Slice(hostSvcs, func(i, j int) bool { return hostSvcs[i].Port < hostSvcs[j].Port })

	// Walk recent finished scans for host history & latest authenticated inventory.
	var history []hostScanEntry
	var inventory *types.Inventory
	for _, sc := range s.Store.Scans() {
		if sc.Status != storage.ScanDone {
			continue
		}
		res, err := s.Store.Result(sc.ID)
		if err != nil || res == nil {
			continue
		}
		ports, fcount := 0, 0
		for _, sv := range res.Services {
			if sv.IP == ip || sv.Host == ip {
				ports++
			}
		}
		for _, f := range res.Findings {
			if f.IP == ip || f.Host == ip {
				fcount++
			}
		}
		if inventory == nil {
			for _, inv := range res.Inventories {
				if inv != nil && (inv.IP == ip || inv.Host == ip) {
					inventory = inv
					break
				}
			}
		}
		if ports > 0 || fcount > 0 {
			history = append(history, hostScanEntry{
				ScanID:    sc.ID,
				At:        sc.Finished,
				Status:    sc.Status,
				OpenPorts: ports,
				Findings:  fcount,
			})
		}
		if len(history) >= 25 {
			break
		}
	}

	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range hostFindings {
		if f.State == storage.StateOpen {
			sevCounts[string(f.Severity)]++
		}
	}

	writeJSON(w, map[string]any{
		"ip":              ip,
		"host":            hostName,
		"services":        hostSvcs,
		"findings":        hostFindings,
		"open_findings":   openCount,
		"kev":             kevCount,
		"max_risk":        maxRisk,
		"severity_counts": sevCounts,
		"tags":            s.Store.HostTags(ip),
		"history":         history,
		"inventory":       inventory,
	})
}

func (s *Server) setHostTags(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	var in struct {
		Tags []string `json:"tags"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	saved, err := s.Store.SetHostTags(ip, in.Tags)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ip": ip, "tags": saved})
}

type modelServiceAlias = types.Service
