package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"scoutline/internal/attack"
	"scoutline/internal/storage"
	"scoutline/internal/types"
)

// detUUID formats a deterministic RFC 4122-shaped UUID derived from key so
// repeated STIX exports produce stable object identifiers across SIEM imports.
func detUUID(key string) string {
	sum := sha256.Sum256([]byte("scoutline:" + key))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // version 5 marker
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func stixID(objType, key string) string {
	return objType + "--" + detUUID(objType+":"+key)
}

// buildSTIXBundle emits a STIX 2.1 JSON bundle containing Scoutline's identity,
// discovered infrastructure, vulnerabilities, mapped MITRE ATT&CK attack
// patterns, executive narrative note, and connecting relationships.
func buildSTIXBundle(title string, list []storage.Tracked) ([]byte, error) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	identityID := stixID("identity", "scoutline-scanner")

	objs := []map[string]any{
		{
			"type":           "identity",
			"spec_version":   "2.1",
			"id":             identityID,
			"created":        now,
			"modified":       now,
			"name":           "Scoutline",
			"identity_class": "system",
			"description":    "Single-binary vulnerability scanner and exposure manager.",
		},
	}

	infraIDs := map[string]string{}
	vulnIDs := map[string]string{}
	atkIDs := map[string]string{}
	rels := map[string]bool{}

	addRel := func(src, relType, dst string) {
		rk := src + "|" + relType + "|" + dst
		if rels[rk] {
			return
		}
		rels[rk] = true
		objs = append(objs, map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                stixID("relationship", rk),
			"created":           now,
			"modified":          now,
			"created_by_ref":    identityID,
			"relationship_type": relType,
			"source_ref":        src,
			"target_ref":        dst,
		})
	}

	narrative := buildNarrative(title, list)
	noteRefs := make([]string, 0, len(list))

	for _, f := range list {
		host := f.Host
		if host == "" {
			host = f.IP
		}
		if host == "" {
			host = "unknown-asset"
		}
		infID, ok := infraIDs[host]
		if !ok {
			infID = stixID("infrastructure", host)
			infraIDs[host] = infID
			desc := "Discovered asset"
			if f.IP != "" && f.IP != host {
				desc = fmt.Sprintf("Discovered asset (%s)", f.IP)
			}
			objs = append(objs, map[string]any{
				"type":                 "infrastructure",
				"spec_version":         "2.1",
				"id":                   infID,
				"created":              now,
				"modified":             now,
				"created_by_ref":       identityID,
				"name":                 host,
				"description":          desc,
				"infrastructure_types": []string{"unknown"},
			})
		}

		vKey := f.CVE
		if vKey == "" {
			vKey = f.Title
		}
		vID, ok := vulnIDs[vKey]
		if !ok {
			vID = stixID("vulnerability", vKey)
			vulnIDs[vKey] = vID
			extRefs := []map[string]any{}
			if f.CVE != "" {
				extRefs = append(extRefs, map[string]any{
					"source_name": "cve",
					"external_id": f.CVE,
					"url":         "https://nvd.nist.gov/vuln/detail/" + f.CVE,
				})
			}
			if f.KEV {
				extRefs = append(extRefs, map[string]any{
					"source_name": "cisa-kev",
					"description": "Listed in CISA Known Exploited Vulnerabilities catalog",
				})
			}
			labels := []string{string(f.Severity), "confidence:" + f.Confidence}
			if f.KEV {
				labels = append(labels, "cisa-kev")
			}
			desc := strings.TrimSpace(f.Title)
			if f.Remediation != "" {
				desc += "\n\nRemediation: " + f.Remediation
			}
			vObj := map[string]any{
				"type":           "vulnerability",
				"spec_version":   "2.1",
				"id":             vID,
				"created":        now,
				"modified":       now,
				"created_by_ref": identityID,
				"name":           vKey,
				"description":    desc,
				"labels":         labels,
			}
			if len(extRefs) > 0 {
				vObj["external_references"] = extRefs
			}
			objs = append(objs, vObj)
			noteRefs = append(noteRefs, vID)
		}

		addRel(infID, "has", vID)

		for _, tc := range attack.MapFinding(f.Finding) {
			aID, ok := atkIDs[tc.ID]
			if !ok {
				aID = stixID("attack-pattern", tc.ID)
				atkIDs[tc.ID] = aID
				tacticSlug := strings.ToLower(strings.ReplaceAll(tc.Tactic, " ", "-"))
				objs = append(objs, map[string]any{
					"type":           "attack-pattern",
					"spec_version":   "2.1",
					"id":             aID,
					"created":        now,
					"modified":       now,
					"created_by_ref": identityID,
					"name":           tc.Name,
					"kill_chain_phases": []map[string]string{
						{"kill_chain_name": "mitre-attack", "phase_name": tacticSlug},
					},
					"external_references": []map[string]string{
						{"source_name": "mitre-attack", "external_id": tc.ID, "url": tc.URL},
					},
				})
			}
			addRel(aID, "exploits", vID)
		}
	}

	if len(noteRefs) > 0 {
		objs = append(objs, map[string]any{
			"type":           "note",
			"spec_version":   "2.1",
			"id":             stixID("note", title+now),
			"created":        now,
			"modified":       now,
			"created_by_ref": identityID,
			"abstract":       title + " Executive Summary",
			"content":        strings.Join(narrative, "\n\n"),
			"object_refs":    noteRefs,
		})
	}

	bundle := map[string]any{
		"type":    "bundle",
		"id":      stixID("bundle", title+now),
		"objects": objs,
	}
	return json.MarshalIndent(bundle, "", "  ")
}

// buildNavigatorLayer emits a MITRE ATT&CK Navigator v4.5 Enterprise layer
// JSON weighted by peak Scoutline risk score (0-100).
func buildNavigatorLayer(title string, list []storage.Tracked) ([]byte, error) {
	raw := make([]types.Finding, 0, len(list))
	for _, f := range list {
		raw = append(raw, f.Finding)
	}
	summary := attack.Summarize(raw)
	techniques := make([]map[string]any, 0, len(summary.Techniques))
	for _, ts := range summary.Techniques {
		score := int(ts.MaxRisk + 0.5)
		if score > 100 {
			score = 100
		}
		techniques = append(techniques, map[string]any{
			"techniqueID": ts.ID,
			"tactic":      strings.ToLower(strings.ReplaceAll(ts.Tactic, " ", "-")),
			"score":       score,
			"enabled":     true,
			"comment":     attack.NavigatorComment(ts),
			"metadata": []map[string]string{
				{"name": "exposures", "value": fmt.Sprintf("%d", ts.Count)},
				{"name": "assets", "value": fmt.Sprintf("%d", ts.Assets)},
			},
		})
	}
	sort.Slice(techniques, func(i, j int) bool {
		return techniques[i]["techniqueID"].(string) < techniques[j]["techniqueID"].(string)
	})

	layer := map[string]any{
		"name":   title,
		"domain": "enterprise-attack",
		"versions": map[string]string{
			"attack":    "15",
			"navigator": "4.5",
			"layer":     "4.5",
		},
		"description": fmt.Sprintf("Scoutline ATT&CK exposure heatmap (%d mapped exposures across %d techniques).", summary.TotalMapped, len(summary.Techniques)),
		"gradient": map[string]any{
			"colors":   []string{"#F3D5DE", "#C94068", "#6E142E"},
			"minValue": 0,
			"maxValue": 100,
		},
		"legendItems": []map[string]string{
			{"label": "Low / Info (0-39)", "color": "#F3D5DE"},
			{"label": "Medium / High (40-79)", "color": "#C94068"},
			{"label": "Critical / KEV (80-100)", "color": "#6E142E"},
		},
		"techniques": techniques,
	}
	return json.MarshalIndent(layer, "", "  ")
}
