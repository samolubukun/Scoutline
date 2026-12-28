package app

import (
	"net/http"

	"scoutline/internal/engine/audits"
	"scoutline/internal/engine/signatures"
)

type catalogCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Active bool   `json:"active"`
	CVE    string `json:"cve,omitempty"`
}

type catalogSignature struct {
	Product    string  `json:"product"`
	Part       string  `json:"part"`
	Vendor     string  `json:"vendor"`
	CPEProduct string  `json:"cpe_product"`
	In         string  `json:"in"`
	Confidence float64 `json:"confidence"`
	Component  bool    `json:"component,omitempty"`
	OS         string  `json:"os,omitempty"`
	Ports      []int   `json:"ports,omitempty"`
	HasProbe   bool    `json:"has_probe,omitempty"`
}

func (s *Server) catalogChecks(w http.ResponseWriter, r *http.Request) {
	all := audits.All()
	out := make([]catalogCheck, 0, len(all))
	for _, c := range all {
		out = append(out, catalogCheck{ID: c.ID, Title: c.Title, Active: c.Active, CVE: c.CVE})
	}
	writeJSON(w, out)
}

func (s *Server) catalogSignatures(w http.ResponseWriter, r *http.Request) {
	all := signatures.Rules()
	out := make([]catalogSignature, 0, len(all))
	for _, rule := range all {
		out = append(out, catalogSignature{
			Product:    rule.Product,
			Part:       rule.Part,
			Vendor:     rule.Vendor,
			CPEProduct: rule.CPEProduct,
			In:         rule.In,
			Confidence: rule.Confidence,
			Component:  rule.Component,
			OS:         rule.OS,
			Ports:      rule.Ports,
			HasProbe:   rule.Probe != nil,
		})
	}
	rs := signatures.Recog()
	writeJSON(w, map[string]any{
		"rules":         out,
		"recog_used":    rs.Used,
		"recog_skipped": rs.Skipped,
	})
}
