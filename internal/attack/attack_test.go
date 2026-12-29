package attack

import (
	"testing"

	"scoutline/internal/types"
)

func hasTech(techs []Technique, id string) bool {
	for _, tc := range techs {
		if tc.ID == id {
			return true
		}
	}
	return false
}

func TestMapFindingCoreCategories(t *testing.T) {
	cases := []struct {
		name string
		f    types.Finding
		want string
	}{
		{"docker api", types.Finding{ID: "10.0.0.1:2375:scoutline-docker-api", Port: 2375, Title: "Docker Engine API without TLS", Severity: types.SevCritical}, "T1610"},
		{"git exposure", types.Finding{ID: "10.0.0.2:443:scoutline-git-head", Port: 443, Title: "Exposed Git repository (/.git/HEAD)", Severity: types.SevHigh}, "T1552.001"},
		{"backup sql", types.Finding{ID: "10.0.0.2:8080:scoutline-backup-sql", Port: 8080, Title: "SQL backup archive exposed (/backup.sql)", Severity: types.SevHigh}, "T1552.001"},
		{"telnet cleartext", types.Finding{ID: "10.0.0.3:23:scoutline-telnet", Port: 23, Title: "Telnet service exposed", Severity: types.SevCritical}, "T1040"},
		{"smb signing", types.Finding{ID: "10.0.0.4:445:scoutline-smb-signing", Port: 445, Title: "SMB message signing not required", Severity: types.SevHigh}, "T1021.002"},
		{"rdp weak tls", types.Finding{ID: "10.0.0.4:3389:scoutline-tls-old", Port: 3389, Title: "RDP accepts TLS 1.0", Severity: types.SevMedium}, "T1021.001"},
		{"nginx kev", types.Finding{ID: "10.0.0.5:443:CVE-2023-44487", Port: 443, CVE: "CVE-2023-44487", KEV: true, Product: "nginx", Title: "CVE-2023-44487 in nginx 1.24.0 (HTTP/2 Rapid Reset)", Severity: types.SevHigh}, "T1190"},
		{"pkg audit", types.Finding{ID: "10.0.0.5:22:CVE-2023-40303", Port: 22, CVE: "CVE-2023-40303", Confidence: types.ConfidencePackage, Title: "CVE-2023-40303 in inetutils", Severity: types.SevHigh}, "T1068"},
		{"dns dmarc", types.Finding{ID: "example.internal:0:scoutline-dns-dmarc", Title: "Missing DMARC policy", Severity: types.SevInfo}, "T1584.001"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MapFinding(tc.f)
			if !hasTech(got, tc.want) {
				t.Fatalf("MapFinding(%q) = %+v, want technique %s", tc.f.Title, got, tc.want)
			}
		})
	}
}

func TestSummarizeCountsAndOrdering(t *testing.T) {
	findings := []types.Finding{
		{ID: "a:443:CVE-2023-44487", Host: "edge-1", Port: 443, CVE: "CVE-2023-44487", KEV: true, RiskScore: 93, Severity: types.SevHigh, Title: "CVE-2023-44487 in nginx"},
		{ID: "b:443:CVE-2023-44487", Host: "api-1", Port: 443, CVE: "CVE-2023-44487", KEV: true, RiskScore: 93, Severity: types.SevHigh, Title: "CVE-2023-44487 in nginx"},
		{ID: "c:2375:scoutline-docker-api", Host: "db-1", Port: 2375, RiskScore: 97, Severity: types.SevCritical, Title: "Docker Engine API without TLS"},
	}
	s := Summarize(findings)
	if s.TotalMapped != 3 {
		t.Fatalf("TotalMapped = %d, want 3", s.TotalMapped)
	}
	if len(s.Tactics) == 0 || len(s.Techniques) == 0 {
		t.Fatalf("expected non-empty tactics and techniques: %+v", s)
	}
	if s.Techniques[0].MaxRisk != 97 {
		t.Fatalf("top technique risk = %.1f, want 97", s.Techniques[0].MaxRisk)
	}
	found := false
	for _, ts := range s.Techniques {
		if ts.ID == "T1190" && ts.Assets == 2 && ts.KEV {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected T1190 across 2 assets with KEV=true: %+v", s.Techniques)
	}
}
