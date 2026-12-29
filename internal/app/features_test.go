package app

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"scoutline/internal/storage"
	"scoutline/internal/types"
)

func TestAPIKeysLifecycleAndAuth(t *testing.T) {
	dir := t.TempDir()
	ks, err := OpenAPIKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	meta, secret, err := ks.Create("CI Bot", RoleOperator, AdminUser)
	if err != nil || !strings.HasPrefix(secret, apiKeyPrefix) {
		t.Fatalf("create: %v %q", err, secret)
	}
	if user, role, ok := ks.Verify(secret); !ok || role != RoleOperator || user != "key:CI Bot" {
		t.Fatalf("verify: %q %q %v", user, role, ok)
	}
	if err := ks.Revoke(meta.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := ks.Verify(secret); ok {
		t.Fatal("revoked key still verified")
	}
}

func TestRBACMigrationAndPermissions(t *testing.T) {
	dir := t.TempDir()
	auth, initial, err := LoadAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Migrate legacy account.json transparently on first user list.
	users := auth.ListUsers()
	if len(users) != 1 || users[0].User != AdminUser || users[0].Role != RoleAdmin {
		t.Fatalf("unexpected migrated users: %+v", users)
	}
	if _, err := auth.CreateUser("alice", "very strong password", RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SignIn("alice", "very strong password", "127.0.0.1"); err != nil {
		t.Fatalf("alice login failed: %v", err)
	}
	if auth.RoleOf("alice") != RoleViewer {
		t.Fatalf("got role %s", auth.RoleOf("alice"))
	}
	if err := auth.DeleteUser(AdminUser); err == nil {
		t.Fatal("deleted last admin")
	}
	if _, err := auth.UpdateUser("alice", RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SignIn(AdminUser, initial, "127.0.0.1"); err != nil {
		t.Fatalf("admin login broke after migration: %v", err)
	}
}

func TestLogBufferAndMetrics(t *testing.T) {
	buf := NewLogBuffer(nil)
	log := slog.New(buf)
	log.Info("scan started", "scan", "s1")
	log.Warn("timeout hit", "host", "10.0.0.5")

	all := buf.Query("", "", 10)
	if len(all) != 2 || all[0].Message != "timeout hit" {
		t.Fatalf("logs: %+v", all)
	}
	onlyWarn := buf.Query("warn", "10.0.0.5", 10)
	if len(onlyWarn) != 1 {
		t.Fatalf("filtered logs: %+v", onlyWarn)
	}
}

func TestCustomRulesValidateAndBundle(t *testing.T) {
	dir := t.TempDir()
	mgr, err := OpenCustomRules(dir)
	if err != nil {
		t.Fatal(err)
	}
	v0 := mgr.Version()
	sample := `- id: custom-test-banner
  title: Test custom check
  severity: low
  when: {http: true}
  match: {body: 'custom-marker'}
  evidence: marker found
  remediation: Remove marker.
`
	if _, err := mgr.Save("checks", "../evil.yaml", sample); err == nil {
		t.Fatal("path traversal allowed")
	}
	count, err := mgr.Save("checks", "custom-test.yaml", sample)
	if err != nil || count != 1 {
		t.Fatalf("save: %d %v", count, err)
	}
	if mgr.Version() == v0 {
		t.Fatal("bundle version did not update")
	}
	if err := mgr.Delete("checks", "custom-test.yaml"); err != nil {
		t.Fatal(err)
	}
}

func TestCSVFormulaNeutralizationAndReports(t *testing.T) {
	if csvSafe("=cmd|'/C calc'!A0") != "'=cmd|'/C calc'!A0" {
		t.Fatal("formula not neutralized")
	}
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res := &types.ScanResult{
		StartedAt:  now,
		FinishedAt: now,
		Services:   []types.Service{{IP: "192.0.2.10", Host: "192.0.2.10", Port: 80}},
		Findings:   []types.Finding{{ID: "f1", Host: "192.0.2.10", IP: "192.0.2.10", Port: 80, Title: "=EVIL()", Severity: types.SevHigh, RiskScore: 60}},
	}
	if err := st.SaveResult("scan1", res, func(types.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSnapshot("scan1"); err != nil {
		t.Fatal(err)
	}
	if snaps := st.Snapshots(); len(snaps) != 1 || snaps[0].High != 1 {
		t.Fatalf("snapshots: %+v", snaps)
	}

	s := &Server{Store: st}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/exports/exposures?format=csv", nil)
	s.exportFindings(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "'=EVIL()") {
		t.Fatalf("csv report: %d %s", rec.Code, rec.Body.String())
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/exports/exposures?format=html", nil)
	s.exportFindings(rec2, req2)
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), "Scoutline Exposure Report") {
		t.Fatalf("html report: %d", rec2.Code)
	}
}

func TestHostTagsAndDetailHandler(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res := &types.ScanResult{
		StartedAt:  now,
		FinishedAt: now,
		Services:   []types.Service{{IP: "10.0.0.10", Host: "web-01", Port: 443, Protocol: "tcp"}},
		Findings: []types.Finding{
			{ID: "f-crit", Host: "web-01", IP: "10.0.0.10", Port: 443, Title: "Crit Issue", Severity: types.SevCritical, RiskScore: 95},
			{ID: "f-low", Host: "web-01", IP: "10.0.0.10", Port: 443, Title: "Low Issue", Severity: types.SevLow, RiskScore: 15},
		},
	}
	if err := st.SaveResult("s1", res, func(types.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}

	// Set tags via handler.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/assets/10.0.0.10/tags", strings.NewReader(`{"tags":[" prod ","dmz","prod",""]}`))
	req.SetPathValue("ip", "10.0.0.10")
	s.setHostTags(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("setHostTags: %d %s", rec.Code, rec.Body.String())
	}
	var tagResp struct {
		IP   string   `json:"ip"`
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tagResp); err != nil {
		t.Fatal(err)
	}
	if len(tagResp.Tags) != 2 || tagResp.Tags[0] != "prod" || tagResp.Tags[1] != "dmz" {
		t.Fatalf("unexpected tags: %+v", tagResp.Tags)
	}

	// Verify hostDetail includes tags and severity_counts.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/assets/10.0.0.10", nil)
	req2.SetPathValue("ip", "10.0.0.10")
	s.hostDetail(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("hostDetail: %d %s", rec2.Code, rec2.Body.String())
	}
	var detail struct {
		Tags           []string       `json:"tags"`
		SeverityCounts map[string]int `json:"severity_counts"`
		OpenFindings   int            `json:"open_findings"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.OpenFindings != 2 || detail.SeverityCounts["critical"] != 1 || detail.SeverityCounts["low"] != 1 || len(detail.Tags) != 2 {
		t.Fatalf("unexpected detail: %+v", detail)
	}
}

func TestBulkSetFindingHandler(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res := &types.ScanResult{
		StartedAt:  now,
		FinishedAt: now,
		Findings: []types.Finding{
			{ID: "b1", Host: "10.0.0.1", IP: "10.0.0.1", Port: 22, Title: "Issue 1", Severity: types.SevHigh, RiskScore: 60},
			{ID: "b2", Host: "10.0.0.2", IP: "10.0.0.2", Port: 22, Title: "Issue 2", Severity: types.SevMedium, RiskScore: 40},
		},
	}
	if err := st.SaveResult("s1", res, func(types.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}

	// Reject empty selection.
	rec := httptest.NewRecorder()
	s.bulkSetFinding(rec, httptest.NewRequest(http.MethodPost, "/api/v1/exposures/bulk-state", strings.NewReader(`{"ids":[],"state":"accepted"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty ids: got %d", rec.Code)
	}

	// Reject invalid state.
	rec = httptest.NewRecorder()
	s.bulkSetFinding(rec, httptest.NewRequest(http.MethodPost, "/api/v1/exposures/bulk-state", strings.NewReader(`{"ids":["b1"],"state":"bogus"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid state: got %d", rec.Code)
	}

	// Update two existing IDs + one unknown ID -> reports 2 updated.
	rec = httptest.NewRecorder()
	s.bulkSetFinding(rec, httptest.NewRequest(http.MethodPost, "/api/v1/exposures/bulk-state", strings.NewReader(`{"ids":["b1","b2","missing"],"state":"accepted","note":"planned"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk update: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Updated int `json:"updated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Updated != 2 {
		t.Fatalf("expected 2 updated, got %d", out.Updated)
	}
	if got := st.Findings(storage.StateOpen); len(got) != 0 {
		t.Fatalf("expected 0 open findings, got %d", len(got))
	}
	if got := st.Findings(storage.StateAccepted); len(got) != 2 {
		t.Fatalf("expected 2 accepted findings, got %d", len(got))
	}
}

func TestExportHostHandler(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res := &types.ScanResult{
		StartedAt:  now,
		FinishedAt: now,
		Findings: []types.Finding{
			{ID: "h1", Host: "app-01", IP: "10.0.1.5", Port: 443, Title: "Target Host Issue", Severity: types.SevHigh, RiskScore: 70},
			{ID: "h2", Host: "db-01", IP: "10.0.1.9", Port: 5432, Title: "Other Host Issue", Severity: types.SevCritical, RiskScore: 90},
		},
	}
	if err := st.SaveResult("s1", res, func(types.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}

	for _, tc := range []struct {
		format string
		ctype  string
	}{
		{"csv", "text/csv"},
		{"md", "text/markdown"},
		{"html", "text/html"},
		{"txt", "text/plain"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/exports/assets/10.0.1.5?format="+tc.format, nil)
		req.SetPathValue("ip", "10.0.1.5")
		s.exportHost(rec, req)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), tc.ctype) {
			t.Fatalf("%s export: %d %s", tc.format, rec.Code, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(body, "Target Host Issue") || strings.Contains(body, "Other Host Issue") {
			t.Fatalf("%s export leaked or missed host rows: %s", tc.format, body)
		}
	}

	// Unsupported format rejected.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/exports/assets/10.0.1.5?format=xml", nil)
	req.SetPathValue("ip", "10.0.1.5")
	s.exportHost(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad format: got %d", rec.Code)
	}
}

func TestAssessmentDiff(t *testing.T) {
	base := &types.ScanResult{
		Services: []types.Service{
			{IP: "10.0.0.1", Host: "a", Port: 22, Protocol: "tcp"},
			{IP: "10.0.0.2", Host: "b", Port: 80, Protocol: "tcp"},
		},
		Findings: []types.Finding{
			{ID: "f1", IP: "10.0.0.1", Port: 22, Title: "Old SSH", Severity: types.SevMedium, RiskScore: 40},
		},
	}
	curr := &types.ScanResult{
		Services: []types.Service{
			{IP: "10.0.0.1", Host: "a", Port: 22, Protocol: "tcp"},
			{IP: "10.0.0.1", Host: "a", Port: 443, Protocol: "tcp"},
			{IP: "10.0.0.3", Host: "c", Port: 8080, Protocol: "tcp"},
		},
		Findings: []types.Finding{
			{ID: "f2", IP: "10.0.0.3", Port: 8080, CVE: "CVE-2024-0001", Title: "New Issue", Severity: types.SevHigh, RiskScore: 80},
		},
	}
	diff := computeAssessmentDiff(
		storage.Scan{ID: "s2"}, curr,
		&storage.Scan{ID: "s1"}, base,
	)
	if !diff.HasDrift || len(diff.NewAssets) != 1 || diff.NewAssets[0] != "10.0.0.3" {
		t.Fatalf("new assets: %+v", diff)
	}
	if len(diff.RemovedAssets) != 1 || diff.RemovedAssets[0] != "10.0.0.2" {
		t.Fatalf("removed assets: %+v", diff)
	}
	if len(diff.NewPorts) != 2 || len(diff.NewExposures) != 1 || len(diff.ResolvedExposures) != 1 {
		t.Fatalf("ports/exposures diff: %+v", diff)
	}
}

func TestWebhookLifecycle(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}

	// Reject bad URL scheme.
	rec := httptest.NewRecorder()
	s.saveWebhook(rec, httptest.NewRequest(http.MethodPost, "/api/v1/access/webhooks", strings.NewReader(`{"name":"bad","url":"ftp://example.com"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad url: got %d", rec.Code)
	}

	// Create webhook and ensure secret is never exposed.
	rec = httptest.NewRecorder()
	s.saveWebhook(rec, httptest.NewRequest(http.MethodPost, "/api/v1/access/webhooks", strings.NewReader(`{"name":"ops","url":"https://hooks.example.com/abc","format":"slack","secret":"topsecret","events":["assessment.complete","drift.detected"]}`)))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "topsecret") || !strings.Contains(rec.Body.String(), `"has_secret":true`) {
		t.Fatalf("save webhook: %d %s", rec.Code, rec.Body.String())
	}
	var wh webhookView
	if err := json.Unmarshal(rec.Body.Bytes(), &wh); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteWebhook(wh.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPDFReportGeneration(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res := &types.ScanResult{
		StartedAt:  now,
		FinishedAt: now,
		Findings: []types.Finding{
			{
				ID: "p1", Host: "web-01.corp", IP: "10.0.1.10", Port: 443,
				Title: "Apache HTTP Server — path traversal", CVE: "CVE-2021-41773",
				Product: "Apache HTTP Server", Version: "2.4.49",
				Severity: types.SevCritical, CVSS: 9.8, RiskScore: 96, KEV: true,
				Evidence:    "GET /cgi-bin/.%2e/ returned HTTP 200",
				Remediation: "Upgrade Apache HTTP Server to 2.4.51 or later immediately.",
			},
			{
				ID: "p2", Host: "db-01.corp", IP: "10.0.1.20", Port: 6379,
				Title: "Redis server without a password", Severity: types.SevHigh,
				CVSS: 7.5, RiskScore: 68, EPSS: 0.22,
				Remediation: "Bind Redis to localhost and enable requirepass or ACLs.",
			},
			{
				ID: "p3", Host: "web-01.corp", IP: "10.0.1.10", Port: 443,
				Title: "Missing Content-Security-Policy header", Severity: types.SevInfo, RiskScore: 5,
			},
		},
	}
	if err := st.SaveResult("scan-pdf", res, func(types.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}

	rec := httptest.NewRecorder()
	s.exportFindings(rec, httptest.NewRequest(http.MethodGet, "/api/v1/exports/exposures?format=pdf&state=open", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pdf status: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/pdf") {
		t.Fatalf("bad content-type: %s", rec.Header().Get("Content-Type"))
	}
	body := rec.Body.Bytes()
	if !strings.HasPrefix(string(body), "%PDF-") || len(body) < 2000 {
		t.Fatalf("invalid pdf output: len=%d prefix=%q", len(body), string(body[:min(8, len(body))]))
	}

	// Empty report also renders cleanly.
	recEmpty := httptest.NewRecorder()
	reqEmpty := httptest.NewRequest(http.MethodGet, "/api/v1/exports/assets/10.99.99.99?format=pdf", nil)
	reqEmpty.SetPathValue("ip", "10.99.99.99")
	s.exportHost(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK || !strings.HasPrefix(recEmpty.Body.String(), "%PDF-") {
		t.Fatalf("empty pdf failed: %d", recEmpty.Code)
	}
}

func TestSTIXNavigatorAndNarrative(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res := &types.ScanResult{
		StartedAt:  now,
		FinishedAt: now,
		Findings: []types.Finding{
			{
				ID: "x1", Host: "edge-01", IP: "10.24.10.11", Port: 443,
				CVE: "CVE-2023-44487", Product: "nginx", Version: "1.24.0",
				Title: "CVE-2023-44487 in nginx 1.24.0 (HTTP/2 Rapid Reset)",
				Severity: types.SevHigh, CVSS: 7.5, RiskScore: 93, KEV: true,
				Remediation: "Upgrade nginx.",
			},
			{
				ID: "x2", Host: "db-01", IP: "10.24.20.18", Port: 2375,
				Title: "Docker Engine API without TLS", Product: "Docker Engine",
				Severity: types.SevCritical, CVSS: 9.8, RiskScore: 97, EPSS: 0.72,
			},
		},
	}
	if err := st.SaveResult("scan-stix", res, func(types.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}

	// STIX 2.1 bundle
	rec := httptest.NewRecorder()
	s.exportFindings(rec, httptest.NewRequest(http.MethodGet, "/api/v1/exports/exposures?format=stix&state=open", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "stix+json") {
		t.Fatalf("stix export: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	var bundle struct {
		Type    string           `json:"type"`
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Type != "bundle" || len(bundle.Objects) < 6 {
		t.Fatalf("unexpected stix bundle: type=%s objects=%d", bundle.Type, len(bundle.Objects))
	}
	typesSeen := map[string]bool{}
	for _, o := range bundle.Objects {
		if tp, ok := o["type"].(string); ok {
			typesSeen[tp] = true
		}
	}
	for _, want := range []string{"identity", "infrastructure", "vulnerability", "attack-pattern", "relationship", "note"} {
		if !typesSeen[want] {
			t.Fatalf("missing STIX object type %q (seen=%v)", want, typesSeen)
		}
	}

	// ATT&CK Navigator v4.5 layer
	recNav := httptest.NewRecorder()
	s.exportFindings(recNav, httptest.NewRequest(http.MethodGet, "/api/v1/exports/exposures?format=navigator&state=open", nil))
	if recNav.Code != http.StatusOK {
		t.Fatalf("navigator status: %d %s", recNav.Code, recNav.Body.String())
	}
	var layer struct {
		Domain     string           `json:"domain"`
		Techniques []map[string]any `json:"techniques"`
	}
	if err := json.Unmarshal(recNav.Body.Bytes(), &layer); err != nil {
		t.Fatal(err)
	}
	if layer.Domain != "enterprise-attack" || len(layer.Techniques) == 0 {
		t.Fatalf("bad navigator layer: %+v", layer)
	}

	// TXT digest includes Executive Summary and ATT&CK mapping
	recTxt := httptest.NewRecorder()
	s.exportFindings(recTxt, httptest.NewRequest(http.MethodGet, "/api/v1/exports/exposures?format=txt&state=open", nil))
	body := recTxt.Body.String()
	if !strings.Contains(body, "[EXECUTIVE SUMMARY]") || !strings.Contains(body, "ATT&CK:") {
		t.Fatalf("txt digest missing narrative or ATT&CK: %s", body)
	}
}

func TestDriftAnomalies(t *testing.T) {
	base := &types.ScanResult{
		Services: []types.Service{
			{IP: "10.0.0.1", Host: "edge-01", Port: 443, Protocol: "tcp"},
		},
		Findings: []types.Finding{
			{ID: "k1", IP: "10.0.0.1", Port: 443, CVE: "CVE-2023-44487", KEV: true, Severity: types.SevHigh, RiskScore: 93, Title: "KEV old"},
		},
	}
	curr := &types.ScanResult{
		Services: []types.Service{
			{IP: "10.0.0.1", Host: "edge-01", Port: 443, Protocol: "tcp"},
			{IP: "10.0.0.2", Host: "db-01", Port: 2375, Protocol: "tcp"},
		},
		Findings: []types.Finding{
			{ID: "k1", IP: "10.0.0.1", Port: 443, CVE: "CVE-2023-44487", KEV: true, Severity: types.SevHigh, RiskScore: 93, Title: "KEV old"},
			{ID: "k2", IP: "10.0.0.2", Port: 2375, Severity: types.SevCritical, RiskScore: 97, Title: "Docker open"},
			{ID: "k3", IP: "10.0.0.2", Port: 2375, CVE: "CVE-2024-9999", KEV: true, Severity: types.SevCritical, RiskScore: 99, Title: "KEV new"},
		},
	}
	d := computeAssessmentDiff(storage.Scan{ID: "s2"}, curr, &storage.Scan{ID: "s1"}, base)
	kinds := map[string]bool{}
	for _, a := range d.Anomalies {
		kinds[a.Kind] = true
	}
	for _, want := range []string{"sensitive_port", "new_kev", "persistent_kev", "severity_spike"} {
		if !kinds[want] {
			t.Fatalf("expected anomaly %q, got %+v", want, d.Anomalies)
		}
	}
}
