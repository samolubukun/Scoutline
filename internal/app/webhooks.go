package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"scoutline/internal/storage"
	"scoutline/internal/types"
)

type webhookView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	URL        string    `json:"url"`
	Format     string    `json:"format"`
	HasSecret  bool      `json:"has_secret"`
	Events     []string  `json:"events"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	LastSent   time.Time `json:"last_sent,omitzero"`
	LastStatus int       `json:"last_status,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

func toWebhookView(w storage.Webhook) webhookView {
	return webhookView{
		ID:         w.ID,
		Name:       w.Name,
		URL:        w.URL,
		Format:     w.Format,
		HasSecret:  w.Secret != "",
		Events:     w.Events,
		Enabled:    w.Enabled,
		CreatedAt:  w.CreatedAt,
		LastSent:   w.LastSent,
		LastStatus: w.LastStatus,
		LastError:  w.LastError,
	}
}

var validWebhookEvents = []string{"assessment.complete", "exposure.critical", "drift.detected"}

func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) {
	list := s.Store.Webhooks()
	views := make([]webhookView, 0, len(list))
	for _, wh := range list {
		views = append(views, toWebhookView(wh))
	}
	writeJSON(w, views)
}

func (s *Server) saveWebhook(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		URL     string   `json:"url"`
		Format  string   `json:"format"`
		Secret  string   `json:"secret"`
		Events  []string `json:"events"`
		Enabled *bool    `json:"enabled"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Name)
	rawURL := strings.TrimSpace(in.URL)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "enter a webhook name")
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		writeErr(w, http.StatusBadRequest, "webhook URL must start with https:// or http://")
		return
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "slack" && format != "discord" {
		writeErr(w, http.StatusBadRequest, "format must be json, slack, or discord")
		return
	}
	var events []string
	for _, ev := range in.Events {
		ev = strings.TrimSpace(ev)
		if slices.Contains(validWebhookEvents, ev) && !slices.Contains(events, ev) {
			events = append(events, ev)
		}
	}
	if len(events) == 0 {
		events = []string{"assessment.complete"}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	saved, err := s.Store.SaveWebhook(storage.Webhook{
		ID:      in.ID,
		Name:    name,
		URL:     rawURL,
		Format:  format,
		Secret:  in.Secret,
		Events:  events,
		Enabled: enabled,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, toWebhookView(saved))
}

func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DeleteWebhook(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var target *storage.Webhook
	for _, wh := range s.Store.Webhooks() {
		if wh.ID == id {
			cp := wh
			target = &cp
			break
		}
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "webhook not found")
		return
	}
	payload := map[string]any{
		"event":     "webhook.test",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"summary":   "Scoutline test notification — webhook delivery is working.",
	}
	code, err := postWebhook(r.Context(), *target, payload)
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	s.Store.UpdateWebhookStatus(target.ID, code, errStr)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, map[string]any{"status": code, "ok": code >= 200 && code < 300})
}

func postWebhook(ctx context.Context, wh storage.Webhook, data map[string]any) (int, error) {
	var bodyObj any = data
	summary, _ := data["summary"].(string)
	switch wh.Format {
	case "slack":
		bodyObj = map[string]string{"text": summary}
	case "discord":
		bodyObj = map[string]string{"content": summary}
	}
	raw, err := json.Marshal(bodyObj)
	if err != nil {
		return 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, wh.URL, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Scoutline-Webhook/1")
	if wh.Secret != "" {
		mac := hmac.New(sha256.New, []byte(wh.Secret))
		mac.Write(raw)
		req.Header.Set("X-Scoutline-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// dispatchAssessmentWebhooks delivers matching enabled webhooks asynchronously after an assessment completes.
func dispatchAssessmentWebhooks(st *storage.Store, log *slog.Logger, scan storage.Scan, res *types.ScanResult) {
	hooks := st.Webhooks()
	if len(hooks) == 0 || res == nil {
		return
	}
	crit, kev := 0, 0
	for _, f := range res.Findings {
		if f.Severity == types.SevCritical {
			crit++
		}
		if f.KEV {
			kev++
		}
	}
	// Check drift against previous completed assessment.
	var prevScan *storage.Scan
	var prevRes *types.ScanResult
	for _, sc := range st.Scans() {
		if sc.ID == scan.ID || sc.Status != storage.ScanDone {
			continue
		}
		if r, err := st.Result(sc.ID); err == nil && r != nil {
			cp := sc
			prevScan = &cp
			prevRes = r
			break
		}
	}
	diff := computeAssessmentDiff(scan, res, prevScan, prevRes)

	summary := fmt.Sprintf(
		"Scoutline assessment %s completed: %d asset(s), %d port(s), %d exposure(s) (%d critical, %d KEV).",
		scan.ID, scan.Hosts, scan.OpenPorts, scan.Findings, crit, kev,
	)
	if diff.HasDrift && diff.BaselineID != "" {
		summary += fmt.Sprintf(" Drift: +%d asset(s), +%d port(s), +%d exposure(s), -%d resolved.",
			len(diff.NewAssets), len(diff.NewPorts), len(diff.NewExposures), len(diff.ResolvedExposures))
	}

	for _, wh := range hooks {
		if !wh.Enabled {
			continue
		}
		event := ""
		if slices.Contains(wh.Events, "exposure.critical") && (crit > 0 || kev > 0) {
			event = "exposure.critical"
		} else if slices.Contains(wh.Events, "drift.detected") && diff.HasDrift && diff.BaselineID != "" {
			event = "drift.detected"
		} else if slices.Contains(wh.Events, "assessment.complete") {
			event = "assessment.complete"
		}
		if event == "" {
			continue
		}
		hook := wh
		ev := event
		go func() {
			payload := map[string]any{
				"event":        ev,
				"timestamp":    time.Now().UTC().Format(time.RFC3339),
				"scan_id":      scan.ID,
				"hosts":        scan.Hosts,
				"open_ports":   scan.OpenPorts,
				"findings":     scan.Findings,
				"critical":     crit,
				"kev":          kev,
				"has_drift":    diff.HasDrift,
				"new_assets":   len(diff.NewAssets),
				"new_ports":    len(diff.NewPorts),
				"new_exposures": len(diff.NewExposures),
				"resolved":     len(diff.ResolvedExposures),
				"summary":      summary,
			}
			code, err := postWebhook(context.Background(), hook, payload)
			errStr := ""
			if err != nil {
				errStr = err.Error()
				if log != nil {
					log.Warn("webhook delivery failed", "webhook", hook.Name, "err", err)
				}
			}
			st.UpdateWebhookStatus(hook.ID, code, errStr)
		}()
	}
}
