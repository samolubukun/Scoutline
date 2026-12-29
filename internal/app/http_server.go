// Package app is Scoutline's web server: the embedded React console and the
// versioned /api/v1 JSON API.
//
// It serves HTTPS only, with a certificate it makes on first start, and has
// no default password: the first start writes a random one to the data
// folder, which must be changed at the first sign-in.
package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"scoutline/internal/types"
	"scoutline/internal/attack"
	"scoutline/internal/boundary"
	"scoutline/internal/storage"
	"scoutline/web"
)

// Server holds what the handlers need.
type Server struct {
	Store  *storage.Store
	Auth   *Auth
	Runner *Runner
	Log    *slog.Logger
	// Extra lets other parts (credentials, the vulnerability database)
	// add routes under /api/ that require a signed-in user. Each pattern
	// is a Go ServeMux pattern such as "GET /api/credentials".
	Extra map[string]http.HandlerFunc
	// Public adds routes that need no session: the scanners' API, which
	// checks a join token or a scanner's key itself.
	Public map[string]http.HandlerFunc
	// Info is shown on the Status page.
	Info func() map[string]any
	// InsecureHTTP disables TLS cookies and HSTS when serving plain HTTP on loopback.
	InsecureHTTP bool
	// Keys manages optional X-API-Key automation tokens.
	Keys *APIKeyStore
	// Logs captures structured server logs for the live Log Viewer.
	Logs *LogBuffer
	// Rules manages validated, hot-reloaded custom YAML checks and signatures.
	Rules *CustomRuleManager
	// StartedAt records server boot time for runtime metrics.
	StartedAt time.Time
}

const cookieName = "scoutline_session"

// Handler returns the whole site.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	dist, _ := fs.Sub(web.Dist, "dist")
	mux.Handle("GET /", spaHandler(dist))

	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.HandleFunc("GET /api/v1/auth/me", s.me)
	mux.HandleFunc("POST /api/v1/auth/password", s.authed(s.password, true))

	mux.HandleFunc("GET /api/v1/boundaries", s.authedRole(RoleViewer, s.getScope, false))
	mux.HandleFunc("PUT /api/v1/boundaries", s.authedRole(RoleAdmin, s.putScope, false))
	mux.HandleFunc("GET /api/v1/overview", s.authedRole(RoleViewer, s.dashboard, false))
	mux.HandleFunc("GET /api/v1/attack", s.authedRole(RoleViewer, s.attackSummary, false))
	mux.HandleFunc("GET /api/v1/assessments", s.authedRole(RoleViewer, s.listScans, false))
	mux.HandleFunc("POST /api/v1/assessments", s.authedRole(RoleOperator, s.startScan, false))
	mux.HandleFunc("GET /api/v1/assessments/{id}", s.authedRole(RoleViewer, s.getScan, false))
	mux.HandleFunc("GET /api/v1/assessments/{id}/diff", s.authedRole(RoleViewer, s.assessmentDiff, false))
	mux.HandleFunc("POST /api/v1/assessments/{id}/stop", s.authedRole(RoleOperator, s.stopScan, false))
	mux.HandleFunc("GET /api/v1/exposures", s.authedRole(RoleViewer, s.listFindings, false))
	mux.HandleFunc("POST /api/v1/exposures/state", s.authedRole(RoleOperator, s.setFinding, false))
	mux.HandleFunc("POST /api/v1/exposures/bulk-state", s.authedRole(RoleOperator, s.bulkSetFinding, false))
	mux.HandleFunc("GET /api/v1/assets", s.authedRole(RoleViewer, s.hosts, false))
	mux.HandleFunc("GET /api/v1/assets/{ip}", s.authedRole(RoleViewer, s.hostDetail, false))
	mux.HandleFunc("PUT /api/v1/assets/{ip}/tags", s.authedRole(RoleOperator, s.setHostTags, false))
	mux.HandleFunc("GET /api/v1/health", s.authedRole(RoleViewer, s.status, false))
	mux.HandleFunc("GET /api/v1/health/logs", s.authedRole(RoleViewer, s.getLogs, false))
	mux.HandleFunc("GET /api/v1/health/metrics", s.authedRole(RoleViewer, s.getMetrics, false))

	// Presets & detection catalog
	mux.HandleFunc("GET /api/v1/presets", s.authedRole(RoleViewer, s.listProfiles, false))
	mux.HandleFunc("POST /api/v1/presets", s.authedRole(RoleOperator, s.saveProfile, false))
	mux.HandleFunc("PUT /api/v1/presets/{id}", s.authedRole(RoleOperator, s.saveProfile, false))
	mux.HandleFunc("DELETE /api/v1/presets/{id}", s.authedRole(RoleOperator, s.deleteProfile, false))
	mux.HandleFunc("POST /api/v1/presets/{id}/run", s.authedRole(RoleOperator, s.runProfile, false))
	mux.HandleFunc("GET /api/v1/detections/checks", s.authedRole(RoleViewer, s.catalogChecks, false))
	mux.HandleFunc("GET /api/v1/detections/signatures", s.authedRole(RoleViewer, s.catalogSignatures, false))

	// Exports
	mux.HandleFunc("GET /api/v1/exports/exposures", s.authedRole(RoleViewer, s.exportFindings, false))
	mux.HandleFunc("GET /api/v1/exports/assessments/{id}", s.authedRole(RoleViewer, s.exportScan, false))
	mux.HandleFunc("GET /api/v1/exports/assets/{ip}", s.authedRole(RoleViewer, s.exportHost, false))

	// Schedules
	mux.HandleFunc("GET /api/v1/schedules", s.authedRole(RoleViewer, s.listSchedules, false))
	mux.HandleFunc("POST /api/v1/schedules", s.authedRole(RoleOperator, s.saveSchedule, false))
	mux.HandleFunc("PUT /api/v1/schedules/{id}", s.authedRole(RoleOperator, s.saveSchedule, false))
	mux.HandleFunc("DELETE /api/v1/schedules/{id}", s.authedRole(RoleOperator, s.deleteSchedule, false))

	// Custom YAML rule editor
	mux.HandleFunc("GET /api/v1/detections/custom/{kind}", s.authedRole(RoleViewer, s.listCustomRules, false))
	mux.HandleFunc("GET /api/v1/detections/custom/{kind}/{name}", s.authedRole(RoleViewer, s.getCustomRule, false))
	mux.HandleFunc("PUT /api/v1/detections/custom/{kind}/{name}", s.authedRole(RoleAdmin, s.saveCustomRule, false))
	mux.HandleFunc("DELETE /api/v1/detections/custom/{kind}/{name}", s.authedRole(RoleAdmin, s.deleteCustomRule, false))
	mux.HandleFunc("POST /api/v1/detections/custom/{kind}/validate", s.authedRole(RoleOperator, s.validateCustomRule, false))

	// Access control & API keys
	mux.HandleFunc("GET /api/v1/access/keys", s.authedRole(RoleAdmin, s.listAPIKeys, false))
	mux.HandleFunc("POST /api/v1/access/keys", s.authedRole(RoleAdmin, s.createAPIKey, false))
	mux.HandleFunc("DELETE /api/v1/access/keys/{id}", s.authedRole(RoleAdmin, s.revokeAPIKey, false))
	mux.HandleFunc("GET /api/v1/access/users", s.authedRole(RoleAdmin, s.listUsers, false))
	mux.HandleFunc("POST /api/v1/access/users", s.authedRole(RoleAdmin, s.createUser, false))
	mux.HandleFunc("PUT /api/v1/access/users/{user}", s.authedRole(RoleAdmin, s.updateUser, false))
	mux.HandleFunc("DELETE /api/v1/access/users/{user}", s.authedRole(RoleAdmin, s.deleteUser, false))
	mux.HandleFunc("GET /api/v1/access/webhooks", s.authedRole(RoleAdmin, s.listWebhooks, false))
	mux.HandleFunc("POST /api/v1/access/webhooks", s.authedRole(RoleAdmin, s.saveWebhook, false))
	mux.HandleFunc("DELETE /api/v1/access/webhooks/{id}", s.authedRole(RoleAdmin, s.deleteWebhook, false))
	mux.HandleFunc("POST /api/v1/access/webhooks/{id}/test", s.authedRole(RoleAdmin, s.testWebhook, false))

	for pattern, h := range s.Extra {
		minRole := RoleAdmin
		if strings.HasPrefix(pattern, "GET ") {
			minRole = RoleViewer
		}
		mux.HandleFunc(pattern, s.authedRole(minRole, h, false))
	}
	for pattern, h := range s.Public {
		mux.HandleFunc(pattern, h)
	}
	for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.HandleFunc(m+" /api/", func(w http.ResponseWriter, r *http.Request) {
			writeErr(w, http.StatusNotFound, "no such API route")
		})
	}
	return securityHeaders(mux, !s.InsecureHTTP)
}

// ListenAndServeHTTP serves plain HTTP on addr until ctx ends (for loopback use only).
func (s *Server) ListenAndServeHTTP(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ListenAndServe serves HTTPS on addr until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, addr string, cert tls.Certificate) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func securityHeaders(next http.Handler, hsts bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// ctxUser is the context key of the signed-in user.
type ctxUser struct{}

// User returns the signed-in user of a request that passed authed.
func User(r *http.Request) string {
	u, _ := r.Context().Value(ctxUser{}).(string)
	return u
}

// authed requires a session cookie or X-API-Key.
func (s *Server) authed(h http.HandlerFunc, allowMustChange bool) http.HandlerFunc {
	return s.authedRole(RoleViewer, h, allowMustChange)
}

func (s *Server) authedRole(minRole string, h http.HandlerFunc, allowMustChange bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Support X-API-Key header for programmatic automation.
		if apiKey := r.Header.Get("X-API-Key"); apiKey != "" && s.Keys != nil {
			user, role, ok := s.Keys.Verify(apiKey)
			if !ok {
				writeErr(w, http.StatusUnauthorized, "invalid or revoked API key")
				return
			}
			if roleRank(role) < roleRank(minRole) {
				writeErr(w, http.StatusForbidden, "this API key does not have permission for this action")
				return
			}
			r = withRole(r.WithContext(context.WithValue(r.Context(), ctxUser{}, user)), role)
			h(w, r)
			return
		}

		c, err := r.Cookie(cookieName)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "sign in first")
			return
		}
		user, ok := s.Auth.Session(c.Value)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "your sign-in has expired; sign in again")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameSite(r) {
			writeErr(w, http.StatusForbidden, "request refused: it did not come from Scoutline's own pages")
			return
		}
		if !allowMustChange && s.Auth.MustChangeFor(user) {
			writeErr(w, http.StatusForbidden, "choose your own password first")
			return
		}
		role := s.Auth.RoleOf(user)
		if roleRank(role) < roleRank(minRole) {
			writeErr(w, http.StatusForbidden, "your account role ("+role+") does not have permission for this action")
			return
		}
		r = withRole(r.WithContext(context.WithValue(r.Context(), ctxUser{}, user)), role)
		h(w, r)
	}
}

func sameSite(r *http.Request) bool {
	if r.Header.Get("X-Scoutline") != "1" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !sameSite(r) {
		writeErr(w, http.StatusForbidden, "request refused: it did not come from Scoutline's own pages")
		return
	}
	var in struct{ User, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	tok, err := s.Auth.SignIn(in.User, in.Password, from)
	if err != nil {
		code := http.StatusUnauthorized
		if errors.Is(err, ErrSlowDown) {
			code = http.StatusTooManyRequests
		}
		if s.Log != nil {
			s.Log.Warn("sign-in failed", "user", in.User, "from", from)
		}
		writeErr(w, code, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: !s.InsecureHTTP,
		SameSite: http.SameSiteStrictMode, MaxAge: int(SessionTTL.Seconds())})
	writeJSON(w, map[string]any{"user": in.User, "role": s.Auth.RoleOf(in.User), "must_change": s.Auth.MustChangeFor(in.User)})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil && sameSite(r) {
		s.Auth.SignOut(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: !s.InsecureHTTP, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, map[string]any{})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "sign in first")
		return
	}
	user, ok := s.Auth.Session(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "sign in first")
		return
	}
	writeJSON(w, map[string]any{"user": user, "role": s.Auth.RoleOf(user), "must_change": s.Auth.MustChangeFor(user)})
}

func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	var in struct{ Current, New string }
	if !readJSON(w, r, &in) {
		return
	}
	c, _ := r.Cookie(cookieName)
	if err := s.Auth.ChangePassword(c.Value, in.Current, in.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

func (s *Server) getScope(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.Store.Scope()) }

func (s *Server) putScope(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Networks   []string `json:"networks"`
		Domains    []string `json:"domains"`
		Authorized bool     `json:"authorized"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Authorized {
		writeErr(w, http.StatusBadRequest, "confirm that you own these networks or have permission to scan them")
		return
	}
	in.Networks, in.Domains = clean(in.Networks), clean(in.Domains)
	if _, err := boundary.New(in.Networks, in.Domains); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sc := storage.Scope{Networks: in.Networks, Domains: in.Domains, UpdatedBy: User(r), Updated: time.Now().UTC()}
	if err := s.Store.SetScope(sc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("scope changed", "by", User(r), "networks", strings.Join(sc.Networks, ","), "domains", strings.Join(sc.Domains, ","))
	}
	writeJSON(w, sc)
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Store.Scans())
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var in storage.ScanRequest
	if !readJSON(w, r, &in) {
		return
	}
	in.Targets, in.Skip = clean(in.Targets), clean(in.Skip)
	if in.Ports == "" {
		in.Ports = "top"
	}
	sc, err := s.Runner.Enqueue(in, User(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("scan queued", "scan", sc.ID, "by", User(r), "targets", strings.Join(in.Targets, ","))
	}
	writeJSON(w, sc)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, ok := s.Store.Scan(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such scan")
		return
	}
	out := map[string]any{"scan": sc}
	if sc.Status == storage.ScanDone {
		if res, err := s.Store.Result(id); err == nil {
			out["result"] = res
			tracked := make([]storage.Tracked, 0, len(res.Findings))
			for _, f := range res.Findings {
				tracked = append(tracked, storage.Tracked{Finding: f, State: storage.StateOpen, LastSeen: sc.Finished, ScanID: sc.ID})
			}
			out["narrative"] = buildNarrative("Assessment "+sc.ID, tracked)
			out["attack"] = attack.Summarize(res.Findings)
		}
	}
	writeJSON(w, out)
}

func (s *Server) stopScan(w http.ResponseWriter, r *http.Request) {
	if err := s.Runner.Stop(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

type trackedView struct {
	storage.Tracked
	Attack []attack.Technique `json:"attack,omitempty"`
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "all" {
		state = ""
	} else if state == "" {
		state = storage.StateOpen
	}
	list := s.Store.Findings(state)
	out := make([]trackedView, 0, len(list))
	for _, f := range list {
		out = append(out, trackedView{Tracked: f, Attack: attack.MapFinding(f.Finding)})
	}
	writeJSON(w, out)
}

func (s *Server) attackSummary(w http.ResponseWriter, r *http.Request) {
	list := s.Store.Findings(storage.StateOpen)
	raw := make([]types.Finding, 0, len(list))
	for _, f := range list {
		raw = append(raw, f.Finding)
	}
	writeJSON(w, attack.Summarize(raw))
}

func (s *Server) setFinding(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, State, Note string }
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.Store.SetFindingState(in.ID, in.State, in.Note, User(r)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{})
}

func (s *Server) bulkSetFinding(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs   []string `json:"ids"`
		State string   `json:"state"`
		Note  string   `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "select at least one finding")
		return
	}
	if len(in.IDs) > 500 {
		writeErr(w, http.StatusBadRequest, "maximum 500 findings per bulk update")
		return
	}
	if !storage.ValidState(in.State) {
		writeErr(w, http.StatusBadRequest, "unknown state "+in.State)
		return
	}
	updated := 0
	for _, id := range in.IDs {
		if err := s.Store.SetFindingState(id, in.State, in.Note, User(r)); err == nil {
			updated++
		}
	}
	writeJSON(w, map[string]any{"updated": updated})
}

// hostView is one host on the Hosts page.
type hostView struct {
	IP       string          `json:"ip"`
	Host     string          `json:"host"`
	Services []types.Service `json:"services"`
	Open     int             `json:"open_findings"`
	KEV      int             `json:"kev"`
	MaxRisk  float64         `json:"max_risk"`
	Tags     []string        `json:"tags,omitempty"`
}

func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	svcs, err := s.Store.Hosts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	allTags := s.Store.AllHostTags()
	by := map[string]*hostView{}
	var order []string
	for _, sv := range svcs {
		h, ok := by[sv.IP]
		if !ok {
			h = &hostView{IP: sv.IP, Host: sv.Host, Tags: allTags[sv.IP]}
			by[sv.IP] = h
			order = append(order, sv.IP)
		}
		h.Services = append(h.Services, sv)
	}
	for _, f := range s.Store.Findings(storage.StateOpen) {
		h, ok := by[f.IP]
		if !ok {
			h = &hostView{IP: f.IP, Host: f.Host, Tags: allTags[f.IP]}
			by[f.IP] = h
			order = append(order, f.IP)
		}
		h.Open++
		if f.KEV {
			h.KEV++
		}
		h.MaxRisk = max(h.MaxRisk, f.RiskScore)
	}
	out := make([]*hostView, 0, len(order))
	for _, ip := range order {
		out = append(out, by[ip])
	}
	writeJSON(w, out)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"data_folder": s.Store.Dir()}
	if s.Info != nil {
		for k, v := range s.Info() {
			out[k] = v
		}
	}
	writeJSON(w, out)
}

func clean(in []string) []string {
	var out []string
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }) {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// ReadJSON decodes a request body of at most 1 MB.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "could not read the request: "+err.Error())
		return false
	}
	return true
}

// WriteJSON and WriteErr are exported for routes added through Extra.
func WriteJSON(w http.ResponseWriter, v any) { writeJSON(w, v) }

// WriteErr answers with an error message people can read.
func WriteErr(w http.ResponseWriter, code int, msg string) { writeErr(w, code, msg) }

// ReadJSON decodes a request body for routes added through Extra.
func ReadJSON(w http.ResponseWriter, r *http.Request, v any) bool { return readJSON(w, r, v) }

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func spaHandler(root fs.FS) http.Handler {
	fileServer := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" && p != "." {
			if _, err := fs.Stat(root, p); err == nil {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// Serve index.html for SPA client routes without a redirect loop.
		b, err := fs.ReadFile(root, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
	})
}
