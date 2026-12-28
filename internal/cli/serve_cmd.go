package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scoutline/internal/authscan"
	"scoutline/internal/engine/probe"
	"scoutline/internal/workers"
	"scoutline/internal/advisories/remote"
	"scoutline/internal/types"
	"scoutline/internal/scoring"
	"scoutline/internal/engine/pipeline"
	"scoutline/internal/boundary"
	"scoutline/internal/app"
	"scoutline/internal/storage"
	"scoutline/internal/advisories/local"
)

// defaultDataDir is the per-user config folder (for example
// ~/.config/scoutline or %AppData%\scoutline), or SCOUTLINE_DATA.
func defaultDataDir() string {
	if d := os.Getenv("SCOUTLINE_DATA"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "scoutline-data"
	}
	return filepath.Join(base, "scoutline")
}

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultDataDir(), "folder that holds Scoutline's data, certificate and password")
	listen := fs.String("listen", envOr("SCOUTLINE_LISTEN", "127.0.0.1:8443"), "address to serve HTTPS on; use :8443 to allow other computers")
	certFile := fs.String("cert", "", "TLS certificate file of your own (default: one Scoutline makes)")
	keyFile := fs.String("key", "", "its private key file")
	plainHTTP := fs.Bool("http", false, "serve plain HTTP on loopback only (no TLS certificate warning for local use)")
	noCVE := fs.Bool("no-cve", false, "do not look CVEs up")
	ext := addExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *plainHTTP && !loopbackListen(*listen) {
		return errors.New("--http is allowed only on loopback addresses (127.0.0.1, localhost, [::1])")
	}
	logBuf := app.NewLogBuffer(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	log := slog.New(logBuf)
	if err := ext.load(stderr); err != nil {
		return err
	}
	startedAt := time.Now().UTC()

	st, err := storage.Open(*data)
	if err != nil {
		return fmt.Errorf("data folder %s: %w", *data, err)
	}
	apiKeys, err := app.OpenAPIKeys(*data)
	if err != nil {
		return fmt.Errorf("api keys: %w", err)
	}
	customRules, err := app.OpenCustomRules(*data)
	if err != nil {
		return fmt.Errorf("custom rules: %w", err)
	}
	auth, initial, err := app.LoadAuth(*data)
	if err != nil {
		return err
	}
	cert, err := app.LoadOrCreateCert(*data, *certFile, *keyFile)
	if err != nil {
		return fmt.Errorf("TLS certificate: %w", err)
	}
	cache, err := remote.NewCache(filepath.Join(*data, "cache"))
	if err != nil {
		return err
	}
	in := app.Intel{Cache: cache, KEVURL: os.Getenv("SCOUTLINE_KEV_URL"), EPSSURL: os.Getenv("SCOUTLINE_EPSS_URL"),
		HTTP: &http.Client{Timeout: 2 * time.Minute}}
	if !*noCVE {
		in.NVD = remote.NewNVD(os.Getenv("SCOUTLINE_NVD_URL"), os.Getenv("SCOUTLINE_NVD_API_KEY"))
	}
	db, err := local.Open(*data, local.Config{
		NVD: os.Getenv("SCOUTLINE_NVD_URL"), NVDAPIKey: os.Getenv("SCOUTLINE_NVD_API_KEY"),
		KEV: os.Getenv("SCOUTLINE_KEV_URL"), EPSS: os.Getenv("SCOUTLINE_EPSS_URL"),
		OSV: os.Getenv("SCOUTLINE_OSV_URL"), MSRC: os.Getenv("SCOUTLINE_MSRC_URL"), Log: log,
	})
	if err != nil {
		return fmt.Errorf("vulnerability database: %w", err)
	}
	if !*noCVE {
		go db.Run(ctx)
	}
	vault, err := authscan.OpenVault(*data)
	if err != nil {
		return fmt.Errorf("logins: %w", err)
	}

	runner := &app.Runner{Store: st, Intel: in, Log: log}
	if !*noCVE {
		runner.Local = db
	}
	anOpts := pipeline.Options{Cache: cache, KEVURL: in.KEVURL, EPSSURL: in.EPSSURL, HTTP: in.HTTP, Log: log}
	runner.Collect = func(ctx context.Context, job workers.Job, progress func(done, total int)) (*types.ScanResult, error) {
		return collectJob(ctx, job, vault, progress, log, nil)
	}
	runner.Credentialed = func(ctx context.Context, res *types.ScanResult) []string {
		o := anOpts
		o.Local = runner.Local
		return credentialed(ctx, db, res, o, log)
	}
	runner.Logins = func(ids []string) (json.RawMessage, error) { return authscan.SealForScanner(vault, ids) }

	reg, err := workers.OpenRegistry(*data)
	if err != nil {
		return fmt.Errorf("scanners: %w", err)
	}
	pin, err := workers.Pin(cert)
	if err != nil {
		return fmt.Errorf("TLS certificate: %w", err)
	}
	hub := &workers.Hub{Reg: reg, Work: runner, Pin: pin, Version: version, Loopback: loopbackListen(*listen), User: app.User, Log: log,
		BundleVersion: customRules.Version,
		BundleJSON: func() ([]byte, error) {
			return json.Marshal(customRules.Bundle())
		},
		InScope: func(p netip.Prefix) bool {
			sc := st.Scope()
			a, err := boundary.New(sc.Networks, sc.Domains)
			if err != nil {
				return false
			}
			for _, n := range a.Networks {
				if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
					return true
				}
			}
			return false
		}}
	runner.Fleet, runner.Wake = reg, hub.Wake
	runner.Start(ctx)
	go hub.Watch(ctx)

	inUse := func(id string) bool {
		for _, sc := range st.Scans() {
			if (sc.Status == storage.ScanQueued || sc.Status == storage.ScanRunning) && slices.Contains(sc.Request.Credentials, id) {
				return true
			}
		}
		return false
	}
	extra := vault.Routes(inUse)
	maps.Copy(extra, hub.AdminRoutes())
	extra["GET /api/v1/feeds"] = func(w http.ResponseWriter, r *http.Request) { app.WriteJSON(w, db.Status()) }
	extra["POST /api/v1/feeds/sync"] = func(w http.ResponseWriter, r *http.Request) {
		go func() {
			if err := db.Sync(context.WithoutCancel(ctx)); err != nil {
				log.Warn("vulnerability database sync", "err", err)
			}
		}()
		app.WriteJSON(w, map[string]any{"started": true})
	}
	srv := &app.Server{Store: st, Auth: auth, Runner: runner, Log: log, Extra: extra, Public: hub.ScannerRoutes(), InsecureHTTP: *plainHTTP, Keys: apiKeys, Logs: logBuf, Rules: customRules, StartedAt: startedAt, Info: func() map[string]any {
		scanners, _ := reg.List()
		online := 0
		for _, s := range scanners {
			if s.State != "offline" {
				online++
			}
		}
		return map[string]any{"version": version, "cve_lookups": !*noCVE, "nvd_api_key": os.Getenv("SCOUTLINE_NVD_API_KEY") != "",
			"credentialed_scans": true, "scanners": len(scanners), "scanners_online": online, "this_server_scans": reg.Settings().ScansLocally()}
	}}

	host := *listen
	if strings.HasPrefix(host, ":") || strings.HasPrefix(host, "0.0.0.0:") {
		h, _ := os.Hostname()
		host = h + host[strings.Index(host, ":"):]
	}
	scheme := "https://"
	if *plainHTTP {
		scheme = "http://"
	}
	log.Info("Scoutline is running", "url", scheme+host, "data", *data)
	if initial != "" {
		fmt.Fprintf(stderr, "\nFirst start: sign in as %s with this password, then choose your own:\n\n    %s\n\nIt is also in %s until you change it.\n\n",
			app.AdminUser, initial, filepath.Join(*data, "initial-password"))
	}
	go srv.RunScheduler(ctx)
	if *plainHTTP {
		return srv.ListenAndServeHTTP(ctx, *listen)
	}
	return srv.ListenAndServe(ctx, *listen, cert)
}

func runInitialPassword(args []string) error {
	fs := flag.NewFlagSet("initial-password", flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "Scoutline's data folder")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(*data, "initial-password"))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("there is no initial password: it was changed already, or Scoutline has not started yet with this data folder")
	}
	if err != nil {
		return err
	}
	fmt.Printf("user: %s\npassword: %s", app.AdminUser, b)
	return nil
}

// credentialed matches the inventories a scan read (on this server or on
// scanners) to advisories: package findings are added, and version-only
// network findings on hosts whose packages were matched are settled by
// that data.
func credentialed(ctx context.Context, db *local.DB, res *types.ScanResult, o pipeline.Options, log *slog.Logger) []string {
	var warnings []string
	var pkgFindings []types.Finding
	network := res.Findings
	now := time.Now().UTC()
	for _, inv := range res.Inventories {
		if err := db.Ensure(ctx, inv); err != nil && !errors.Is(err, local.ErrNotCovered) {
			log.Warn("advisories for host", "host", inv.IP, "err", err)
		}
		vulns, err := authscan.Match(ctx, db, inv)
		if err != nil {
			if errors.Is(err, local.ErrNotCovered) {
				warnings = append(warnings, fmt.Sprintf("%s: signed in, but no advisory source covers %s yet, so its packages were not checked", inv.IP, osName(inv)))
			} else {
				warnings = append(warnings, fmt.Sprintf("%s (%s): the installed packages were read but could not be matched to advisories: %v", inv.Host, inv.IP, err))
			}
			continue
		}
		pkgFindings = append(pkgFindings, authscan.Findings(inv, vulns, now)...)
		network = authscan.Settle(network, inv, vulns)
		res.Settled = append(res.Settled, inv.IP)
	}
	res.Findings = append(network, pkgFindings...)
	warnings = append(warnings, pipeline.Enrich(ctx, log, o.HTTP, o, res.Findings)...)
	scoring.Rank(res.Findings)
	return warnings
}

// collectJob runs one part of a scan: ports, software and safe checks,
// then, with logins, the hosts' installed packages. It is what this
// server and every scanner run; matching to vulnerabilities is left to
// the server.
func collectJob(ctx context.Context, job workers.Job, logins authscan.Logins, progress func(done, total int), log *slog.Logger,
	tune func(*probe.Options)) (*types.ScanResult, error) {
	o, err := app.JobOptions(job, tune)
	if err != nil {
		return nil, err
	}
	o.Log, o.Progress = log, progress
	res, err := pipeline.Collect(ctx, o)
	if err != nil {
		return nil, err
	}
	if len(job.Credentials) > 0 {
		if logins == nil {
			res.Warnings = append(res.Warnings, "Credentialed scans are not available here.")
		} else {
			invs, _, warns := authscan.Run(ctx, nil, nil, logins, job.Credentials, res.Services, log)
			res.Inventories = invs
			res.Warnings = append(res.Warnings, warns...)
		}
	}
	return res, ctx.Err()
}

// loopbackListen reports whether an address to listen on is this
// computer only, which scanners can't reach.
func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func osName(inv *types.Inventory) string {
	switch {
	case inv.PrettyName != "":
		return inv.PrettyName
	case inv.WindowsProduct != "":
		return inv.WindowsProduct + " " + inv.WindowsBuild
	}
	return strings.TrimSpace(inv.DistroID + " " + inv.VersionID)
}
