package app

import (
	"context"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"scoutline/internal/engine/probe"
	"scoutline/internal/workers"
	"scoutline/internal/types"
	"scoutline/internal/engine/pipeline"
	"scoutline/internal/boundary"
	"scoutline/internal/storage"
)

type fleetTest struct {
	c   *client
	reg *workers.Registry
	r   *Runner
	url string
	pin string
}

func newFleetServer(t *testing.T) *fleetTest {
	old := workers.PollWait
	workers.PollWait = 300 * time.Millisecond
	t.Cleanup(func() { workers.PollWait = old })
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	auth, initial, err := LoadAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := workers.OpenRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Store: st, Fleet: reg, Discovery: func(o *probe.Options) { o.BannerTimeout = 300 * time.Millisecond }}
	hub := &workers.Hub{Reg: reg, Work: r, User: User}
	r.Wake = hub.Wake
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	extra := hub.AdminRoutes()
	srv := &Server{Store: st, Auth: auth, Runner: r, Extra: extra, Public: hub.ScannerRoutes()}
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	pin, err := workers.Pin(ts.TLS.Certificates[0])
	if err != nil {
		t.Fatal(err)
	}
	hub.Pin = pin
	hc := ts.Client()
	hc.Jar, _ = cookiejar.New(nil)
	c := &client{t: t, url: ts.URL, hc: hc}
	c.do("POST", "/api/v1/auth/login", map[string]string{"User": AdminUser, "Password": initial}, nil)
	c.do("POST", "/api/v1/auth/password", map[string]string{"Current": initial, "New": "a long new password"}, nil)
	return &fleetTest{c: c, reg: reg, r: r, url: ts.URL, pin: pin}
}

// startScanner joins a scanner and runs it until the test ends. ran
// records the jobs it ran.
func (f *fleetTest) startScanner(t *testing.T, name string, ran *sync.Map) workers.Config {
	line, _, err := f.reg.NewToken(f.url, f.pin, "test")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := workers.ParseToken(line)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := workers.Join(context.Background(), tok, name, t.TempDir(), workers.ThisHello("test", 1))
	if err != nil {
		t.Fatal(err)
	}
	a := &workers.Agent{Config: cfg, Version: "test", Run: func(ctx context.Context, job workers.Job, progress func(done, total int)) (*types.ScanResult, error) {
		ran.Store(job.ID, cfg.ID)
		o, err := JobOptions(job, func(d *probe.Options) { d.BannerTimeout = 300 * time.Millisecond })
		if err != nil {
			return nil, err
		}
		o.Progress = progress
		return pipeline.Collect(ctx, o)
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Loop(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return cfg
}

func waitScan(t *testing.T, c *client, id string) storage.Scan {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var got struct{ Scan storage.Scan }
		c.do("GET", "/api/v1/assessments/"+id, nil, &got)
		switch got.Scan.Status {
		case storage.ScanDone, storage.ScanFailed, storage.ScanStopped:
			return got.Scan
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v", got.Scan)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestScannersShareAScan(t *testing.T) {
	f := newFleetServer(t)
	if code := f.c.do("PUT", "/api/v1/boundaries", map[string]any{"networks": []string{"127.0.0.0/30"}, "authorized": true}, nil); code != 200 {
		t.Fatalf("scope: %d", code)
	}
	var ran sync.Map
	zone := f.startScanner(t, "zone", &ran)
	f.startScanner(t, "pool", &ran)

	// The zone scanner covers 127.0.0.1, where the fake Redis listens.
	var v workers.ScannerView
	if code := f.c.do("PUT", "/api/v1/sensors/"+zone.ID, map[string]any{"name": "plant floor", "networks": []string{"127.0.0.1"}}, &v); code != 200 {
		t.Fatalf("update: %d %+v", code, v)
	}
	var list struct {
		Scanners []workers.ScannerView
		Settings map[string]any
	}
	f.c.do("GET", "/api/v1/sensors", nil, &list)
	if len(list.Scanners) != 2 || list.Settings["local_scans"] != true {
		t.Fatalf("list: %+v", list)
	}
	port := fakeRedis(t)
	var sc storage.Scan
	if code := f.c.do("POST", "/api/v1/assessments", map[string]any{"targets": []string{"127.0.0.0/30"}, "ports": strconv.Itoa(port)}, &sc); code != 200 {
		t.Fatalf("start: %d", code)
	}
	if len(sc.Parts) != 2 {
		t.Fatalf("parts: %+v", sc.Parts)
	}
	got := waitScan(t, f.c, sc.ID)
	if got.Status != storage.ScanDone || got.Findings != 1 {
		t.Fatalf("scan: %+v", got)
	}
	for _, p := range got.Parts {
		if p.Status != storage.ScanDone {
			t.Fatalf("part %+v", p)
		}
		if strings.Join(p.Targets, ",") == "127.0.0.1" && p.Worker != zone.ID {
			t.Fatalf("the zone's part ran on %q, not the zone's scanner", p.Worker)
		}
	}
	scanned := 0
	ran.Range(func(_, _ any) bool { scanned++; return true })
	if scanned == 0 {
		t.Fatal("no part ran on a scanner")
	}
	var fs []storage.Tracked
	f.c.do("GET", "/api/v1/exposures", nil, &fs)
	if len(fs) != 1 || fs[0].Title != "Redis server without a password" {
		t.Fatalf("findings: %+v", fs)
	}
}

func TestScannerPickedByHandAndStop(t *testing.T) {
	f := newFleetServer(t)
	f.c.do("PUT", "/api/v1/boundaries", map[string]any{"networks": []string{"127.0.0.1"}, "authorized": true}, nil)
	// A scanner that joined but never polls: its part waits, and Stop ends it.
	line, _, _ := f.reg.NewToken(f.url, f.pin, "test")
	tok, _ := workers.ParseToken(line)
	cfg, err := workers.Join(context.Background(), tok, "", t.TempDir(), workers.ThisHello("test", 1))
	if err != nil {
		t.Fatal(err)
	}
	var sc storage.Scan
	if code := f.c.do("POST", "/api/v1/assessments", map[string]any{"targets": []string{"127.0.0.1"}, "ports": "1", "scanner": cfg.ID}, &sc); code != 200 {
		t.Fatalf("start: %d", code)
	}
	time.Sleep(300 * time.Millisecond)
	var got struct{ Scan storage.Scan }
	f.c.do("GET", "/api/v1/assessments/"+sc.ID, nil, &got)
	if got.Scan.Status != storage.ScanQueued || got.Scan.Parts[0].Workers[0] != cfg.ID {
		t.Fatalf("the server ran a part picked for a scanner: %+v", got.Scan)
	}
	if code := f.c.do("POST", "/api/v1/assessments/"+sc.ID+"/stop", map[string]any{}, nil); code != 200 {
		t.Fatalf("stop: %d", code)
	}
	if s := waitScan(t, f.c, sc.ID); s.Status != storage.ScanStopped {
		t.Fatalf("after stop: %+v", s)
	}
	// Removing it makes its key useless.
	if code := f.c.do("DELETE", "/api/v1/sensors/"+cfg.ID, nil, nil); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if _, err := f.reg.Authenticate(cfg.Key); err == nil {
		t.Fatal("removed scanner's key still works")
	}
}

func TestScannerGoneSilentGivesPartBack(t *testing.T) {
	f := newFleetServer(t)
	f.c.do("PUT", "/api/v1/boundaries", map[string]any{"networks": []string{"127.0.0.1"}, "authorized": true}, nil)
	line, _, _ := f.reg.NewToken(f.url, f.pin, "test")
	tok, _ := workers.ParseToken(line)
	cfg, _ := workers.Join(context.Background(), tok, "", t.TempDir(), workers.ThisHello("test", 1))
	sc, err := f.r.Enqueue(storage.ScanRequest{Targets: []string{"127.0.0.1"}, Ports: "1", Scanner: cfg.ID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	jobs := f.r.Assign(cfg.ID, 1)
	if len(jobs) != 1 || jobs[0].Scope.Networks[0] != "127.0.0.1" {
		t.Fatalf("assign: %+v", jobs)
	}
	for i := 1; i < MaxAttempts; i++ {
		f.r.Lost(cfg.ID)
		if j := f.r.Assign(cfg.ID, 1); len(j) != 1 {
			t.Fatalf("attempt %d: not given back", i)
		}
	}
	f.r.Lost(cfg.ID)
	s, _ := f.r.Store.Scan(sc.ID)
	if s.Status != storage.ScanFailed || !strings.Contains(s.Error, "stopped answering") {
		t.Fatalf("after %d attempts: %+v", MaxAttempts, s)
	}
	// A result for a part that is no longer its own is refused.
	if err := f.r.Finish(cfg.ID, jobs[0].ID, workers.Outcome{Result: &types.ScanResult{}}); err == nil {
		t.Fatal("late result accepted")
	}
}

func TestJoinRefusesAnotherServerKey(t *testing.T) {
	f := newFleetServer(t)
	line, _, _ := f.reg.NewToken(f.url, strings.Repeat("ab", 32), "test")
	tok, _ := workers.ParseToken(line)
	_, err := workers.Join(context.Background(), tok, "", t.TempDir(), workers.ThisHello("test", 1))
	if err == nil || !strings.Contains(err.Error(), "not the one") {
		t.Fatalf("joined a server with another key: %v", err)
	}
}

func TestKeepPartDropsOtherAddresses(t *testing.T) {
	allow, _ := boundary.New([]string{"10.0.0.0/16"}, []string{"example.com"})
	res := &types.ScanResult{
		Services: []types.Service{{IP: "10.0.5.1", Port: 22}, {IP: "10.0.6.1", Port: 22}, {IP: "192.0.2.1", Port: 22}},
		Findings: []types.Finding{{IP: "10.0.5.1"}, {IP: "10.0.6.1"}},
		Settled:  []string{"10.0.5.1", "10.0.6.1"},
	}
	keepPart(res, []string{"10.0.5.0/24"}, allow)
	if len(res.Services) != 1 || len(res.Findings) != 1 || len(res.Settled) != 1 || res.Services[0].IP != "10.0.5.1" {
		t.Fatalf("got %+v", res)
	}
	// With a host name in the part, anything in the scope is kept.
	res = &types.ScanResult{Services: []types.Service{{IP: "10.0.6.1"}, {IP: "192.0.2.1"}}}
	keepPart(res, []string{"10.0.5.1", "example.com"}, allow)
	if len(res.Services) != 1 || res.Services[0].IP != "10.0.6.1" {
		t.Fatalf("with a name: %+v", res.Services)
	}
}
