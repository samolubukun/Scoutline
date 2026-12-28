package pipeline

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scoutline/internal/engine/probe"
	"scoutline/internal/advisories/remote"
	"scoutline/internal/types"
	"scoutline/internal/boundary"
)

// serve accepts connections on a local port and hands each to h.
func serve(t *testing.T, h func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); h(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func fakeSSH(c net.Conn) {
	fmt.Fprint(c, "SSH-2.0-OpenSSH_8.9p1\r\n")
	time.Sleep(50 * time.Millisecond)
}

// fakeRedis answers INFO without a password, and anything else with an error.
func fakeRedis(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(line, "INFO") {
			body := "# Server\r\nredis_version:6.0.5\r\nredis_mode:standalone\r\n"
			fmt.Fprintf(c, "$%d\r\n%s\r\n", len(body), body)
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		fmt.Fprint(c, "-ERR unknown command\r\n")
		return
	}
}

// fakeWeb is an HTTP server that answers TRACE by echoing the request.
func fakeWeb(c net.Conn) {
	r := bufio.NewReader(c)
	var req strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		req.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	if strings.HasPrefix(req.String(), "TRACE") {
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: message/http\r\n\r\n%s", req.String())
		return
	}
	fmt.Fprint(c, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Length: 0\r\n\r\n")
}

func intelServer(t *testing.T) *httptest.Server {
	nvd, err := os.ReadFile("../../advisories/remote/testdata/nvd-openssh.json")
	if err != nil {
		t.Fatal(err)
	}
	apache := `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2021-41773","vulnStatus":"Analyzed","cisaExploitAdd":"2021-11-03",
	  "descriptions":[{"lang":"en","value":"Path traversal in Apache HTTP Server 2.4.49."}],
	  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","baseScore":7.5,"baseSeverity":"HIGH"}}]},
	  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/nvd" && strings.Contains(r.URL.RawQuery, "openssh"):
			w.Write(nvd)
		case r.URL.Path == "/nvd" && strings.Contains(r.URL.RawQuery, "http_server"):
			w.Write([]byte(apache))
		case r.URL.Path == "/nvd":
			http.NotFound(w, r)
		case r.URL.Path == "/kev.json":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-41773","dueDate":"2021-11-17","knownRansomwareCampaignUse":"Known"}]}`))
		case r.URL.Path == "/epss":
			w.Write([]byte(`{"data":[{"cve":"CVE-2021-41773","epss":"0.944","percentile":"0.999"},{"cve":"CVE-2024-6387","epss":"0.37","percentile":"0.97"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEndToEnd(t *testing.T) {
	sshPort, redisPort, webPort := serve(t, fakeSSH), serve(t, fakeRedis), serve(t, fakeWeb)
	srv := intelServer(t)
	allow, err := boundary.New([]string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	nvd := remote.NewNVD(srv.URL+"/nvd", "")
	nvd.Gap = time.Millisecond
	cache, _ := remote.NewCache(t.TempDir())
	d := probe.DefaultOptions()
	d.Ports = []int{sshPort, redisPort, webPort, 1} // port 1 is closed
	d.BannerTimeout = 500 * time.Millisecond
	res, err := Run(context.Background(), Options{
		Targets: []string{"127.0.0.1"}, Scope: allow, Discovery: d, NVD: nvd, Cache: cache,
		KEVURL: srv.URL + "/kev.json", EPSSURL: srv.URL + "/epss", HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Services) != 3 {
		t.Fatalf("found %d open services, want 3: %+v", len(res.Services), res.Services)
	}
	byID := map[string]types.Finding{}
	for _, f := range res.Findings {
		byID[f.CVE+f.Title] = f
	}
	apache, ok := byID["CVE-2021-41773CVE-2021-41773 in Apache HTTP Server 2.4.49"]
	if !ok || !apache.KEV || !apache.Ransomware || apache.EPSS != 0.944 || apache.KEVDue != "2021-11-17" {
		t.Fatalf("Apache CVE missing or not enriched: %+v\nall: %+v", apache, res.Findings)
	}
	if res.Findings[0].CVE != "CVE-2021-41773" {
		t.Errorf("known exploited CVE is not ranked first: %+v", res.Findings[0])
	}
	want := []string{"CVE-2024-6387", "Redis server without a password", "HTTP TRACE method enabled"}
	for _, w := range want {
		found := false
		for _, f := range res.Findings {
			if f.CVE == w || f.Title == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing finding %q", w)
		}
	}
}

func TestOutOfScopeIsRefusedBeforeAnyProbe(t *testing.T) {
	var hit atomic.Bool
	port := serve(t, func(net.Conn) { hit.Store(true) })
	allow, _ := boundary.New([]string{"192.0.2.0/24"}, nil)
	d := probe.DefaultOptions()
	d.Ports = []int{port}
	if _, err := Run(context.Background(), Options{Targets: []string{"127.0.0.1"}, Scope: allow, Discovery: d}); err == nil {
		t.Fatal("scanned a target outside the scope")
	}
	time.Sleep(50 * time.Millisecond)
	if hit.Load() {
		t.Fatal("a probe was sent before the scope check")
	}
}

func TestSkipList(t *testing.T) {
	port := serve(t, fakeSSH)
	allow, _ := boundary.New([]string{"127.0.0.0/30"}, nil)
	d := probe.DefaultOptions()
	d.Ports = []int{port}
	res, err := Run(context.Background(), Options{Targets: []string{"127.0.0.0/30"}, Skip: []string{"127.0.0.1"}, Scope: allow, Discovery: d})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range res.Services {
		if s.IP == "127.0.0.1" {
			t.Fatal("scanned a skipped address")
		}
	}
}
