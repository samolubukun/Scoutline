package audits

import (
	"context"
	"errors"
	"testing"
	"time"

	"scoutline/internal/types"
)

func TestWebSecurityHeaders(t *testing.T) {
	// Missing headers and insecure cookie over HTTPS.
	svc := &types.Service{
		IP:     "10.0.0.5",
		Host:   "web.example",
		Port:   443,
		TLS:    &types.TLSInfo{Version: "TLS 1.3"},
		Banner: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n<html>ok</html>",
	}
	fs := webSecurityHeaders(context.Background(), svc, Env{})
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	for _, want := range []string{
		"scoutline-hdr-xcto",
		"scoutline-hdr-clickjacking",
		"scoutline-hdr-csp",
		"scoutline-hdr-referrer",
		"scoutline-cookie-no-secure",
		"scoutline-cookie-no-httponly",
	} {
		if !ids[want] {
			t.Fatalf("expected finding %s, got %+v", want, ids)
		}
	}

	// Well-configured HTTPS response produces zero findings (CSP frame-ancestors satisfies clickjacking).
	clean := &types.Service{
		IP:   "10.0.0.5",
		Host: "web.example",
		Port: 443,
		TLS:  &types.TLSInfo{Version: "TLS 1.3"},
		Banner: "HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/html\r\n" +
			"X-Content-Type-Options: nosniff\r\n" +
			"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n" +
			"Referrer-Policy: no-referrer\r\n" +
			"Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\r\n\r\n",
	}
	if got := webSecurityHeaders(context.Background(), clean, Env{}); len(got) != 0 {
		t.Fatalf("expected 0 findings on hardened headers, got %+v", got)
	}
}

type fakeDNS struct {
	txts   map[string][]string
	cnames map[string]string
	hosts  map[string][]string
}

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	v, ok := f.txts[name]
	if !ok {
		return nil, errors.New("not found")
	}
	return v, nil
}

func (f fakeDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	v, ok := f.cnames[host]
	if !ok {
		return "", errors.New("no cname")
	}
	return v, nil
}

func (f fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	v, ok := f.hosts[host]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	return v, nil
}

func TestCheckDomainsEmailAndDanglingCNAME(t *testing.T) {
	now := time.Now().UTC()
	dns := fakeDNS{
		txts: map[string][]string{
			"bad.example":         {"v=spf1 +all"},
			"_dmarc.bad.example":  {"v=DMARC1; p=none"},
			"good.example":        {"v=spf1 include:_spf.good.example -all"},
			"_dmarc.good.example": {"v=DMARC1; p=reject"},
			"dup.example":         {"v=spf1 -all", "v=spf1 ~all"},
			"none.example":        {"v=spf1 ~all"},
		},
		cnames: map[string]string{
			"dangling.example": "abandoned.herokuapp.com.",
			"live.example":     "ok.github.io.",
		},
		hosts: map[string][]string{
			"ok.github.io": {"185.199.108.153"},
		},
	}

	got := CheckDomains(context.Background(), []string{
		"bad.example", "good.example", "dup.example", "none.example",
		"dangling.example", "live.example", "*.wildcard.example", "10.0.0.1", "127.0.0.0/30", "localhost",
	}, dns, now)

	ids := map[string]bool{}
	for _, f := range got {
		ids[f.ID] = true
	}
	for _, want := range []string{
		"bad.example:0:scoutline-dns-spf-permissive",
		"bad.example:0:scoutline-dns-dmarc-none",
		"dup.example:0:scoutline-dns-spf-multiple",
		"none.example:0:scoutline-dns-dmarc-missing",
		"dangling.example:0:scoutline-dns-dangling-cname",
	} {
		if !ids[want] {
			t.Fatalf("missing expected finding %s in %+v", want, ids)
		}
	}
	if ids["127.0.0.0/30:0:scoutline-dns-dmarc-missing"] || ids["localhost:0:scoutline-dns-dmarc-missing"] {
		t.Fatalf("CIDR or localhost should be skipped: %+v", ids)
	}
	if ids["good.example:0:scoutline-dns-spf-missing"] || ids["good.example:0:scoutline-dns-dmarc-missing"] || ids["live.example:0:scoutline-dns-dangling-cname"] {
		t.Fatalf("unexpected false positive in %+v", ids)
	}
}
