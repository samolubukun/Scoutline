package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"scoutline/internal/engine/signatures"
	"scoutline/internal/advisories/remote"
	"scoutline/internal/types"
)

type fakeLocal struct {
	cves map[string][]remote.CVE
	pkgs func(inv *types.Inventory) ([]types.PackageVuln, error)
	inv  *types.Inventory
}

func (f *fakeLocal) ProductCVEs(_ context.Context, _, vendor, product string) ([]remote.CVE, error) {
	return f.cves[vendor+":"+product], nil
}
func (f *fakeLocal) KEV(string) (remote.KEVEntry, bool)   { return remote.KEVEntry{}, false }
func (f *fakeLocal) EPSS(string) (remote.EPSSScore, bool) { return remote.EPSSScore{}, false }
func (f *fakeLocal) PackageVulns(_ context.Context, inv *types.Inventory) ([]types.PackageVuln, error) {
	f.inv = inv
	return f.pkgs(inv)
}

func identified(banner string) types.Service {
	s := types.Service{Host: "h", IP: "192.0.2.1", Port: 22, Protocol: "tcp", Banner: banner}
	signatures.Identify(&s)
	return s
}

func TestSSHBannerMatchesDistributionPackages(t *testing.T) {
	upstream := []remote.CVE{{ID: "CVE-2023-38408", CVSS: 9.8, Criteria: []remote.Criterion{{EndExcl: "9.3", Vulnerable: true}}}}
	local := &fakeLocal{
		cves: map[string][]remote.CVE{"openbsd:openssh": upstream},
		pkgs: func(*types.Inventory) ([]types.PackageVuln, error) {
			return []types.PackageVuln{{CVE: "CVE-2024-6387", Package: "openssh", Installed: "1:8.9p1-3ubuntu0.6", Fixed: "1:8.9p1-3ubuntu0.10", Advisory: "USN-6859-1", CVSS: 8.1}}, nil
		},
	}
	s := identified("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
	fs, err := matchCVEs(context.Background(), local, nil, nil, []types.Service{s}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if local.inv == nil || local.inv.DistroID != "ubuntu" || local.inv.VersionID != "22.04" || local.inv.Packages[0].Version != "1:8.9p1-3ubuntu0.6" {
		t.Fatalf("inventory: %+v", local.inv)
	}
	if len(fs) != 1 || fs[0].CVE != "CVE-2024-6387" || fs[0].Confidence != types.ConfidencePackage {
		t.Fatalf("want only the package finding (upstream ranges skipped), got %+v", fs)
	}

	// Without synced advisories, upstream matching runs, marked version only.
	local.pkgs = func(*types.Inventory) ([]types.PackageVuln, error) { return nil, errors.New("not synced") }
	fs, _ = matchCVEs(context.Background(), local, nil, nil, []types.Service{s}, time.Now())
	if len(fs) != 1 || fs[0].CVE != "CVE-2023-38408" || fs[0].Confidence != types.ConfidenceVersionOnly {
		t.Fatalf("fallback: %+v", fs)
	}
}

func TestComponentsAreMatched(t *testing.T) {
	local := &fakeLocal{cves: map[string][]remote.CVE{
		"php:php":            {{ID: "CVE-2024-4577", CVSS: 9.8, Criteria: []remote.Criterion{{StartIncl: "8.1.0", EndExcl: "8.1.29", Vulnerable: true}}}},
		"apache:http_server": nil,
	}, pkgs: func(*types.Inventory) ([]types.PackageVuln, error) { return nil, nil }}
	s := types.Service{Host: "h", IP: "192.0.2.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Win64) PHP/8.1.10\r\n\r\n"}
	signatures.Identify(&s)
	fs, err := matchCVEs(context.Background(), local, nil, nil, []types.Service{s}, time.Now())
	if err != nil || len(fs) != 1 || fs[0].CVE != "CVE-2024-4577" || fs[0].Product != "PHP" || fs[0].Version != "8.1.10" {
		t.Fatalf("got %v %+v", err, fs)
	}
}

func TestHostOSAndEndOfLife(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	ssh := identified("SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7")
	web := types.Service{Host: "h", IP: "192.0.2.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.29 (Ubuntu)\r\n"}
	signatures.Identify(&web)
	smb := types.Service{Host: "w", IP: "192.0.2.2", Port: 445, OS: "Windows 7 or Server 2008 R2", Facts: map[string]string{"windows.build": "6.1.7601"}}
	hosts, fs := hostOS([]types.Service{web, ssh, smb}, now)
	if len(hosts) != 2 || hosts[0].OS != "Ubuntu 18.04" || hosts[0].OSSource != "ssh banner" || hosts[1].OSSource != "smb" {
		t.Fatalf("hosts: %+v", hosts)
	}
	if len(fs) != 2 || fs[0].ID != "h:22:scoutline-eol-os" || fs[1].ID != "w:445:scoutline-eol-os" {
		t.Fatalf("findings: %+v", fs)
	}
}
