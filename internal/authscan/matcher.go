package authscan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"scoutline/internal/types"
	"scoutline/internal/advisories/local"
)

// Source is the Source of every finding this package makes.
const Source = "scoutline-credscan"

// Match asks the database which CVEs apply to inv: distribution
// advisories for Linux and macOS, Microsoft's updates for Windows.
func Match(ctx context.Context, q local.Querier, inv *types.Inventory) ([]types.PackageVuln, error) {
	if q == nil {
		return nil, errors.New("no vulnerability database")
	}
	if inv.OS == "windows" {
		return q.WindowsVulns(ctx, inv)
	}
	return q.PackageVulns(ctx, inv)
}

var distroNames = map[string]string{
	"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "Red Hat Enterprise Linux", "rocky": "Rocky Linux",
	"almalinux": "AlmaLinux", "centos": "CentOS", "fedora": "Fedora", "alpine": "Alpine", "amzn": "Amazon Linux",
	"ol": "Oracle Linux", "sles": "SUSE Linux Enterprise", "opensuse-leap": "openSUSE Leap", "macos": "macOS",
}

// distroLabel names the system the way advisories do: "Ubuntu 22.04".
func distroLabel(inv *types.Inventory) string {
	if inv.OS == "windows" {
		return strings.TrimSpace(or(inv.WindowsProduct, "Windows") + " " + inv.WindowsDisplayVersion)
	}
	name := distroNames[inv.DistroID]
	if name == "" {
		name = or(inv.DistroID, inv.OS)
	}
	return strings.TrimSpace(name + " " + inv.VersionID)
}

// severity is the CVSS rating, else the advisory's own (Red Hat and its
// rebuilds say Critical, Important, Moderate or Low), else medium: the
// distribution fixed it, so it is worth an update.
func severity(v types.PackageVuln) types.Severity {
	if v.CVSS > 0 {
		return types.SeverityFromCVSS(v.CVSS)
	}
	switch strings.ToLower(strings.TrimSpace(v.Severity)) {
	case "critical":
		return types.SevCritical
	case "important", "high":
		return types.SevHigh
	case "moderate", "medium":
		return types.SevMedium
	case "low", "negligible":
		return types.SevLow
	}
	return types.SevMedium
}

func remediation(inv *types.Inventory, v types.PackageVuln) string {
	if inv.OS == "windows" {
		switch {
		case strings.HasPrefix(strings.ToUpper(v.Fixed), "KB"):
			return fmt.Sprintf("Install %s or a later cumulative update for %s", v.Fixed, distroLabel(inv))
		case v.Fixed != "":
			return fmt.Sprintf("Update %s to %s or later", v.Package, v.Fixed)
		}
		return "Install the latest security updates for " + v.Package
	}
	s := "Upgrade " + v.Package
	if v.Fixed != "" {
		s += " to " + v.Fixed + " or later"
	}
	if v.Advisory != "" {
		s += " (" + v.Advisory + ")"
	}
	return s
}

// Findings makes one finding per CVE per package: host-level (port 0),
// with confidence "package", since the installed version itself was read.
func Findings(inv *types.Inventory, vulns []types.PackageVuln, now time.Time) []types.Finding {
	if inv == nil {
		return nil
	}
	host := or(inv.Host, inv.IP)
	label := distroLabel(inv)
	seen := map[string]bool{}
	var out []types.Finding
	for _, v := range vulns {
		if v.CVE == "" || v.Package == "" {
			continue
		}
		id := fmt.Sprintf("%s:0:%s:%s", or(inv.IP, host), v.CVE, v.Package)
		if seen[id] {
			continue
		}
		seen[id] = true
		ev := fmt.Sprintf("%s %s is installed", v.Package, v.Installed)
		if v.Fixed != "" {
			ev += "; fixed in " + v.Fixed
		}
		if v.Source != "" {
			ev += " (" + v.Source + " advisories)"
		}
		out = append(out, types.Finding{
			ID:          id,
			Host:        host,
			IP:          inv.IP,
			Port:        0,
			Title:       fmt.Sprintf("%s in %s (%s)", v.CVE, v.Package, label),
			CVE:         v.CVE,
			Severity:    severity(v),
			CVSS:        v.CVSS,
			Confidence:  types.ConfidencePackage,
			Product:     v.Package,
			Version:     v.Installed,
			Evidence:    ev,
			Remediation: remediation(inv, v),
			Source:      Source,
			FirstSeen:   now.UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Settle lets what was read on a host overrule what its banners
// suggested. For the inventory's host (matched by IP), a network finding
// marked version_only (a distribution build whose banner version looks
// affected, but which may carry a backported fix) is dropped when its CVE
// is not among vulns: the installed packages show it fixed or not
// applicable. Every other finding is kept unchanged: other hosts, findings
// of any other confidence (version, confirmed, package), and findings with
// no CVE.
//
// Call it only with vulns from a successful Match of this inventory, for a
// system the database has advisories for: an empty answer then means
// "nothing applies", not "nothing known". An inventory with no packages
// (and, for Windows, no build) settles nothing.
func Settle(network []types.Finding, inv *types.Inventory, vulns []types.PackageVuln) []types.Finding {
	if inv == nil || inv.IP == "" || (len(inv.Packages) == 0 && inv.WindowsBuild == "") {
		return network
	}
	applies := map[string]bool{}
	for _, v := range vulns {
		applies[strings.ToUpper(v.CVE)] = true
	}
	out := make([]types.Finding, 0, len(network))
	for _, f := range network {
		if (f.IP == inv.IP || f.IP == "" && f.Host == inv.IP) && f.Confidence == types.ConfidenceVersionOnly && f.CVE != "" && !applies[strings.ToUpper(f.CVE)] {
			continue
		}
		out = append(out, f)
	}
	return out
}
