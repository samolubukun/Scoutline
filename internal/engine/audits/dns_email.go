package audits

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"scoutline/internal/types"
)

// DNSResolver abstracts stdlib DNS lookups for testing.
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

type stdDNSResolver struct{ r net.Resolver }

func (d stdDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return d.r.LookupTXT(ctx, name)
}

func (d stdDNSResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return d.r.LookupCNAME(ctx, host)
}

func (d stdDNSResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return d.r.LookupHost(ctx, host)
}

// Known hosting/PaaS suffixes frequently associated with dangling CNAME takeover risk.
var takeoverSuffixes = []string{
	".github.io",
	".herokuapp.com",
	".azurewebsites.net",
	".cloudapp.net",
	".s3.amazonaws.com",
	".s3-website",
	".elasticbeanstalk.com",
	".netlify.app",
	".vercel.app",
	".fastly.net",
	".pantheonsite.io",
}

// CheckDomains runs non-destructive DNS & email posture checks (SPF, DMARC,
// and dangling CNAME detection) against exact domain names.
func CheckDomains(ctx context.Context, domains []string, resolver DNSResolver, now time.Time) []types.Finding {
	if len(domains) == 0 {
		return nil
	}
	if resolver == nil {
		resolver = stdDNSResolver{}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	seen := map[string]bool{}
	var out []types.Finding
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" || strings.HasPrefix(d, "*.") || strings.Contains(d, "/") || strings.Contains(d, ":") || d == "localhost" || net.ParseIP(d) != nil || seen[d] {
			continue
		}
		seen[d] = true
		if ctx.Err() != nil {
			return out
		}
		out = append(out, checkSPF(ctx, resolver, d, now)...)
		out = append(out, checkDMARC(ctx, resolver, d, now)...)
		out = append(out, checkDanglingCNAME(ctx, resolver, d, now)...)
	}
	return out
}

func dnsFinding(domain, id, title string, sev types.Severity, cvss float64, evidence, fix string, now time.Time) types.Finding {
	return types.Finding{
		ID:          fmt.Sprintf("%s:0:%s", domain, id),
		Host:        domain,
		Port:        0,
		Protocol:    "dns",
		Title:       title,
		Severity:    sev,
		CVSS:        cvss,
		Confidence:  types.ConfidenceConfirmed,
		Source:      "scoutline-dns",
		Evidence:    evidence,
		Remediation: fix,
		FirstSeen:   now,
	}
}

func checkSPF(ctx context.Context, r DNSResolver, domain string, now time.Time) []types.Finding {
	txts, err := r.LookupTXT(ctx, domain)
	if err != nil {
		return nil
	}
	var spf []string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			spf = append(spf, strings.TrimSpace(t))
		}
	}
	if len(spf) == 0 {
		return []types.Finding{dnsFinding(domain, "scoutline-dns-spf-missing",
			"Domain missing SPF record",
			types.SevLow, 4.3,
			"no v=spf1 TXT record published for "+domain,
			"Publish a single SPF TXT record authorizing only legitimate mail senders and ending with -all (or ~all during rollout).",
			now)}
	}
	if len(spf) > 1 {
		return []types.Finding{dnsFinding(domain, "scoutline-dns-spf-multiple",
			"Domain publishes multiple SPF records",
			types.SevMedium, 5.0,
			fmt.Sprintf("found %d v=spf1 TXT records (RFC 7208 permits exactly one)", len(spf)),
			"Merge all SPF mechanisms into a single v=spf1 TXT record to avoid PermError validation failures.",
			now)}
	}
	rec := strings.ToLower(spf[0])
	if strings.Contains(rec, "+all") || strings.Contains(rec, " ?all") {
		return []types.Finding{dnsFinding(domain, "scoutline-dns-spf-permissive",
			"Permissive SPF policy",
			types.SevMedium, 5.3,
			"SPF record allows unauthorized senders: "+spf[0],
			"Replace +all or ?all with -all once all legitimate outbound mail servers are enumerated.",
			now)}
	}
	return nil
}

func checkDMARC(ctx context.Context, r DNSResolver, domain string, now time.Time) []types.Finding {
	name := "_dmarc." + domain
	txts, err := r.LookupTXT(ctx, name)
	if err != nil {
		return []types.Finding{dnsFinding(domain, "scoutline-dns-dmarc-missing",
			"Domain missing DMARC record",
			types.SevLow, 4.3,
			"no TXT record found at "+name,
			"Publish a DMARC TXT record at _dmarc."+domain+" starting with v=DMARC1; p=none; rua=mailto:dmarc@"+domain+", then tighten to quarantine/reject.",
			now)}
	}
	for _, t := range txts {
		low := strings.ToLower(strings.TrimSpace(t))
		if !strings.HasPrefix(low, "v=dmarc1") {
			continue
		}
		if strings.Contains(low, "p=none") {
			return []types.Finding{dnsFinding(domain, "scoutline-dns-dmarc-none",
				"DMARC policy set to monitor-only (p=none)",
				types.SevInfo, 0,
				"DMARC policy does not quarantine or reject spoofed mail: "+strings.TrimSpace(t),
				"Review DMARC aggregate reports and advance policy to p=quarantine or p=reject once legitimate senders align.",
				now)}
		}
		return nil
	}
	return []types.Finding{dnsFinding(domain, "scoutline-dns-dmarc-missing",
		"Domain missing valid DMARC record",
		types.SevLow, 4.3,
		"TXT records exist at "+name+" but none start with v=DMARC1",
		"Ensure _dmarc."+domain+" publishes a valid record starting with v=DMARC1.",
		now)}
}

func checkDanglingCNAME(ctx context.Context, r DNSResolver, domain string, now time.Time) []types.Finding {
	cname, err := r.LookupCNAME(ctx, domain)
	if err != nil {
		return nil
	}
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
	if target == "" || target == domain {
		return nil
	}
	// Only flag when target itself fails to resolve.
	if addrs, err := r.LookupHost(ctx, target); err == nil && len(addrs) > 0 {
		return nil
	}
	matchedSuffix := ""
	for _, s := range takeoverSuffixes {
		if strings.HasSuffix(target, s) || strings.Contains(target, s) {
			matchedSuffix = s
			break
		}
	}
	if matchedSuffix != "" {
		return []types.Finding{dnsFinding(domain, "scoutline-dns-dangling-cname",
			"Potential dangling CNAME (subdomain takeover risk)",
			types.SevHigh, 7.5,
			fmt.Sprintf("%s points to %s (%s), which does not resolve", domain, target, matchedSuffix),
			"Remove the stale CNAME record immediately or reclaim the target service on the cloud provider to prevent hijacking.",
			now)}
	}
	return []types.Finding{dnsFinding(domain, "scoutline-dns-dangling-cname",
		"Dangling CNAME record does not resolve",
		types.SevLow, 3.7,
		fmt.Sprintf("%s points to %s, which returned no address", domain, target),
		"Remove unused CNAME records or restore the target DNS record.",
		now)}
}
