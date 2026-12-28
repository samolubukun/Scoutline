package audits

import (
	"context"
	"strings"

	"scoutline/internal/types"
)

// webSecurityHeaders inspects HTTP response headers already captured during
// discovery (zero additional packets sent) and reports missing defensive
// browser headers or weak cookie flags.
func webSecurityHeaders(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if !isHTTP(s) {
		return nil
	}
	head, _ := splitHTTP(s.Banner, s.Body)
	lines := strings.Split(head, "\n")
	if len(lines) < 2 {
		return nil
	}
	headers := make(map[string][]string)
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		headers[lk] = append(headers[lk], strings.TrimSpace(v))
	}

	var out []types.Finding
	add := func(id, title string, sev types.Severity, cvss float64, evidence, fix string) {
		out = append(out, types.Finding{
			ID:          id,
			Title:       title,
			Severity:    sev,
			CVSS:        cvss,
			Confidence:  types.ConfidenceConfirmed,
			Evidence:    evidence,
			Remediation: fix,
		})
	}

	// Skip pure 3xx redirects and non-HTML API responses when judging browser document headers
	// (avoids noisy CSP/XFO findings on JSON/binary APIs like Docker Engine).
	isRedirect := strings.Contains(lines[0], " 301 ") || strings.Contains(lines[0], " 302 ") ||
		strings.Contains(lines[0], " 307 ") || strings.Contains(lines[0], " 308 ")
	ct := strings.ToLower(strings.Join(headers["content-type"], " "))
	isHTML := strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml")

	if !isRedirect && isHTML {
		if len(headers["x-content-type-options"]) == 0 {
			add("scoutline-hdr-xcto",
				"Missing X-Content-Type-Options header",
				types.SevInfo, 0,
				"response headers omit X-Content-Type-Options: nosniff",
				"Add X-Content-Type-Options: nosniff to prevent browsers from MIME-sniffing responses away from the declared content type.")
		}

		csp := strings.Join(headers["content-security-policy"], "; ")
		hasFrameAncestors := strings.Contains(strings.ToLower(csp), "frame-ancestors")
		if len(headers["x-frame-options"]) == 0 && !hasFrameAncestors {
			add("scoutline-hdr-clickjacking",
				"Missing clickjacking protection headers",
				types.SevLow, 4.3,
				"response omits both X-Frame-Options and CSP frame-ancestors",
				"Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY to prevent UI redressing.")
		}

		if len(headers["content-security-policy"]) == 0 {
			add("scoutline-hdr-csp",
				"Missing Content-Security-Policy header",
				types.SevInfo, 0,
				"response headers omit Content-Security-Policy",
				"Define a baseline Content-Security-Policy restricting script, object, and frame sources.")
		}

		if len(headers["referrer-policy"]) == 0 {
			add("scoutline-hdr-referrer",
				"Missing Referrer-Policy header",
				types.SevInfo, 0,
				"response headers omit Referrer-Policy",
				"Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer) to avoid leaking internal URLs to third-party origins.")
		}
	}

	// Inspect Set-Cookie flags across all responses (including redirects).
	missingSecure, missingHTTPOnly := 0, 0
	for _, sc := range headers["set-cookie"] {
		low := strings.ToLower(sc)
		if s.TLS != nil && !strings.Contains(low, "; secure") && !strings.Contains(low, ";secure") {
			missingSecure++
		}
		if !strings.Contains(low, "; httponly") && !strings.Contains(low, ";httponly") {
			missingHTTPOnly++
		}
	}
	if missingSecure > 0 {
		add("scoutline-cookie-no-secure",
			"HTTPS cookie missing Secure attribute",
			types.SevLow, 3.7,
			"one or more Set-Cookie headers over HTTPS omit the Secure flag",
			"Mark session and authentication cookies with the Secure attribute so browsers never transmit them over plain HTTP.")
	}
	if missingHTTPOnly > 0 {
		add("scoutline-cookie-no-httponly",
			"Cookie missing HttpOnly attribute",
			types.SevInfo, 0,
			"one or more Set-Cookie headers omit the HttpOnly flag",
			"Set the HttpOnly attribute on cookies that do not require client-side JavaScript access.")
	}

	return out
}
