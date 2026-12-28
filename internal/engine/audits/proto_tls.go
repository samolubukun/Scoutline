package audits

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	"scoutline/internal/types"
)

func tlsDial(ctx context.Context, s *types.Service, env Env, cfg *tls.Config) (*tls.ConnectionState, error) {
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if s.Host != "" && s.Host != s.IP {
		cfg.ServerName = s.Host
	}
	cfg.InsecureSkipVerify = true //nolint:gosec // inspection only
	tc := tls.Client(c, cfg)
	hctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, err
	}
	st := tc.ConnectionState()
	return &st, nil
}

func tlsOldAccepted(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if s.TLS == nil || s.Protocol == "udp" {
		return nil
	}
	switch s.TLS.Version {
	case "TLS 1.0", "TLS 1.1", "SSLv3":
		return nil // scoutline-tls-old already reports it
	}
	var accepted []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		var suites []uint16
		for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			suites = append(suites, c.ID)
		}
		//nolint:gosec // offering old versions is the test
		if st, err := tlsDial(ctx, s, env, &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: suites}); err == nil && st.Version == v {
			accepted = append(accepted, tls.VersionName(v))
		}
	}
	if len(accepted) == 0 {
		return nil
	}
	return finding(types.SevMedium, 4.3, "the server completed handshakes with "+strings.Join(accepted, " and "),
		"Allow TLS 1.2 and 1.3 only; TLS 1.0 and 1.1 are deprecated (RFC 8996).")
}

func tlsWeakCipher(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if s.TLS == nil || s.Protocol == "udp" {
		return nil
	}
	var rc4, des []uint16
	for _, c := range tls.InsecureCipherSuites() {
		switch {
		case strings.Contains(c.Name, "RC4"):
			rc4 = append(rc4, c.ID)
		case strings.Contains(c.Name, "3DES"):
			des = append(des, c.ID)
		}
	}
	var got []string
	var cve string
	for _, set := range [][]uint16{des, rc4} {
		//nolint:gosec // offering weak suites is the test
		if st, err := tlsDial(ctx, s, env, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: set}); err == nil {
			name := tls.CipherSuiteName(st.CipherSuite)
			got = append(got, name)
			if strings.Contains(name, "3DES") {
				cve = "CVE-2016-2183"
			} else if cve == "" {
				cve = "CVE-2013-2566"
			}
		}
	}
	if len(got) == 0 {
		return nil
	}
	f := finding(types.SevMedium, 5.9, "the server accepted "+strings.Join(got, ", "),
		"Turn RC4 and 3DES cipher suites off; offer AES-GCM and ChaCha20-Poly1305 suites only.")
	f[0].CVE = cve
	return f
}

func tlsSelfSigned(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.TLS == nil || !s.TLS.SelfSigned {
		return nil
	}
	return finding(types.SevLow, 4.0, "certificate "+s.TLS.Subject+" is signed by its own key",
		"Use a certificate from your internal or a public certificate authority, so clients can tell this server from an impostor.")
}

func tlsUntrusted(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.TLS == nil || s.TLS.Trusted || s.TLS.SelfSigned || s.TLS.SigAlg == "" {
		return nil
	}
	return finding(types.SevLow, 4.0, "certificate "+s.TLS.Subject+" issued by "+s.TLS.Issuer+" does not verify against the scanner's trusted roots for this name",
		"Install a certificate from a trusted authority that names this host, with its full chain. If an internal authority issued it, add that authority to the scanning computer's trust store to silence this finding.")
}

func tlsWeakSignature(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.TLS == nil || s.TLS.SelfSigned {
		return nil
	}
	a := strings.ToUpper(s.TLS.SigAlg)
	if !strings.Contains(a, "SHA1") && !strings.Contains(a, "MD5") && !strings.Contains(a, "MD2") {
		return nil
	}
	return finding(types.SevMedium, 5.3, "certificate signature algorithm: "+s.TLS.SigAlg,
		"Reissue the certificate with a SHA-256 (or stronger) signature.")
}

func tlsWeakKey(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.TLS == nil || s.TLS.KeyType != "RSA" || s.TLS.KeyBits == 0 || s.TLS.KeyBits >= 2048 {
		return nil
	}
	return finding(types.SevMedium, 5.3, fmt.Sprintf("certificate public key: RSA %d bits", s.TLS.KeyBits),
		"Reissue the certificate with an RSA key of at least 2048 bits, or an ECDSA key.")
}
