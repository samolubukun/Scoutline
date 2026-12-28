package audits

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"scoutline/internal/types"
)

func isSSH(s *types.Service) bool { return strings.HasPrefix(s.Banner, "SSH-") }

func sshV1(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if !strings.HasPrefix(s.Banner, "SSH-1.") {
		return nil
	}
	return finding(types.SevHigh, 7.4, "banner: "+firstLine(s.Banner),
		"Turn SSH protocol 1 off (OpenSSH: Protocol 2); version 1 has design flaws that let attackers read and change sessions.")
}

// sshAlgorithms reads the server's KEXINIT once per service and keeps the
// lists as facts for the SSH checks.
func sshAlgorithms(ctx context.Context, s *types.Service, env Env) (kex, hostkey, ciphers, macs []string, ok bool) {
	if !isSSH(s) || s.Protocol == "udp" {
		return nil, nil, nil, nil, false
	}
	if s.Fact("ssh.kex") == "" {
		k, h, c, m, err := readKEXINIT(ctx, s, env)
		if err != nil {
			s.SetFact("ssh.kex", "-")
			return nil, nil, nil, nil, false
		}
		s.SetFact("ssh.kex", strings.Join(k, ","))
		s.SetFact("ssh.hostkey", strings.Join(h, ","))
		s.SetFact("ssh.ciphers", strings.Join(c, ","))
		s.SetFact("ssh.macs", strings.Join(m, ","))
	}
	if s.Fact("ssh.kex") == "-" {
		return nil, nil, nil, nil, false
	}
	split := func(k string) []string { return strings.Split(s.Fact(k), ",") }
	return split("ssh.kex"), split("ssh.hostkey"), split("ssh.ciphers"), split("ssh.macs"), true
}

// readKEXINIT exchanges identification strings and reads the server's
// algorithm offer, then closes the connection: no key exchange happens.
func readKEXINIT(ctx context.Context, s *types.Service, env Env) (kex, hostkey, ciphers, macs []string, err error) {
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer c.Close()
	r := bufio.NewReader(c)
	for i := 0; ; i++ {
		line, err := r.ReadString('\n')
		if err != nil || i > 20 {
			return nil, nil, nil, nil, fmt.Errorf("no SSH identification")
		}
		if strings.HasPrefix(line, "SSH-") {
			break
		}
	}
	if _, err := c.Write([]byte("SSH-2.0-scoutline_scanner\r\n")); err != nil {
		return nil, nil, nil, nil, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, nil, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 2 || n > 64<<10 {
		return nil, nil, nil, nil, fmt.Errorf("bad packet")
	}
	pkt := make([]byte, n-1)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, nil, nil, nil, err
	}
	lists, ok := parseKEXINIT(pkt[:len(pkt)-int(hdr[4])])
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("bad KEXINIT")
	}
	return lists[0], lists[1], append(lists[2], lists[3]...), append(lists[4], lists[5]...), nil
}

func parseKEXINIT(p []byte) ([][]string, bool) {
	if len(p) < 17 || p[0] != 20 {
		return nil, false
	}
	p = p[17:]
	var out [][]string
	for i := 0; i < 6; i++ {
		if len(p) < 4 {
			return nil, false
		}
		l := binary.BigEndian.Uint32(p)
		if int(l) > len(p)-4 {
			return nil, false
		}
		var names []string
		for _, n := range strings.Split(string(p[4:4+l]), ",") {
			if n = types.Printable(n); n != "" {
				names = append(names, n)
			}
		}
		out = append(out, names)
		p = p[4+l:]
	}
	return out, true
}

func sshWeak(kind string) func(context.Context, *types.Service, Env) []types.Finding {
	return func(ctx context.Context, s *types.Service, env Env) []types.Finding {
		kex, hostkey, ciphers, macs, ok := sshAlgorithms(ctx, s, env)
		if !ok {
			return nil
		}
		var weak []string
		pick := func(list []string, bad func(string) bool) {
			seen := map[string]bool{}
			for _, a := range list {
				if bad(a) && !seen[a] {
					seen[a] = true
					weak = append(weak, a)
				}
			}
		}
		switch kind {
		case "kex":
			pick(kex, func(a string) bool {
				return a == "diffie-hellman-group1-sha1" || a == "diffie-hellman-group-exchange-sha1" ||
					a == "diffie-hellman-group14-sha1" || strings.HasPrefix(a, "gss-group1-sha1-") || strings.HasPrefix(a, "gss-gex-sha1-")
			})
			if len(weak) > 0 {
				return finding(types.SevMedium, 5.3, "weak key exchange offered: "+strings.Join(weak, ", "),
					"Remove SHA-1 and 1024-bit Diffie-Hellman key exchange (OpenSSH: KexAlgorithms); offer curve25519-sha256 and diffie-hellman-group16-sha512 or newer.")
			}
		case "cipher":
			pick(ciphers, func(a string) bool {
				return a == "none" || strings.HasPrefix(a, "arcfour") || strings.HasSuffix(a, "-cbc") || strings.HasSuffix(a, "-cbc@lysator.liu.se")
			})
			if len(weak) > 0 {
				return finding(types.SevMedium, 4.3, "weak encryption offered: "+strings.Join(weak, ", "),
					"Offer only AEAD and CTR ciphers (OpenSSH: Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr).")
			}
		case "mac":
			pick(macs, func(a string) bool {
				return a == "none" || strings.Contains(a, "md5") || strings.Contains(a, "-96") || strings.HasPrefix(a, "umac-64")
			})
			if len(weak) > 0 {
				return finding(types.SevLow, 2.6, "weak MACs offered: "+strings.Join(weak, ", "),
					"Offer only SHA-2 encrypt-then-MAC algorithms (OpenSSH: MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com).")
			}
		case "hostkey":
			pick(hostkey, func(a string) bool { return a == "ssh-dss" })
			if len(weak) > 0 {
				return finding(types.SevMedium, 5.3, "host key algorithms offered include ssh-dss",
					"Remove the DSA host key and use Ed25519 or RSA 3072-bit keys (OpenSSH: HostKeyAlgorithms).")
			}
		}
		return nil
	}
}

// sshTerrapin flags servers open to CVE-2023-48795: they offer
// ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC MAC, and do
// not offer the strict key exchange that fixes it.
func sshTerrapin(ctx context.Context, s *types.Service, env Env) []types.Finding {
	kex, _, ciphers, macs, ok := sshAlgorithms(ctx, s, env)
	if !ok {
		return nil
	}
	for _, k := range kex {
		if k == "kex-strict-s-v00@openssh.com" {
			return nil
		}
	}
	has := func(list []string, f func(string) bool) bool {
		for _, a := range list {
			if f(a) {
				return true
			}
		}
		return false
	}
	chacha := has(ciphers, func(a string) bool { return a == "chacha20-poly1305@openssh.com" })
	cbcEtm := has(ciphers, func(a string) bool { return strings.HasSuffix(a, "-cbc") }) &&
		has(macs, func(a string) bool { return strings.HasSuffix(a, "-etm@openssh.com") })
	if !chacha && !cbcEtm {
		return nil
	}
	ev := "offers chacha20-poly1305@openssh.com without strict key exchange"
	if !chacha {
		ev = "offers CBC ciphers with encrypt-then-MAC without strict key exchange"
	}
	f := finding(types.SevMedium, 5.9, ev,
		"Update the SSH server (OpenSSH 9.6 or later adds strict key exchange), or remove chacha20-poly1305 and *-etm MACs until you can.")
	f[0].CVE = "CVE-2023-48795"
	return f
}
