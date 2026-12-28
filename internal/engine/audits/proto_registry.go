package audits

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"scoutline/internal/types"
)

// protocolChecks speak a service's own protocol, as far as its opening
// handshake, or read what discovery's probes recorded. None logs in with
// a password, changes anything or exploits anything.
var protocolChecks = []Check{
	// SSH
	{ID: "scoutline-ssh-v1", Title: "SSH protocol version 1 offered", Run: sshV1},
	{ID: "scoutline-ssh-weak-kex", Title: "SSH server offers weak key exchange algorithms", Active: true, Run: sshWeak("kex")},
	{ID: "scoutline-ssh-weak-cipher", Title: "SSH server offers weak encryption algorithms", Active: true, Run: sshWeak("cipher")},
	{ID: "scoutline-ssh-weak-mac", Title: "SSH server offers weak MAC algorithms", Active: true, Run: sshWeak("mac")},
	{ID: "scoutline-ssh-weak-hostkey", Title: "SSH server offers a DSA host key", Active: true, Run: sshWeak("hostkey")},
	{ID: "scoutline-ssh-terrapin", Title: "SSH prefix truncation (Terrapin)", Active: true, Run: sshTerrapin},
	// TLS
	{ID: "scoutline-tls-old-accepted", Title: "Server accepts TLS 1.0 or 1.1", Active: true, Run: tlsOldAccepted},
	{ID: "scoutline-tls-weak-cipher", Title: "Server accepts RC4 or 3DES cipher suites", Active: true, Run: tlsWeakCipher},
	{ID: "scoutline-tls-self-signed", Title: "Self-signed TLS certificate", Run: tlsSelfSigned},
	{ID: "scoutline-tls-untrusted", Title: "TLS certificate not trusted", Run: tlsUntrusted},
	{ID: "scoutline-tls-weak-signature", Title: "TLS certificate signed with SHA-1 or MD5", Run: tlsWeakSignature},
	{ID: "scoutline-tls-weak-key", Title: "TLS certificate with a short RSA key", Run: tlsWeakKey},
	// Windows file sharing and remote desktop
	{ID: "scoutline-smb-signing", Title: "SMB signing not required", Run: factIs("smb.signing", "not-required", types.SevMedium, 5.3,
		"the server's SMB 2 negotiation answer does not require signing",
		"Require SMB signing (Group Policy: Microsoft network server: Digitally sign communications (always)); without it, attackers on the network can relay NTLM logins to this host.")},
	{ID: "scoutline-smbv1", Title: "SMB version 1 enabled", Active: true, Run: smbV1},
	{ID: "scoutline-rdp-no-nla", Title: "Remote Desktop without Network Level Authentication", Run: factIs("rdp.nla", "not-required", types.SevMedium, 5.3,
		"the server accepted a Remote Desktop connection that does not use Network Level Authentication",
		"Require Network Level Authentication for Remote Desktop; without it, anyone can reach the Windows sign-in screen and pre-authentication flaws such as BlueKeep.")},
	{ID: "scoutline-vnc-no-auth", Title: "VNC server without authentication", Active: true, Run: vncNoAuth},
	{ID: "scoutline-x11-open", Title: "X11 server accepts anyone", Run: factIs("x11.access", "open", types.SevHigh, 7.5,
		"the X server accepted a connection without credentials",
		"Turn off TCP listening for X (-nolisten tcp) or restrict it with xhost; an open X server lets anyone read keystrokes and the screen.")},
	// Databases and brokers
	{ID: "scoutline-mongodb-noauth", Title: "MongoDB without authentication", Active: true, Run: mongoNoAuth},
	{ID: "scoutline-memcached-exposed", Title: "Memcached reachable without authentication", Run: memcachedExposed},
	{ID: "scoutline-zookeeper-exposed", Title: "ZooKeeper answers without authentication", Run: zookeeperExposed},
	{ID: "scoutline-mqtt-anonymous", Title: "MQTT broker accepts anonymous clients", Run: factIs("mqtt.connack", "0", types.SevMedium, 6.5,
		"the broker accepted a CONNECT without a user name or password",
		"Turn off anonymous access (Mosquitto: allow_anonymous false) and require passwords or client certificates.")},
	{ID: "scoutline-rsync-modules", Title: "rsync lists modules to anyone", Active: true, Run: rsyncModules},
	{ID: "scoutline-ftp-anonymous", Title: "Anonymous FTP login allowed", Active: true, Run: ftpAnonymous},
	{ID: "scoutline-r-services", Title: "rexec, rlogin or rsh exposed", Run: rServices},
	// UDP services
	{ID: "scoutline-dns-open-resolver", Title: "DNS server answers recursive queries from anywhere", Run: publicFact("dns.recursion", "available", types.SevMedium, 5.0,
		"the server offered recursion to the scanner from a public address",
		"Allow recursion only for your own networks (BIND: allow-recursion); open resolvers are used in reflection attacks.")},
	{ID: "scoutline-ntp-mode6", Title: "NTP server answers mode 6 queries", Run: publicFact("ntp.mode6", "answered", types.SevMedium, 5.0,
		"the server answered a mode 6 READVAR query",
		"Restrict queries (ntpd: restrict default noquery) or move to chrony; mode 6 answers can be used in reflection attacks and reveal the server's version.")},
	{ID: "scoutline-ssdp-exposed", Title: "UPnP SSDP answers from the internet", Run: publicFact("ssdp", "answered", types.SevMedium, 5.0,
		"the device answered a unicast SSDP M-SEARCH on a public address",
		"Block UDP 1900 from the internet and turn UPnP off on internet-facing interfaces; SSDP is used in reflection attacks.")},
	{ID: "scoutline-memcached-udp", Title: "Memcached answers over UDP", CVE: "CVE-2018-1000115", Run: factIs("memcached.udp", "answered", types.SevHigh, 7.5,
		"memcached answered a request over UDP",
		"Turn UDP off (memcached -U 0, the default since 1.5.6) and never expose memcached to untrusted networks; UDP memcached amplifies attacks over 10,000 times.")},
	{ID: "scoutline-snmp-community", Title: "SNMP agent accepts a known community", Run: snmpCommunity},
	{ID: "scoutline-ipmi-v2-rakp", Title: "IPMI 2.0 password hash disclosure (RAKP)", CVE: "CVE-2013-4786", Run: factIs("ipmi.version", "2.0", types.SevHigh, 7.5,
		"the BMC speaks IPMI 2.0, whose RAKP handshake gives a salted password hash to anyone who names a valid user",
		"Do not expose IPMI to untrusted networks: put BMCs on an isolated management network, use long unique BMC passwords and turn IPMI over LAN off if unused.")},
	{ID: "scoutline-ipmi-anonymous", Title: "IPMI allows anonymous or null-user logins", Run: ipmiAnonymous},
	// Web security headers & cookie hygiene (passive)
	{ID: "scoutline-web-headers", Title: "Web security headers and cookie hygiene", Run: webSecurityHeaders},
	// End of support
	{ID: "scoutline-eol", Title: "Software past its end of support", Run: endOfLife},
}

// HTTPGet sends one GET to a web service, as YAML checks do, and returns
// the status and the start of the body (up to 64 KB, raw bytes). Version
// probes and favicon hashing use it.
func HTTPGet(ctx context.Context, s *types.Service, env Env, path string) (int, string, error) {
	env = env.withDefaults()
	status, _, body, err := httpRequest(ctx, s, env, "GET", path, nil)
	return status, body, err
}

func factIs(key, want string, sev types.Severity, cvss float64, evidence, fix string) func(context.Context, *types.Service, Env) []types.Finding {
	return func(_ context.Context, s *types.Service, _ Env) []types.Finding {
		if s.Fact(key) != want {
			return nil
		}
		return finding(sev, cvss, evidence, fix)
	}
}

// publicFact is factIs for services that are only a problem when the
// internet can reach them (reflection): inside a private network,
// answering these queries is normal.
func publicFact(key, want string, sev types.Severity, cvss float64, evidence, fix string) func(context.Context, *types.Service, Env) []types.Finding {
	inner := factIs(key, want, sev, cvss, evidence, fix)
	return func(ctx context.Context, s *types.Service, env Env) []types.Finding {
		a, err := netip.ParseAddr(s.IP)
		if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || isCGNAT(a) {
			return nil
		}
		return inner(ctx, s, env)
	}
}

func isCGNAT(a netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(a.Unmap())
}

func dialService(ctx context.Context, s *types.Service, env Env) (net.Conn, error) {
	ip := s.IP
	if ip == "" {
		ip = s.Host
	}
	c, err := env.Dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(s.Port)))
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(env.Timeout))
	return c, nil
}
