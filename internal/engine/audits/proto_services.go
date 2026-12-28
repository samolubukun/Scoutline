package audits

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"scoutline/internal/engine/probe"
	"scoutline/internal/types"
)

// mongoNoAuth runs listDatabases, a read-only command that needs a login
// when authorization is on.
func mongoNoAuth(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if s.Product != "MongoDB" {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	reply, ok := probe.MongoCommand(c, probe.BSONCommand("listDatabases", "admin"))
	if !ok {
		return nil
	}
	if v, ok := probe.BSONNumber(reply, "ok"); !ok || v != 1 {
		return nil
	}
	return finding(types.SevHigh, 7.5, "listDatabases answered without a login",
		"Turn authorization on (security.authorization: enabled), create users, and bind MongoDB to trusted addresses only.")
}

func memcachedExposed(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.Product != "Memcached" || s.Protocol == "udp" {
		return nil
	}
	return finding(types.SevMedium, 5.3, "memcached answered version without authentication",
		"Bind memcached to localhost or a private interface, firewall it, or turn SASL authentication on; anyone who reaches it can read and change cached data.")
}

func zookeeperExposed(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.Product != "Apache ZooKeeper" {
		return nil
	}
	return finding(types.SevMedium, 5.3, "ZooKeeper answered srvr without authentication",
		"Restrict ZooKeeper to the hosts that need it and turn SASL or client certificate authentication on.")
}

// rsyncModules asks the module list, as "rsync host::" does.
func rsyncModules(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if !strings.HasPrefix(s.Banner, "@RSYNCD:") {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	r := bufio.NewReader(c)
	greet, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(greet, "@RSYNCD:") {
		return nil
	}
	if _, err := c.Write([]byte(strings.TrimSpace(greet) + "\n\n")); err != nil {
		return nil
	}
	var mods []string
	for i := 0; i < 200; i++ {
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "@RSYNCD: EXIT") || err != nil {
			break
		}
		if line == "" || strings.HasPrefix(line, "@") {
			continue
		}
		name, _, _ := strings.Cut(line, "\t")
		mods = append(mods, types.Printable(strings.TrimSpace(name)))
	}
	if len(mods) == 0 {
		return nil
	}
	if len(mods) > 10 {
		mods = append(mods[:10], "...")
	}
	return finding(types.SevMedium, 5.3, "modules listed: "+strings.Join(mods, ", "),
		"List modules only to trusted hosts (hosts allow), set list = false on private modules and require auth users for each module.")
}

// ftpAnonymous logs in as "anonymous", the public account FTP servers
// offer by design, and quits at once.
func ftpAnonymous(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if !strings.HasPrefix(s.Banner, "220") || s.TLS != nil {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	r := bufio.NewReader(c)
	read := func() string {
		var last string
		for i := 0; i < 50; i++ {
			l, err := r.ReadString('\n')
			if err != nil {
				return ""
			}
			last = l
			if len(l) >= 4 && l[3] == ' ' {
				break
			}
		}
		return last
	}
	if !strings.HasPrefix(read(), "220") {
		return nil
	}
	fmt.Fprintf(c, "USER anonymous\r\n")
	if !strings.HasPrefix(read(), "331") {
		return nil
	}
	fmt.Fprintf(c, "PASS scoutline@scoutline.invalid\r\n")
	ok := strings.HasPrefix(read(), "230")
	fmt.Fprintf(c, "QUIT\r\n")
	if !ok {
		return nil
	}
	return finding(types.SevMedium, 5.3, "USER anonymous was accepted",
		"Turn anonymous FTP off unless the server is meant to publish files to anyone, and then make sure it holds nothing private and cannot be written to.")
}

func snmpCommunity(_ context.Context, s *types.Service, _ Env) []types.Finding {
	c := s.Fact("snmp.community")
	if c == "" {
		return nil
	}
	sev, cvss := types.SevMedium, 5.3
	if c == "public" || c == "private" {
		sev, cvss = types.SevHigh, 7.5
	}
	return finding(sev, cvss, "the agent answered sysDescr for community \""+types.Printable(c)+"\"",
		"Move to SNMPv3 with authentication and privacy, or at least use a long secret community and allow only your management hosts.")
}

func ipmiAnonymous(_ context.Context, s *types.Service, _ Env) []types.Finding {
	var what []string
	if s.Fact("ipmi.anonymous") == "enabled" {
		what = append(what, "anonymous login")
	}
	if s.Fact("ipmi.null_user") == "enabled" {
		what = append(what, "null user names")
	}
	if s.Fact("ipmi.auth_none") == "enabled" {
		what = append(what, "authentication type none")
	}
	if len(what) == 0 {
		return nil
	}
	return finding(types.SevHigh, 8.8, "the BMC advertises "+strings.Join(what, ", "),
		"Turn anonymous and null-user IPMI access off in the BMC settings, and keep BMCs on an isolated management network.")
}
