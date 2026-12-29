// Package attack maps Scoutline exposure findings to relevant MITRE ATT&CK
// Enterprise tactics and techniques so teams can prioritize remediation,
// export Navigator layers, and produce STIX 2.1 bundles with zero external
// dependencies.
package attack

import (
	"fmt"
	"sort"
	"strings"

	"scoutline/internal/types"
)

// Technique describes one mapped MITRE ATT&CK Enterprise technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
	URL    string `json:"url"`
}

// TacticSummary aggregates exposures mapped to a tactic.
type TacticSummary struct {
	Tactic     string  `json:"tactic"`
	Count      int     `json:"count"`
	Techniques int     `json:"techniques"`
	MaxRisk    float64 `json:"max_risk"`
}

// TechniqueSummary aggregates exposures mapped to a technique.
type TechniqueSummary struct {
	Technique
	Count   int      `json:"count"`
	Assets  int      `json:"assets"`
	MaxRisk float64  `json:"max_risk"`
	KEV     bool     `json:"kev,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
}

// Summary provides tactic and technique rollups for a set of findings.
type Summary struct {
	TotalMapped int                `json:"total_mapped"`
	Tactics     []TacticSummary    `json:"tactics"`
	Techniques  []TechniqueSummary `json:"techniques"`
}

func techURL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

func t(id, name, tactic string) Technique {
	return Technique{ID: id, Name: name, Tactic: tactic, URL: techURL(id)}
}

var (
	techPublicApp     = t("T1190", "Exploit Public-Facing Application", "Initial Access")
	techExternalSvc   = t("T1133", "External Remote Services", "Initial Access")
	techValidAccounts = t("T1078", "Valid Accounts", "Initial Access")
	techUnsecCreds    = t("T1552.001", "Credentials In Files", "Credential Access")
	techNetworkSniff  = t("T1040", "Network Sniffing", "Credential Access")
	techMITM          = t("T1557", "Adversary-in-the-Middle", "Credential Access")
	techExploitRemote = t("T1210", "Exploitation of Remote Services", "Lateral Movement")
	techRDP           = t("T1021.001", "Remote Desktop Protocol", "Lateral Movement")
	techSMB           = t("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement")
	techSSH           = t("T1021.004", "SSH", "Lateral Movement")
	techVNC           = t("T1021.005", "VNC", "Lateral Movement")
	techDeployContain = t("T1610", "Deploy Container", "Execution")
	techEscapeHost    = t("T1611", "Escape to Host", "Privilege Escalation")
	techPrivExploit   = t("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation")
	techNetDiscovery  = t("T1046", "Network Service Discovery", "Discovery")
	techSoftDiscovery = t("T1518", "Software Discovery", "Discovery")
	techExfilWeb      = t("T1567", "Exfiltration Over Web Service", "Exfiltration")
	techWeakCrypto    = t("T1600", "Weaken Encryption", "Defense Evasion")
	techEndpointDoS   = t("T1499", "Endpoint Denial of Service", "Impact")
	techResourceHijak = t("T1496", "Resource Hijacking", "Impact")
	techDNSInfra      = t("T1584.001", "Compromise Infrastructure: Domains", "Resource Development")
)

// TacticOrder gives the Enterprise ATT&CK kill-chain display order.
var TacticOrder = []string{
	"Resource Development",
	"Initial Access",
	"Execution",
	"Privilege Escalation",
	"Defense Evasion",
	"Credential Access",
	"Discovery",
	"Lateral Movement",
	"Exfiltration",
	"Impact",
}

// MapFinding returns the unique Enterprise ATT&CK techniques relevant to f.
func MapFinding(f types.Finding) []Technique {
	seen := map[string]bool{}
	var out []Technique
	add := func(tc Technique) {
		if !seen[tc.ID] {
			seen[tc.ID] = true
			out = append(out, tc)
		}
	}

	id := strings.ToLower(f.ID)
	title := strings.ToLower(f.Title)
	prod := strings.ToLower(f.Product)
	combined := id + " " + title + " " + prod

	// Containers & orchestration control planes
	if containsAny(combined, "docker", "kubernetes", "kubelet", "etcd", "consul", "hadoop", "yarn") {
		add(techDeployContain)
		add(techEscapeHost)
		add(techExternalSvc)
	}

	// Unauthenticated databases & caches
	if containsAny(combined, "redis", "mongodb", "elasticsearch", "memcached", "couchdb", "solr") {
		add(techExternalSvc)
		add(techValidAccounts)
		if containsAny(combined, "redis", "mongodb", "elasticsearch") {
			add(techResourceHijak)
		}
	}

	// Exposed source metadata, backups, configs, lockfiles
	if containsAny(combined, ".env", ".git", ".svn", ".hg", ".bzr", "backup.sql", "dump.sql", "sql backup", "database dump", "heapdump", "actuator/env", "credentials") {
		add(techUnsecCreds)
		add(techExfilWeb)
	} else if containsAny(combined, "composer.lock", "package.json", "phpinfo", "nginx_status", "stub_status", "server-status", "pprof", "swagger", "crossdomain.xml", "debug", "banner", "disclosure", "metrics", "prometheus") {
		add(techSoftDiscovery)
		add(techNetDiscovery)
	}

	// Cleartext remote admin & file transfer
	if containsAny(combined, "telnet", "ftp without tls", "cleartext", "http basic", "snmp") || f.Port == 23 || f.Port == 21 {
		if containsAny(combined, "telnet", "ftp", "cleartext", "basic", "snmp") {
			add(techNetworkSniff)
			add(techExternalSvc)
		}
	}

	// SMB / RDP / VNC / X11 / SSH exposure & protocol weaknesses
	if containsAny(combined, "smb") || f.Port == 445 {
		add(techSMB)
		if containsAny(combined, "signing", "ntlm", "smbv1") {
			add(techMITM)
		}
		if f.CVE != "" || containsAny(combined, "smbv1", "eternal") {
			add(techExploitRemote)
		}
	}
	if containsAny(combined, "rdp", "terminal services") || f.Port == 3389 {
		add(techRDP)
		if containsAny(combined, "nla", "tls 1.0", "tls 1.1", "rc4", "3des", "cipher") {
			add(techMITM)
		}
	}
	if containsAny(combined, "vnc", "x11") || f.Port == 5900 || f.Port == 6000 {
		add(techVNC)
		add(techExternalSvc)
	}
	if containsAny(combined, "ssh") || f.Port == 22 {
		if containsAny(combined, "weak", "terrapin", "protocol version 1", "dsa", "mac", "kex", "cipher") {
			add(techWeakCrypto)
			add(techMITM)
		}
		if f.CVE != "" {
			add(techSSH)
		}
	}

	// TLS & weak crypto hygiene
	if containsAny(combined, "tls 1.0", "tls 1.1", "ssl", "self-signed", "expired", "expiring", "weak cipher", "rc4", "3des", "sha1", "weak key") {
		add(techMITM)
		if containsAny(combined, "tls 1.0", "tls 1.1", "rc4", "3des", "weak") {
			add(techWeakCrypto)
		}
	}

	// Web headers, cookies, HTTP TRACE
	if containsAny(combined, "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "cookie", "hsts", "http trace") {
		add(techPublicApp)
	}

	// DNS / email posture & dangling CNAME
	if containsAny(combined, "spf", "dmarc", "cname", "takeover", "dns") {
		add(techDNSInfra)
	}

	// End-of-support software
	if containsAny(combined, "end of life", "end-of-life", "end of support", "eol", "unsupported") {
		add(techPublicApp)
		add(techPrivExploit)
	}

	// General CVE / KEV / HTTP/2 DoS classification
	if f.CVE != "" {
		if containsAny(combined, "rapid reset", "denial of service", "dos", "stream reset") {
			add(techEndpointDoS)
		}
		if f.Confidence == types.ConfidencePackage || containsAny(combined, "package audit", "inetutils", "sudo", "kernel", "openssl", "glibc") {
			add(techPrivExploit)
		}
		if f.Port == 80 || f.Port == 443 || f.Port == 8080 || f.Port == 8443 || f.KEV {
			add(techPublicApp)
		} else if len(out) == 0 {
			add(techExploitRemote)
		}
	}

	// Fallback if a custom YAML rule didn't hit a specific bucket
	if len(out) == 0 {
		if f.Severity == types.SevCritical || f.Severity == types.SevHigh {
			add(techPublicApp)
		} else {
			add(techSoftDiscovery)
		}
	}

	return out
}

// Summarize aggregates tactic and technique coverage across findings.
func Summarize(list []types.Finding) Summary {
	techMap := map[string]*struct {
		sum   TechniqueSummary
		hosts map[string]bool
	}{}
	tacticCounts := map[string]int{}
	tacticMax := map[string]float64{}
	tacticTechs := map[string]map[string]bool{}
	totalMapped := 0

	for _, f := range list {
		techs := MapFinding(f)
		if len(techs) == 0 {
			continue
		}
		totalMapped++
		host := f.Host
		if host == "" {
			host = f.IP
		}
		seenTactic := map[string]bool{}
		for _, tc := range techs {
			entry, ok := techMap[tc.ID]
			if !ok {
				entry = &struct {
					sum   TechniqueSummary
					hosts map[string]bool
				}{
					sum:   TechniqueSummary{Technique: tc},
					hosts: map[string]bool{},
				}
				techMap[tc.ID] = entry
			}
			entry.sum.Count++
			if host != "" {
				entry.hosts[host] = true
			}
			if f.RiskScore > entry.sum.MaxRisk {
				entry.sum.MaxRisk = f.RiskScore
			}
			if f.KEV {
				entry.sum.KEV = true
			}

			if tacticTechs[tc.Tactic] == nil {
				tacticTechs[tc.Tactic] = map[string]bool{}
			}
			tacticTechs[tc.Tactic][tc.ID] = true
			if !seenTactic[tc.Tactic] {
				seenTactic[tc.Tactic] = true
				tacticCounts[tc.Tactic]++
			}
			if f.RiskScore > tacticMax[tc.Tactic] {
				tacticMax[tc.Tactic] = f.RiskScore
			}
		}
	}

	techList := make([]TechniqueSummary, 0, len(techMap))
	for _, entry := range techMap {
		hosts := make([]string, 0, len(entry.hosts))
		for h := range entry.hosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		entry.sum.Assets = len(hosts)
		entry.sum.Hosts = hosts
		techList = append(techList, entry.sum)
	}
	sort.Slice(techList, func(i, j int) bool {
		if techList[i].MaxRisk != techList[j].MaxRisk {
			return techList[i].MaxRisk > techList[j].MaxRisk
		}
		if techList[i].Count != techList[j].Count {
			return techList[i].Count > techList[j].Count
		}
		return techList[i].ID < techList[j].ID
	})

	tacticList := make([]TacticSummary, 0, len(tacticCounts))
	for _, name := range TacticOrder {
		if c := tacticCounts[name]; c > 0 {
			tacticList = append(tacticList, TacticSummary{
				Tactic:     name,
				Count:      c,
				Techniques: len(tacticTechs[name]),
				MaxRisk:    tacticMax[name],
			})
		}
	}
	// Include any tactic outside TacticOrder deterministically.
	for name, c := range tacticCounts {
		found := false
		for _, ord := range TacticOrder {
			if ord == name {
				found = true
				break
			}
		}
		if !found {
			tacticList = append(tacticList, TacticSummary{
				Tactic:     name,
				Count:      c,
				Techniques: len(tacticTechs[name]),
				MaxRisk:    tacticMax[name],
			})
		}
	}

	return Summary{
		TotalMapped: totalMapped,
		Tactics:     tacticList,
		Techniques:  techList,
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// FormatIDs returns a compact comma-separated list of technique IDs.
func FormatIDs(techs []Technique) string {
	if len(techs) == 0 {
		return ""
	}
	ids := make([]string, len(techs))
	for i, tc := range techs {
		ids[i] = tc.ID
	}
	return strings.Join(ids, ", ")
}

// NavigatorComment summarizes a technique for ATT&CK Navigator tooltips.
func NavigatorComment(ts TechniqueSummary) string {
	plural := "exposures"
	if ts.Count == 1 {
		plural = "exposure"
	}
	extra := ""
	if ts.KEV {
		extra = " [CISA KEV]"
	}
	return fmt.Sprintf("%d %s across %d asset(s) (peak risk %.0f/100)%s", ts.Count, plural, ts.Assets, ts.MaxRisk, extra)
}
