// Package discovery finds open TCP ports and grabs service banners using
// plain connect() scans. It needs no root privileges and is rate limited so
// scans don't degrade the systems being assessed.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"scoutline/internal/types"
	"scoutline/internal/boundary"
)

// Options tunes a scan.
type Options struct {
	Ports          []int
	Concurrency          int           // parallel connection attempts
	RatePerSecond        float64       // max new connections per second across the scan
	PerHostRatePerSecond float64       // max new connections per second to any single IP (0 = auto)
	ConnectTimeout       time.Duration // per connection attempt
	BannerTimeout  time.Duration // per banner read
	// UDPPorts are asked with protocol probes (see udp.go); nil skips UDP.
	UDPPorts []int
	// SNMPCommunities are tried on SNMP agents, when the operator lists
	// any: none are tried by default.
	SNMPCommunities []string
	// Pace, if set, is shared with later stages (active checks) so that
	// every connection of a scan counts against one rate limit.
	Pace *Pacer
}

// Pacer opens every connection a scan makes, enforcing both a global scan
// rate limit and a per-target-IP token bucket so concurrent checks never
// overwhelm an individual host.
type Pacer struct {
	lim      *rate.Limiter
	perHost  float64
	hostBust int
	mu       sync.Mutex
	hosts    map[string]*rate.Limiter
	timeout  time.Duration
}

// NewPacer returns a Pacer for opt's global and per-host rate limits.
func NewPacer(opt Options) *Pacer {
	r := opt.RatePerSecond
	if r <= 0 {
		r = 100
	}
	burst := int(r)/10 + 1
	if opt.Concurrency == 1 {
		burst = 1
	}
	phr := opt.PerHostRatePerSecond
	if phr <= 0 {
		phr = 50
		if r < phr {
			phr = r
		}
	}
	hostBurst := int(phr)/5 + 1
	if hostBurst < 1 || opt.Concurrency == 1 {
		hostBurst = 1
	}
	t := opt.ConnectTimeout
	if t <= 0 {
		t = 1500 * time.Millisecond
	}
	return &Pacer{
		lim:      rate.NewLimiter(rate.Limit(r), burst),
		perHost:  phr,
		hostBust: hostBurst,
		hosts:    make(map[string]*rate.Limiter),
		timeout:  t,
	}
}

func (p *Pacer) hostLimiter(host string) *rate.Limiter {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l, ok := p.hosts[host]; ok {
		return l
	}
	// Cap map growth on very large subnet sweeps.
	if len(p.hosts) > 8192 {
		clear(p.hosts)
	}
	l := rate.NewLimiter(rate.Limit(p.perHost), p.hostBust)
	p.hosts[host] = l
	return l
}

// DialContext waits for both the global and per-host rate limits, then connects.
func (p *Pacer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := p.lim.Wait(ctx); err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if p.perHost > 0 && host != "" {
		if err := p.hostLimiter(host).Wait(ctx); err != nil {
			return nil, err
		}
	}
	d := net.Dialer{Timeout: p.timeout}
	return d.DialContext(ctx, network, addr)
}

// DefaultOptions are safe for production networks.
func DefaultOptions() Options {
	return Options{
		Ports:          TopPorts,
		UDPPorts:       UDPPorts,
		Concurrency:    256,
		RatePerSecond:  500,
		ConnectTimeout: 1500 * time.Millisecond,
		BannerTimeout:  2 * time.Second,
	}
}

// Scan probes every target/port pair and returns the open services with banners.
// Progress, if non-nil, is called after each probe with (done, total).
func Scan(ctx context.Context, targets []boundary.Target, opt Options, progress func(done, total int)) ([]types.Service, error) {
	if opt.Concurrency <= 0 {
		opt.Concurrency = 1
	}
	if opt.Pace == nil {
		opt.Pace = NewPacer(opt)
	}

	type job struct {
		t    boundary.Target
		port int
		udp  bool
	}
	jobs := make(chan job)
	var (
		mu       sync.Mutex
		services []types.Service
		done     int
		total    = len(targets) * (len(opt.Ports) + len(opt.UDPPorts))
		wg       sync.WaitGroup
	)
	for i := 0; i < opt.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue // context cancelled; drain
				}
				var svc types.Service
				var open bool
				if j.udp {
					svc, open = probeUDP(ctx, j.t, j.port, opt)
				} else {
					svc, open = probe(ctx, j.t, j.port, opt)
				}
				mu.Lock()
				if open {
					services = append(services, svc)
				}
				done++
				if progress != nil {
					progress(done, total)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, t := range targets {
		for _, p := range opt.Ports {
			select {
			case jobs <- job{t, p, false}:
			case <-ctx.Done():
				break feed
			}
		}
		for _, p := range opt.UDPPorts {
			select {
			case jobs <- job{t, p, true}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()
	return services, ctx.Err()
}

func hostLabel(t boundary.Target) string {
	if t.Name != "" {
		return t.Name
	}
	return t.Addr.String()
}

func probe(ctx context.Context, t boundary.Target, port int, opt Options) (types.Service, bool) {
	addr := netip.AddrPortFrom(t.Addr, uint16(port)).String()
	conn, err := opt.Pace.DialContext(ctx, "tcp", addr)
	if err != nil {
		return types.Service{}, false
	}
	svc := types.Service{Host: hostLabel(t), IP: t.Addr.String(), Port: port, Protocol: "tcp"}
	if silentPort(port) {
		// Raw printer ports print whatever they receive: send nothing.
		conn.Close()
		return svc, true
	}

	if likelyTLS(port) {
		conn.Close()
		svc.TLS, svc.Banner, svc.Body = grabTLS(ctx, t, port, opt)
		svc.Title = pageTitle(svc.Body)
		return svc, true
	}
	grabBanner(conn, t, &svc, opt.BannerTimeout)
	conn.Close()
	// Some services (HTTPS on non-standard ports) only reveal themselves to a TLS client.
	if svc.Banner == "" || speaksTLS(svc.Banner) {
		if info, b, body := grabTLS(ctx, t, port, opt); info != nil {
			svc.TLS, svc.Banner, svc.Body = info, b, body
		}
	}
	svc.Title = pageTitle(svc.Body)
	return svc, true
}

// grabBanner waits for a greeting (SSH, FTP, SMTP...). If the server stays
// silent it sends the port's protocol probe (SMB, SQL Server, MongoDB...)
// or, for other ports, a GET / request.
func grabBanner(conn net.Conn, t boundary.Target, svc *types.Service, timeout time.Duration) {
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(time.Now().Add(timeout / 2))
	n, _ := conn.Read(buf)
	if n > 0 {
		svc.Banner = clean(buf[:n])
		return
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if p, ok := portProbes[svc.Port]; ok {
		svc.Banner = p(conn, svc)
		return
	}
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: scoutline-scanner\r\nAccept: */*\r\nConnection: close\r\n\r\n", hostHeader(t, svc.Port))
	svc.Banner, svc.Body = readHTTP(conn)
}

// maxBody is how much of a web page fingerprints read.
const maxBody = 32 << 10

// readHTTP reads an HTTP answer and returns its start as the banner and
// the start of its body.
func readHTTP(r io.Reader) (banner, body string) {
	b, _ := io.ReadAll(io.LimitReader(r, maxBody))
	all := clean(b)
	banner = all
	if len(banner) > 2048 {
		banner = banner[:2048]
	}
	if i := strings.Index(all, "\r\n\r\n"); i >= 0 {
		body = all[i+4:]
	} else if i := strings.Index(all, "\n\n"); i >= 0 {
		body = all[i+2:]
	}
	return banner, body
}

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>([^<]{1,200})</title>`)

// pageTitle returns a web page's title, or "".
func pageTitle(body string) string {
	m := titlePattern.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.Join(strings.Fields(html.UnescapeString(m[1])), " ")
}

func grabTLS(ctx context.Context, t boundary.Target, port int, opt Options) (*types.TLSInfo, string, string) {
	addr := netip.AddrPortFrom(t.Addr, uint16(port)).String()
	raw, err := opt.Pace.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", ""
	}
	tc := tls.Client(raw, inspectConfig(t.Name))
	defer tc.Close()
	hctx, cancel := context.WithTimeout(ctx, opt.BannerTimeout+opt.ConnectTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, "", ""
	}
	st := tc.ConnectionState()
	info := &types.TLSInfo{Version: tls.VersionName(st.Version), Cipher: tls.CipherSuiteName(st.CipherSuite)}
	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		info.Subject = cert.Subject.String()
		info.Issuer = cert.Issuer.String()
		info.NotAfter = cert.NotAfter
		info.DNSNames = cert.DNSNames
		info.SelfSigned = cert.Subject.String() == cert.Issuer.String() && cert.CheckSignatureFrom(cert) == nil
		info.SigAlg = cert.SignatureAlgorithm.String()
		info.KeyType, info.KeyBits = keyInfo(cert)
		info.Trusted = verifyChain(st.PeerCertificates, t.Name) == nil
	}
	_ = tc.SetDeadline(time.Now().Add(opt.BannerTimeout))
	fmt.Fprintf(tc, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: scoutline-scanner\r\nAccept: */*\r\nConnection: close\r\n\r\n", hostHeader(t, port))
	banner, body := readHTTP(bufio.NewReader(tc))
	return info, banner, body
}

// inspectConfig is the client configuration used to look at a server's TLS
// setup. It offers TLS 1.0 to 1.3 and every cipher suite Go implements,
// including the insecure ones, so that old servers still complete a
// handshake and can be reported as outdated. We are inspecting the
// certificate, not trusting it, and nothing secret is sent.
func inspectConfig(name string) *tls.Config {
	var suites []uint16
	for _, c := range tls.CipherSuites() {
		suites = append(suites, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		suites = append(suites, c.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // inspection only
		ServerName:         name,
		MinVersion:         tls.VersionTLS10, //nolint:gosec // to detect old servers
		CipherSuites:       suites,
	}
}

func hostHeader(t boundary.Target, port int) string {
	h := t.Addr.String()
	if t.Name != "" {
		h = t.Name
	} else if t.Addr.Is6() {
		h = "[" + h + "]"
	}
	return h + ":" + strconv.Itoa(port)
}

// speaksTLS reports a plain-HTTP answer that says the port wants TLS
// (Go, nginx and Apache wording).
func speaksTLS(banner string) bool {
	b := strings.ToLower(banner)
	return strings.Contains(b, "http request to an https server") ||
		strings.Contains(b, "plain http request was sent to https port") ||
		strings.Contains(b, "speaking plain http to an ssl-enabled server")
}

// silentPort reports ports that must only be connected to: raw printing
// (JetDirect) ports print any bytes they receive.
func silentPort(port int) bool {
	return port >= 9100 && port <= 9107
}

func likelyTLS(port int) bool {
	switch port {
	case 443, 465, 636, 853, 989, 990, 992, 993, 995, 5986, 6443, 8443, 9443:
		return true
	}
	return false
}

func clean(b []byte) string {
	s := strings.ToValidUTF8(string(b), "")
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			return r
		}
		return -1
	}, s)
	return strings.TrimSpace(s)
}
