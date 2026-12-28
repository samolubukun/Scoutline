// Command scoutline is an open source vulnerability scanner and manager.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"scoutline/internal/engine/probe"
	"scoutline/internal/workers"
	"scoutline/internal/advisories/remote"
	"scoutline/internal/output"
	"scoutline/internal/engine/pipeline"
	"scoutline/internal/boundary"
)

// exitRemoved is the exit status of a scanner its server removed; the
// systemd unit doesn't restart it.
const exitRemoved = 3

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Scoutline finds and ranks vulnerabilities on networks you are authorized to scan.

Usage:
  scoutline serve [--data FOLDER] [--listen :8443]
  scoutline initial-password [--data FOLDER]
  scoutline scan --scope scope.yaml [options] TARGET...
  scoutline checks [--checks FOLDER] [--fingerprints FOLDER]
  scoutline join [--service] TOKEN
  scoutline scanner [--data FOLDER]
  scoutline version

TARGET is an address (192.0.2.10), a network up to a /16 (192.0.2.0/24),
or a host name. Every target must be inside the scope file's networks or
domains; Scoutline refuses to scan anything else.

"scoutline serve" starts the web interface. Run "scoutline serve -h" or
"scoutline scan -h" for their options. "scoutline checks" lists every check and
counts the fingerprints, including those in folders you add.

"scoutline join" and "scoutline scanner" make this computer a scanner for a Scoutline
server, to scan a network zone from inside it or to add scanning capacity.
Get the line to run from the server's Scanners page.
`

// Execute runs the Scoutline CLI and returns a process exit code.
func Execute(ver string) int {
	if ver != "" {
		version = ver
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "scan":
		err = runScan(ctx, os.Args[2:], os.Stdout, os.Stderr)
	case "serve":
		err = runServe(ctx, os.Args[2:], os.Stderr)
	case "checks":
		err = runChecks(os.Args[2:], os.Stdout)
	case "join":
		err = runJoin(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
	case "scanner":
		err = runScanner(ctx, os.Args[2:], os.Stderr)
	case "initial-password":
		err = runInitialPassword(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("scoutline", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "scoutline: unknown command %q\n\n%s", os.Args[1], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "scoutline:", err)
		if workers.IsRemoved(err) {
			// The service manager must not restart a removed scanner.
			return exitRemoved
		}
		return 1
	}
	return 0
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeFile := fs.String("scope", "", "YAML file listing the networks and domains you are authorized to scan (required)")
	ports := fs.String("ports", "top", `ports to scan: "top" (Scoutline's common ports) or a list such as 22,80,443,8000-8100`)
	skipList := fs.String("skip", "", "comma-separated addresses or networks never to scan")
	ratePS := fs.Float64("rate", 500, "most new connections per second")
	gentle := fs.Bool("gentle", false, "scan slowly (one probe at a time, 20 per second) for fragile devices")
	passive := fs.Bool("passive", false, "skip checks that send requests beyond port discovery")
	noCVE := fs.Bool("no-cve", false, "do not look CVEs up in the National Vulnerability Database")
	nvdURL := fs.String("nvd-url", envOr("SCOUTLINE_NVD_URL", ""), "CVE API 2.0 address (default: the NVD's)")
	kevURL := fs.String("kev-url", envOr("SCOUTLINE_KEV_URL", ""), `CISA KEV catalog address, or "off"`)
	epssURL := fs.String("epss-url", envOr("SCOUTLINE_EPSS_URL", ""), `EPSS API address, or "off"`)
	cacheDir := fs.String("cache", envOr("SCOUTLINE_CACHE", ""), "folder for cached lookups (default: the user cache folder)")
	format := fs.String("format", "text", "output format: text or json")
	outFile := fs.String("o", "", "write the results to this file instead of the screen")
	verbose := fs.Bool("verbose", false, "log progress")
	udp := fs.String("udp", "default", `UDP services to ask: "default" (DNS, NTP, NetBIOS, SNMP, IPMI, SSDP, SIP, memcached), "off", or a list of those ports`)
	snmp := fs.String("snmp-community", "", "comma-separated SNMP communities to try (none by default; trying \"public\" is a login attempt, so only list it if you may)")
	extra := addExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *scopeFile == "" {
		return errors.New("--scope is required: list the networks and domains you are authorized to scan in a YAML file")
	}
	allow, err := boundary.Load(*scopeFile)
	if err != nil {
		return err
	}
	portList, err := probe.ParsePorts(*ports)
	if err != nil {
		return err
	}
	udpList, err := probe.ParseUDPPorts(*udp)
	if err != nil {
		return err
	}
	if err := extra.load(stderr); err != nil {
		return err
	}
	dopt := probe.DefaultOptions()
	dopt.Ports = portList
	dopt.UDPPorts = udpList
	if *snmp != "" {
		for _, c := range strings.Split(*snmp, ",") {
			if c = strings.TrimSpace(c); c != "" {
				dopt.SNMPCommunities = append(dopt.SNMPCommunities, c)
			}
		}
	}
	dopt.RatePerSecond = *ratePS
	if *gentle {
		dopt.Concurrency, dopt.RatePerSecond = 1, 20
	}
	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	cache, err := remote.NewCache(*cacheDir)
	if err != nil {
		return fmt.Errorf("cache folder: %w", err)
	}
	opt := pipeline.Options{
		Targets: fs.Args(), Scope: allow, Discovery: dopt, PassiveOnly: *passive,
		Cache: cache, KEVURL: *kevURL, EPSSURL: *epssURL, Log: log,
	}
	if *skipList != "" {
		opt.Skip = strings.Split(*skipList, ",")
	}
	if !*noCVE {
		opt.NVD = remote.NewNVD(*nvdURL, os.Getenv("SCOUTLINE_NVD_API_KEY"))
	}
	if *verbose {
		last := time.Now()
		opt.Progress = func(done, total int) {
			if time.Since(last) > 2*time.Second || done == total {
				last = time.Now()
				log.Info("discovery", "probes", done, "of", total)
			}
		}
	}
	res, err := pipeline.Run(ctx, opt)
	if err != nil {
		return err
	}

	w := stdout
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "json":
		err = output.JSON(w, res)
	case "text":
		err = output.Text(w, res)
	default:
		return fmt.Errorf("unknown format %q: use text or json", *format)
	}
	if err != nil {
		return err
	}
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
