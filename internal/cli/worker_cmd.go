package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"scoutline/internal/app"
	"scoutline/internal/authscan"
	"scoutline/internal/workers"
	"scoutline/internal/types"
)

// defaultScannerDir is where a scanner keeps its files when it is not a
// service: the user's config folder, next to (not inside) the server's
// data, so one computer can run both.
func defaultScannerDir() string {
	if d := os.Getenv("SCOUTLINE_SCANNER_DATA"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "scoutline-scanner"
	}
	return filepath.Join(base, "scoutline-scanner")
}

func runJoin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "folder for the scanner's key and files (default: "+defaultScannerDir()+", or "+serviceDataDir()+" with --service)")
	name := fs.String("name", "", "name shown on the server's Scanners page (default: this computer's name)")
	service := fs.Bool("service", false, "also install and start the scanner as a service ("+serviceKind()+"); needs administrator rights")
	jobs := fs.Int("jobs", 1, "scan parts to run at once")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: scoutline join [--service] [--name NAME] [--data FOLDER] TOKEN

Joins this computer to a Scoutline server as a scanner. Make the line with
the token on the server's Scanners page (Add a scanner). Give the token
as "-" to read it from standard input, so it does not show in the list
of running programs, or in SCOUTLINE_JOIN.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw := os.Getenv("SCOUTLINE_JOIN")
	switch {
	case fs.NArg() > 1:
		return errors.New("give one join token")
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		line, err := bufio.NewReader(io.LimitReader(stdin, 64<<10)).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("no join token on standard input")
		}
		raw = line
	case fs.NArg() == 1:
		raw = fs.Arg(0)
	}
	if strings.TrimSpace(raw) == "" {
		fs.Usage()
		return errors.New("give the join token from the server's Scanners page")
	}
	tok, err := workers.ParseToken(raw)
	if err != nil {
		return err
	}
	if *jobs < 1 || *jobs > 16 {
		return errors.New("--jobs is 1 to 16")
	}
	dir := *data
	if dir == "" {
		dir = defaultScannerDir()
		if *service {
			dir = serviceDataDir()
		}
	}
	if *service {
		// Checked before joining, so a join token isn't spent on a
		// computer that can't install the service.
		if err := servicePreflight(); err != nil {
			return err
		}
		if err := prepareServiceDir(dir); err != nil {
			return err
		}
	}
	cfg, err := workers.Join(ctx, tok, *name, dir, workers.ThisHello(version, *jobs))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Joined %s as scanner %q. Its key is in %s.\n", cfg.Server, cfg.Name, filepath.Join(dir, workers.ConfigFile))
	if !*service {
		fmt.Fprintf(stdout, "\nStart it with:\n\n    scoutline scanner --data %s\n\n", quoteArg(dir))
		return nil
	}
	if err := installService(dir, *jobs, stdout); err != nil {
		return fmt.Errorf("joined, but the service could not be installed: %w", err)
	}
	fmt.Fprintf(stdout, "The scanner runs as a service and starts with the computer. It shows as ready on the server's Scanners page within a minute.\n")
	return nil
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t'\"") {
		return `"` + s + `"`
	}
	return s
}

func runScanner(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("scanner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultScannerDir(), "the scanner's folder, as given to scoutline join")
	jobs := fs.Int("jobs", 1, "scan parts to run at once (1 to 16)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *jobs < 1 || *jobs > 16 {
		return errors.New("--jobs is 1 to 16")
	}
	run := func(ctx context.Context, logOut io.Writer) error {
		log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelInfo}))
		cfg, err := workers.LoadConfig(*data)
		if err != nil {
			return err
		}
		hosts := authscan.NewHostKeys(filepath.Join(*data, "known_hosts"))
		ruleMgr, _ := app.OpenCustomRules(*data)
		a := &workers.Agent{Config: cfg, Version: version, Slots: *jobs, Log: log,
			OnBundle: func(_ string, body []byte) error {
				if ruleMgr == nil {
					return nil
				}
				var b app.RuleBundle
				if err := json.Unmarshal(body, &b); err != nil {
					return err
				}
				for name, content := range b.Checks {
					if _, err := ruleMgr.Save("checks", name, content); err != nil {
						return err
					}
				}
				for name, content := range b.Signatures {
					if _, err := ruleMgr.Save("signatures", name, content); err != nil {
						return err
					}
				}
				return nil
			},
			Run: func(ctx context.Context, job workers.Job, progress func(done, total int)) (*types.ScanResult, error) {
				var logins authscan.Logins
				if len(job.Credentials) > 0 {
					jl, err := authscan.OpenJobLogins(job.Logins, hosts)
					if err != nil {
						return nil, err
					}
					logins = jl
				}
				return collectJob(ctx, job, logins, progress, log, nil)
			}}
		return a.Loop(ctx)
	}
	if handled, err := runAsService(*data, run); handled {
		return err
	}
	return run(ctx, stderr)
}
