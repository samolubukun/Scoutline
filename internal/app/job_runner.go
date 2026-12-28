package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"scoutline/internal/engine/audits"
	"scoutline/internal/engine/probe"
	"scoutline/internal/workers"
	"scoutline/internal/advisories/remote"
	"scoutline/internal/types"
	"scoutline/internal/engine/pipeline"
	"scoutline/internal/boundary"
	"scoutline/internal/storage"
)

// Intel is where CVE, KEV and EPSS data come from.
type Intel struct {
	NVD     *remote.NVD // nil turns CVE lookups off
	Cache   *remote.Cache
	KEVURL  string
	EPSSURL string
	HTTP    *http.Client
}

// MaxWaiting is how many scans may be queued or running at once.
const MaxWaiting = 64

// MaxAttempts is how many times a part is started before it fails: a
// part whose scanner stops answering goes back to the queue.
const MaxAttempts = 3

// Runner runs scans. Each scan is split into parts (see fleet.Plan): the
// server runs its own parts one at a time, and scanners take theirs when
// they poll. When every part has ended, the server matches what they
// found to vulnerabilities and saves the result.
type Runner struct {
	Store *storage.Store
	Intel Intel
	Log   *slog.Logger
	// Local is the local vulnerability database (nil: live lookups only).
	Local pipeline.Local
	// Collect runs a part on this server. main sets it so that parts also
	// sign in to hosts (credscan imports server, so server cannot import
	// credscan). Nil runs network-only parts with scan.Collect.
	Collect workers.RunFunc
	// Credentialed matches the inventories a scan read to advisories,
	// adds the package findings, settles version-only network findings
	// and returns warnings. Nil means credentialed scans are off.
	Credentialed func(ctx context.Context, res *types.ScanResult) []string
	// Logins returns saved logins with their secrets, for a scanner's job.
	Logins func(ids []string) (json.RawMessage, error)
	// Fleet is the scanners that joined. Nil: this server scans alone.
	Fleet *workers.Registry
	// Wake tells scanners waiting for work that there is some.
	Wake func()
	// Discovery overrides discovery options (tests).
	Discovery func(*probe.Options)

	ctx      context.Context
	mu       sync.Mutex
	kick     chan struct{}
	cancels  map[string]context.CancelFunc // local jobs
	partials map[string]map[string]*types.ScanResult
	started  bool
}

// Start begins running this server's parts until ctx ends.
func (r *Runner) Start(ctx context.Context) {
	r.mu.Lock()
	r.ctx = ctx
	r.kick = make(chan struct{}, 1)
	r.cancels = map[string]context.CancelFunc{}
	r.partials = map[string]map[string]*types.ScanResult{}
	r.started = true
	r.mu.Unlock()
	go func() {
		for {
			jobs := r.Assign(workers.Local, 1)
			if len(jobs) == 0 {
				select {
				case <-ctx.Done():
					return
				case <-r.kick:
				}
				continue
			}
			r.runLocal(ctx, jobs[0])
		}
	}()
}

func (r *Runner) log() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

// notify wakes this server's worker and the scanners.
func (r *Runner) notify() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
	if r.Wake != nil {
		r.Wake()
	}
}

// Enqueue checks a request, splits it into parts and queues it.
func (r *Runner) Enqueue(req storage.ScanRequest, by string) (storage.Scan, error) {
	if len(req.Targets) == 0 {
		return storage.Scan{}, errors.New("specify at least one IP, CIDR range, or hostname to assess")
	}
	if _, err := probe.ParsePorts(req.Ports); err != nil {
		return storage.Scan{}, err
	}
	allow, err := r.allowlist()
	if err != nil {
		return storage.Scan{}, err
	}
	// Check the scope now so people hear about it before the scan is queued.
	if _, err := allow.Expand(context.Background(), nil, req.Targets); err != nil {
		return storage.Scan{}, err
	}
	var nodeList []workers.Worker
	local := true
	if r.Fleet != nil {
		nodeList, local = r.Fleet.Workers()
	} else if req.Scanner != "" && req.Scanner != workers.Local {
		return storage.Scan{}, errors.New("no sensors are currently enrolled on this server")
	}
	plans, err := workers.Plan(context.Background(), allow, nil, req.Targets, req.Scanner, nodeList, local)
	if err != nil {
		return storage.Scan{}, err
	}
	waiting := 0
	for _, s := range r.Store.Scans() {
		if s.Status == storage.ScanQueued || s.Status == storage.ScanRunning || s.Status == storage.ScanStopping {
			waiting++
		}
	}
	if waiting >= MaxWaiting {
		return storage.Scan{}, errors.New("assessment queue is full; retry after active runs finish")
	}
	sc := &storage.Scan{ID: newScanID(), Request: req, Status: storage.ScanQueued, By: by, Created: time.Now().UTC()}
	for i, p := range plans {
		sc.Parts = append(sc.Parts, storage.Part{ID: "p" + strconv.Itoa(i+1), Targets: p.Targets, Workers: p.Workers, Status: storage.ScanQueued})
	}
	r.mu.Lock()
	err = r.Store.AddScan(sc)
	r.mu.Unlock()
	if err != nil {
		return storage.Scan{}, err
	}
	queued, _ := r.Store.Scan(sc.ID)
	r.notify()
	return queued, nil
}

// Stop cancels a queued or running scan.
func (r *Runner) Stop(id string) error {
	r.mu.Lock()
	sc, ok := r.Store.Scan(id)
	if !ok {
		r.mu.Unlock()
		return errors.New("assessment not found")
	}
	if sc.Status != storage.ScanQueued && sc.Status != storage.ScanRunning {
		r.mu.Unlock()
		return errors.New("assessment is not currently active")
	}
	running := false
	now := time.Now().UTC()
	_ = r.Store.UpdateScan(id, func(s *storage.Scan) {
		for i := range s.Parts {
			p := &s.Parts[i]
			switch p.Status {
			case storage.ScanQueued:
				p.Status, p.Finished = storage.ScanStopped, now
			case storage.ScanRunning:
				p.Status = storage.ScanStopping
				running = true
			}
		}
		if running {
			s.Status = storage.ScanStopping
		} else {
			s.Status, s.Finished = storage.ScanStopped, now
		}
	})
	for _, p := range sc.Parts {
		if cancel := r.cancels[jobID(id, p.ID)]; cancel != nil {
			cancel()
		}
	}
	delete(r.partials, id)
	r.mu.Unlock()
	return nil
}

func jobID(scanID, part string) string { return scanID + "/" + part }

func splitJob(job string) (scanID, part string, ok bool) {
	return strings.Cut(job, "/")
}

func (r *Runner) allowlist() (*boundary.Allowlist, error) {
	sc := r.Store.Scope()
	a, err := boundary.New(sc.Networks, sc.Domains)
	if err != nil {
		return nil, errors.New("boundaries are not configured: declare authorized IP ranges and domains under Boundaries first")
	}
	return a, nil
}

// Assign implements fleet.Work: it hands a worker the oldest queued parts
// it may run.
func (r *Runner) Assign(worker string, free int) []workers.Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started || free <= 0 {
		return nil
	}
	scans := r.Store.Scans()
	slices.Reverse(scans) // oldest first
	var jobs []workers.Job
	sc := r.Store.Scope()
	for _, s := range scans {
		if s.Status != storage.ScanQueued && s.Status != storage.ScanRunning {
			continue
		}
		for _, p := range s.Parts {
			if len(jobs) >= free {
				return jobs
			}
			if p.Status != storage.ScanQueued || !slices.Contains(p.Workers, worker) {
				continue
			}
			now := time.Now().UTC()
			_ = r.Store.UpdateScan(s.ID, func(x *storage.Scan) {
				for i := range x.Parts {
					if q := &x.Parts[i]; q.ID == p.ID {
						q.Status, q.Worker, q.Started, q.Error = storage.ScanRunning, worker, now, ""
						q.ProbesDone, q.ProbesAll = 0, 0
						q.Attempts++
					}
				}
				if x.Status == storage.ScanQueued {
					x.Status, x.Started = storage.ScanRunning, now
				}
			})
			job := workers.Job{ID: jobID(s.ID, p.ID), Targets: p.Targets, Skip: s.Request.Skip, Ports: s.Request.Ports,
				Gentle: s.Request.Gentle, Passive: s.Request.Passive, DisabledChecks: s.Request.DisabledChecks,
				Credentials: s.Request.Credentials,
				Scope: workers.Scope{Networks: sc.Networks, Domains: sc.Domains}}
			if worker != workers.Local && len(job.Credentials) > 0 && r.Logins != nil {
				logins, err := r.Logins(job.Credentials)
				if err != nil {
					r.log().Warn("saved logins could not be sent to a scanner", "scan", s.ID, "err", err)
				}
				job.Logins = logins
			}
			jobs = append(jobs, job)
		}
	}
	return jobs
}

// Reconcile implements fleet.Work.
func (r *Runner) Reconcile(worker string, running []string) (stop []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	mine := map[string]string{} // job -> status, for parts this worker runs
	for _, s := range r.Store.Scans() {
		for _, p := range s.Parts {
			if p.Worker == worker && (p.Status == storage.ScanRunning || p.Status == storage.ScanStopping) {
				mine[jobID(s.ID, p.ID)] = p.Status
			}
		}
	}
	for _, j := range running {
		if st, ok := mine[j]; !ok || st == storage.ScanStopping {
			stop = append(stop, j)
		}
	}
	var gone []string
	for j := range mine {
		if !slices.Contains(running, j) {
			gone = append(gone, j)
		}
	}
	r.giveBackLocked(gone, "")
	return stop
}

// Progress implements fleet.Work.
func (r *Runner) Progress(worker, job string, p workers.Progress) bool {
	scanID, part, ok := splitJob(job)
	if !ok {
		return true
	}
	sc, ok := r.Store.Scan(scanID)
	if !ok {
		return true
	}
	for _, x := range sc.Parts {
		if x.ID == part {
			if x.Worker != worker || x.Status != storage.ScanRunning {
				return true
			}
			r.Store.SetPartProgress(scanID, part, p.Done, p.Total)
			return false
		}
	}
	return true
}

// Lost implements fleet.Work: the worker's running parts go back to the
// queue, or fail after MaxAttempts.
func (r *Runner) Lost(worker string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var jobs []string
	for _, s := range r.Store.Scans() {
		for _, p := range s.Parts {
			if p.Worker == worker && (p.Status == storage.ScanRunning || p.Status == storage.ScanStopping) {
				jobs = append(jobs, jobID(s.ID, p.ID))
			}
		}
	}
	r.giveBackLocked(jobs, "its scanner stopped answering")
}

// giveBackLocked puts running parts back in the queue (a stopping part
// counts as stopped). why is said when a part fails for good.
func (r *Runner) giveBackLocked(jobs []string, why string) {
	if why == "" {
		why = "its scanner lost it"
	}
	requeued := false
	var ended []string
	for _, j := range jobs {
		scanID, part, _ := splitJob(j)
		now := time.Now().UTC()
		_ = r.Store.UpdateScan(scanID, func(s *storage.Scan) {
			for i := range s.Parts {
				p := &s.Parts[i]
				if p.ID != part {
					continue
				}
				switch {
				case p.Status == storage.ScanStopping:
					p.Status, p.Finished = storage.ScanStopped, now
				case p.Attempts >= MaxAttempts:
					p.Status, p.Finished = storage.ScanFailed, now
					p.Error = fmt.Sprintf("the part was started %d times and %s each time", p.Attempts, why)
				default:
					p.Status, p.Worker, p.ProbesDone, p.ProbesAll = storage.ScanQueued, "", 0, 0
					requeued = true
				}
			}
		})
		ended = append(ended, scanID)
	}
	for _, id := range ended {
		r.maybeFinishLocked(id)
	}
	if requeued {
		go r.notify()
	}
}

// Finish implements fleet.Work.
func (r *Runner) Finish(worker, job string, o workers.Outcome) error {
	scanID, part, ok := splitJob(job)
	if !ok {
		return errors.New("work slice not found")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sc, ok := r.Store.Scan(scanID)
	if !ok {
		return errors.New("assessment was removed")
	}
	i := slices.IndexFunc(sc.Parts, func(p storage.Part) bool { return p.ID == part })
	if i < 0 {
		return errors.New("work slice not found")
	}
	p := sc.Parts[i]
	if p.Worker != worker || (p.Status != storage.ScanRunning && p.Status != storage.ScanStopping) {
		return errors.New("work slice is no longer assigned to this sensor")
	}
	now := time.Now().UTC()
	status, msg := storage.ScanDone, ""
	switch {
	case o.Stopped || p.Status == storage.ScanStopping:
		status = storage.ScanStopped
	case o.Error != "":
		status, msg = storage.ScanFailed, o.Error
	case o.Result == nil:
		status, msg = storage.ScanFailed, "the scanner sent no result"
	}
	if status == storage.ScanDone && worker != workers.Local {
		// A scanner reports on its own part only: anything about an
		// address outside it is dropped.
		if allow, err := r.allowlist(); err == nil {
			keepPart(o.Result, p.Targets, allow)
		}
	}
	if status == storage.ScanDone {
		if r.partials[scanID] == nil {
			r.partials[scanID] = map[string]*types.ScanResult{}
		}
		r.partials[scanID][part] = o.Result
	}
	_ = r.Store.UpdateScan(scanID, func(s *storage.Scan) {
		q := &s.Parts[i]
		q.Status, q.Error, q.Finished = status, msg, now
		if status == storage.ScanDone && q.ProbesAll > 0 {
			q.ProbesDone = q.ProbesAll
		}
	})
	r.maybeFinishLocked(scanID)
	return nil
}

// maybeFinishLocked ends a scan once none of its parts is queued or
// running: stopped, failed, or analysed and saved.
func (r *Runner) maybeFinishLocked(scanID string) {
	sc, ok := r.Store.Scan(scanID)
	if !ok || (sc.Status != storage.ScanQueued && sc.Status != storage.ScanRunning && sc.Status != storage.ScanStopping) {
		return
	}
	for _, p := range sc.Parts {
		if p.Status == storage.ScanQueued || p.Status == storage.ScanRunning || p.Status == storage.ScanStopping {
			return
		}
	}
	now := time.Now().UTC()
	partials := r.partials[scanID]
	delete(r.partials, scanID)
	if sc.Status == storage.ScanStopping || allStatus(sc.Parts, storage.ScanStopped) {
		_ = r.Store.UpdateScan(scanID, func(s *storage.Scan) { s.Status, s.Finished = storage.ScanStopped, now })
		r.log().Info("scan stopped", "scan", scanID)
		return
	}
	var done []storage.Part
	var errs []string
	for _, p := range sc.Parts {
		switch p.Status {
		case storage.ScanDone:
			if partials[p.ID] != nil {
				done = append(done, p)
			}
		case storage.ScanFailed:
			errs = append(errs, r.partError(sc, p))
		}
	}
	if len(done) == 0 {
		msg := strings.Join(errs, " ")
		if len(sc.Parts) == 1 && len(errs) == 1 {
			msg = sc.Parts[0].Error
		}
		_ = r.Store.UpdateScan(scanID, func(s *storage.Scan) { s.Status, s.Error, s.Finished = storage.ScanFailed, msg, now })
		r.log().Warn("scan ended", "scan", scanID, "status", storage.ScanFailed, "err", msg)
		return
	}
	// Matching CVEs may take a while with live lookups: do it outside the
	// lock. The scan stays running until it is saved.
	results := make([]*types.ScanResult, 0, len(done))
	for _, p := range done {
		results = append(results, partials[p.ID])
	}
	go r.analyse(sc, done, results, errs)
}

func (r *Runner) partError(sc storage.Scan, p storage.Part) string {
	if len(sc.Parts) == 1 {
		return p.Error
	}
	return fmt.Sprintf("Part %s (%s, %s) was not scanned: %s", p.ID, r.workerName(p.Worker), plural(len(p.Targets), "target"), p.Error)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func (r *Runner) workerName(id string) string {
	if id == workers.Local || id == "" {
		return "this server"
	}
	if r.Fleet != nil {
		if v, ok := r.Fleet.Get(id); ok {
			return "scanner " + v.Name
		}
	}
	return "a removed scanner"
}

func allStatus(parts []storage.Part, st string) bool {
	for _, p := range parts {
		if p.Status != st {
			return false
		}
	}
	return len(parts) > 0
}

// analyse merges the parts' results, matches them to vulnerabilities and
// saves the scan.
func (r *Runner) analyse(sc storage.Scan, done []storage.Part, results []*types.ScanResult, errs []string) {
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	id := sc.ID
	fail := func(err error) {
		_ = r.Store.UpdateScan(id, func(s *storage.Scan) {
			s.Status, s.Error, s.Finished = storage.ScanFailed, err.Error(), time.Now().UTC()
		})
		r.log().Warn("scan ended", "scan", id, "status", storage.ScanFailed, "err", err)
	}
	res := types.Merge(results)
	res.Targets = sc.Request.Targets
	res.Warnings = append(errs, res.Warnings...)
	pipeline.Analyze(ctx, pipeline.Options{Local: r.Local, NVD: r.Intel.NVD, Cache: r.Intel.Cache,
		KEVURL: r.Intel.KEVURL, EPSSURL: r.Intel.EPSSURL, HTTP: r.Intel.HTTP, Log: r.Log}, res)
	if len(sc.Request.Credentials) > 0 {
		if r.Credentialed == nil {
			res.Warnings = append(res.Warnings, "Credentialed scans are not available in this build.")
		} else {
			res.Warnings = append(res.Warnings, r.Credentialed(ctx, res)...)
		}
	}
	// Only the addresses of parts that finished were looked at again: a
	// finding elsewhere is not fixed because its part failed.
	allow, err := r.allowlist()
	if err != nil {
		fail(err)
		return
	}
	ips := map[string]bool{}
	for _, p := range done {
		targets, _ := allow.Expand(ctx, nil, p.Targets)
		for _, t := range targets {
			ips[t.Addr.String()] = true
		}
	}
	for _, s := range sc.Request.Skip {
		delete(ips, strings.TrimSpace(s))
	}
	if err := r.Store.SaveResult(id, res, covered(res, ips)); err != nil {
		fail(err)
		return
	}
	_ = r.Store.RecordSnapshot(id)
	hosts := map[string]bool{}
	for _, s := range res.Services {
		hosts[s.IP] = true
	}
	kev := 0
	for _, f := range res.Findings {
		if f.KEV {
			kev++
		}
	}
	_ = r.Store.UpdateScan(id, func(s *storage.Scan) {
		s.Status, s.Finished = storage.ScanDone, time.Now().UTC()
		s.Hosts, s.OpenPorts, s.Findings, s.KEV = len(hosts), len(res.Services), len(res.Findings), kev
		if len(res.Warnings) > 0 {
			s.Error = strings.Join(res.Warnings, " ")
		}
	})
	if finishedScan, ok := r.Store.Scan(id); ok {
		dispatchAssessmentWebhooks(r.Store, r.log(), finishedScan, res)
	}
	r.log().Info("scan done", "scan", id, "parts", len(sc.Parts), "hosts", len(hosts), "findings", len(res.Findings))
}

// keepPart drops from a scanner's result what is not about its part's
// addresses. A host name in the part may resolve differently inside the
// scanner's zone, so for a part with names anything inside the scope is
// kept.
func keepPart(res *types.ScanResult, targets []string, allow *boundary.Allowlist) {
	var nets []netip.Prefix
	names := false
	for _, t := range targets {
		if p, err := netip.ParsePrefix(t); err == nil {
			nets = append(nets, p.Masked())
		} else if a, err := netip.ParseAddr(t); err == nil {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		} else {
			names = true
		}
	}
	ok := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		a = a.Unmap()
		if !allow.AllowsIP(a) {
			return false
		}
		if names {
			return true
		}
		for _, p := range nets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	res.Services = slices.DeleteFunc(res.Services, func(s types.Service) bool { return !ok(s.IP) })
	res.Findings = slices.DeleteFunc(res.Findings, func(f types.Finding) bool { return !ok(f.IP) })
	res.Inventories = slices.DeleteFunc(res.Inventories, func(i *types.Inventory) bool { return i == nil || !ok(i.IP) })
	res.Settled = slices.DeleteFunc(res.Settled, func(ip string) bool { return !ok(ip) })
}

// JobOptions turns a job into the options of scan.Collect.
func JobOptions(job workers.Job, tune func(*probe.Options)) (pipeline.Options, error) {
	allow, err := boundary.New(job.Scope.Networks, job.Scope.Domains)
	if err != nil {
		return pipeline.Options{}, fmt.Errorf("the scope sent with the scan is not usable: %w", err)
	}
	ports, err := probe.ParsePorts(job.Ports)
	if err != nil {
		return pipeline.Options{}, err
	}
	d := probe.DefaultOptions()
	d.Ports = ports
	if job.Gentle {
		d.Concurrency, d.RatePerSecond = 1, 20
	}
	if tune != nil {
		tune(&d)
	}
	return pipeline.Options{Targets: job.Targets, Skip: job.Skip, Scope: allow, Discovery: d, PassiveOnly: job.Passive, DisabledChecks: job.DisabledChecks}, nil
}

func (r *Runner) runLocal(parent context.Context, job workers.Job) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Hour)
	defer cancel()
	r.mu.Lock()
	r.cancels[job.ID] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.cancels, job.ID)
		r.mu.Unlock()
	}()
	scanID, part, _ := splitJob(job.ID)
	progress := func(done, total int) { r.Store.SetPartProgress(scanID, part, done, total) }
	var res *types.ScanResult
	var err error
	if r.Collect != nil {
		res, err = r.Collect(ctx, job, progress)
	} else {
		var o pipeline.Options
		if o, err = JobOptions(job, r.Discovery); err == nil {
			o.Log, o.Progress = r.Log, progress
			res, err = pipeline.Collect(ctx, o)
		}
	}
	if parent.Err() != nil {
		return
	}
	out := workers.Outcome{Result: res}
	switch {
	case errors.Is(err, context.Canceled):
		out = workers.Outcome{Stopped: true}
	case errors.Is(err, context.DeadlineExceeded):
		out = workers.Outcome{Error: "the scan took more than 12 hours; split the network or scan fewer ports"}
	case err != nil:
		out = workers.Outcome{Error: err.Error()}
	}
	if err := r.Finish(workers.Local, job.ID, out); err != nil {
		r.log().Warn("scan part result dropped", "job", job.ID, "err", err)
	}
}

// covered reports whether a scan looked for a finding again: the same
// address, a port the scan included, a check it ran, and, for a CVE, CVE
// lookups that all succeeded. Only then does a missing finding count as fixed.
func covered(res *types.ScanResult, ips map[string]bool) func(types.Finding) bool {
	ports := map[int]bool{}
	for _, p := range res.Ports {
		ports[p] = true
	}
	active := map[string]bool{}
	udp := map[int]bool{}
	for _, p := range res.UDPPorts {
		udp[p] = true
	}
	for _, c := range audits.All() {
		if c.Active {
			active[c.ID] = true
		}
	}
	settled := map[string]bool{}
	for _, ip := range res.Settled {
		settled[ip] = true
	}
	return func(f types.Finding) bool {
		if f.Port == 0 {
			// A host-level package finding is gone only when this scan
			// read the host's packages and matched them.
			return ips[f.IP] && settled[f.IP]
		}
		if !ips[f.IP] || (f.Protocol == "udp" && !udp[f.Port]) || (f.Protocol != "udp" && !ports[f.Port]) {
			return false
		}
		if f.CVE != "" {
			return res.CVEChecked
		}
		_, check, _ := cutLast(f.ID, ":")
		return !(res.Passive && active[check])
	}
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func newScanID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}
