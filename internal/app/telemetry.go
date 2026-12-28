package app

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"scoutline/internal/storage"
)

const maxLogEntries = 2000

// LogEntry is a structured log record captured by LogBuffer.
type LogEntry struct {
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"message"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

// LogBuffer tees slog records into a fixed-size in-memory ring buffer.
type LogBuffer struct {
	mu      sync.Mutex
	entries []LogEntry
	next    slog.Handler
	attrs   []slog.Attr
	group   string
}

// NewLogBuffer wraps next and retains up to maxLogEntries records in memory.
func NewLogBuffer(next slog.Handler) *LogBuffer {
	return &LogBuffer{
		entries: make([]LogEntry, 0, 256),
		next:    next,
	}
}

func (b *LogBuffer) Enabled(ctx context.Context, level slog.Level) bool {
	if b.next != nil && b.next.Enabled(ctx, level) {
		return true
	}
	return level >= slog.LevelInfo
}

func (b *LogBuffer) Handle(ctx context.Context, r slog.Record) error {
	e := LogEntry{
		Time:    r.Time.UTC(),
		Level:   strings.ToLower(r.Level.String()),
		Message: r.Message,
	}
	if len(b.attrs) > 0 || r.NumAttrs() > 0 {
		m := map[string]any{}
		for _, a := range b.attrs {
			key := a.Key
			if b.group != "" {
				key = b.group + "." + key
			}
			m[key] = a.Value.Any()
		}
		r.Attrs(func(a slog.Attr) bool {
			key := a.Key
			if b.group != "" {
				key = b.group + "." + key
			}
			m[key] = a.Value.Any()
			return true
		})
		e.Attrs = m
	}

	b.mu.Lock()
	b.entries = append(b.entries, e)
	if len(b.entries) > maxLogEntries {
		b.entries = b.entries[len(b.entries)-maxLogEntries:]
	}
	b.mu.Unlock()

	if b.next != nil {
		return b.next.Handle(ctx, r)
	}
	return nil
}

func (b *LogBuffer) WithAttrs(attrs []slog.Attr) slog.Handler {
	var next slog.Handler
	if b.next != nil {
		next = b.next.WithAttrs(attrs)
	}
	merged := make([]slog.Attr, 0, len(b.attrs)+len(attrs))
	merged = append(merged, b.attrs...)
	merged = append(merged, attrs...)
	return &LogBuffer{next: next, attrs: merged, group: b.group}
}

func (b *LogBuffer) WithGroup(name string) slog.Handler {
	var next slog.Handler
	if b.next != nil {
		next = b.next.WithGroup(name)
	}
	g := name
	if b.group != "" {
		g = b.group + "." + name
	}
	return &LogBuffer{next: next, attrs: b.attrs, group: g}
}

// Query returns newest-first log records matching optional level and search query.
func (b *LogBuffer) Query(level, q string, limit int) []LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit <= 0 || limit > maxLogEntries {
		limit = 200
	}
	lvl := strings.ToLower(strings.TrimSpace(level))
	ql := strings.ToLower(strings.TrimSpace(q))
	out := make([]LogEntry, 0, min(limit, len(b.entries)))
	for i := len(b.entries) - 1; i >= 0 && len(out) < limit; i-- {
		e := b.entries[i]
		if lvl != "" && lvl != "all" && e.Level != lvl {
			continue
		}
		if ql != "" {
			matched := strings.Contains(strings.ToLower(e.Message), ql)
			if !matched {
				for k, v := range e.Attrs {
					if strings.Contains(strings.ToLower(k+"="+fmt.Sprint(v)), ql) {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	if s.Logs == nil {
		writeJSON(w, []LogEntry{})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, s.Logs.Query(r.URL.Query().Get("level"), r.URL.Query().Get("q"), limit))
}

func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	scans := s.Store.Scans()
	active, queued := 0, 0
	for _, sc := range scans {
		switch sc.Status {
		case storage.ScanRunning, storage.ScanStopping:
			active++
		case storage.ScanQueued:
			queued++
		}
	}
	var diskBytes int64
	_ = filepath.WalkDir(s.Store.Dir(), func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			diskBytes += info.Size()
		}
		return nil
	})
	uptimeSec := 0
	if !s.StartedAt.IsZero() {
		uptimeSec = int(time.Since(s.StartedAt).Seconds())
	}
	writeJSON(w, map[string]any{
		"uptime_seconds":  uptimeSec,
		"go_version":      runtime.Version(),
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"cpus":            runtime.NumCPU(),
		"goroutines":      runtime.NumGoroutine(),
		"heap_alloc_mb":   float64(ms.HeapAlloc) / (1024 * 1024),
		"sys_mem_mb":      float64(ms.Sys) / (1024 * 1024),
		"data_disk_mb":    float64(diskBytes) / (1024 * 1024),
		"scans_active":    active,
		"scans_queued":    queued,
		"scans_total":     len(scans),
		"findings_open":   len(s.Store.Findings(storage.StateOpen)),
		"bundle_version":  s.bundleVersion(),
	})
}
