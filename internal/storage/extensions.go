package storage

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxSnapshots is the maximum number of dashboard trend snapshots kept on disk.
const MaxSnapshots = 180

// PostureSnapshot captures aggregate risk counts after a scan completes.
type PostureSnapshot struct {
	At       time.Time `json:"at"`
	ScanID   string    `json:"scan_id,omitempty"`
	Hosts    int       `json:"hosts"`
	Open     int       `json:"open"`
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Medium   int       `json:"medium"`
	Low      int       `json:"low"`
	Info     int       `json:"info"`
	KEV      int       `json:"kev"`
	Likely   int       `json:"likely"`
}

// ScanProfile is a reusable scan configuration preset.
type ScanProfile struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Targets        []string  `json:"targets"`
	Skip           []string  `json:"skip,omitempty"`
	Ports          string    `json:"ports"`
	Gentle         bool      `json:"gentle,omitempty"`
	Passive        bool      `json:"passive,omitempty"`
	Network        string    `json:"network,omitempty"`
	Credentials    []string  `json:"credentials,omitempty"`
	Scanner        string    `json:"scanner,omitempty"`
	DisabledChecks []string  `json:"disabled_checks,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
}

// ScanSchedule triggers a saved scan profile on a recurring interval.
type ScanSchedule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	ProfileID       string    `json:"profile_id"`
	IntervalMinutes int       `json:"interval_minutes"`
	Enabled         bool      `json:"enabled"`
	NextRun         time.Time `json:"next_run"`
	LastRun         time.Time `json:"last_run,omitzero"`
	LastScanID      string    `json:"last_scan_id,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	CreatedBy       string    `json:"created_by,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// NewEntityID returns a compact random hex identifier.
func NewEntityID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func (s *Store) Snapshots() []PostureSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []PostureSnapshot
	if err := readJSON(filepath.Join(s.dir, "snapshots.json"), &list); err != nil {
		return nil
	}
	return list
}

func (s *Store) RecordSnapshot(scanID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []PostureSnapshot
	if err := readJSON(filepath.Join(s.dir, "snapshots.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	snap := PostureSnapshot{At: time.Now().UTC(), ScanID: scanID}
	hostSet := map[string]bool{}
	for _, t := range s.findings {
		if t.State != StateOpen {
			continue
		}
		snap.Open++
		if t.IP != "" {
			hostSet[t.IP] = true
		} else if t.Host != "" {
			hostSet[t.Host] = true
		}
		switch t.Severity {
		case "critical":
			snap.Critical++
		case "high":
			snap.High++
		case "medium":
			snap.Medium++
		case "low":
			snap.Low++
		default:
			snap.Info++
		}
		if t.KEV {
			snap.KEV++
		} else if t.EPSS >= 0.10 {
			snap.Likely++
		}
	}
	snap.Hosts = len(hostSet)
	list = append(list, snap)
	if len(list) > MaxSnapshots {
		list = list[len(list)-MaxSnapshots:]
	}
	return writeJSON(filepath.Join(s.dir, "snapshots.json"), list)
}

func (s *Store) Profiles() []ScanProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ScanProfile
	if err := readJSON(filepath.Join(s.dir, "profiles.json"), &list); err != nil {
		return []ScanProfile{}
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	return list
}

func (s *Store) Profile(id string) (ScanProfile, bool) {
	for _, p := range s.Profiles() {
		if p.ID == id {
			return p, true
		}
	}
	return ScanProfile{}, false
}

func (s *Store) SaveProfile(p ScanProfile) (ScanProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ScanProfile
	if err := readJSON(filepath.Join(s.dir, "profiles.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ScanProfile{}, err
	}
	now := time.Now().UTC()
	if p.ID == "" {
		p.ID = NewEntityID("prf")
		p.CreatedAt = now
		p.UpdatedAt = now
		list = append(list, p)
	} else {
		found := false
		for i := range list {
			if list[i].ID == p.ID {
				p.CreatedAt = list[i].CreatedAt
				p.UpdatedAt = now
				list[i] = p
				found = true
				break
			}
		}
		if !found {
			return ScanProfile{}, errors.New("profile not found")
		}
	}
	if err := writeJSON(filepath.Join(s.dir, "profiles.json"), list); err != nil {
		return ScanProfile{}, err
	}
	return p, nil
}

func (s *Store) DeleteProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ScanProfile
	if err := readJSON(filepath.Join(s.dir, "profiles.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out := make([]ScanProfile, 0, len(list))
	removed := false
	for _, p := range list {
		if p.ID == id {
			removed = true
			continue
		}
		out = append(out, p)
	}
	if !removed {
		return errors.New("profile not found")
	}
	return writeJSON(filepath.Join(s.dir, "profiles.json"), out)
}

func (s *Store) Schedules() []ScanSchedule {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ScanSchedule
	if err := readJSON(filepath.Join(s.dir, "schedules.json"), &list); err != nil {
		return []ScanSchedule{}
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	return list
}

func (s *Store) SaveSchedule(sc ScanSchedule) (ScanSchedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ScanSchedule
	if err := readJSON(filepath.Join(s.dir, "schedules.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ScanSchedule{}, err
	}
	now := time.Now().UTC()
	sc.UpdatedAt = now
	if sc.ID == "" {
		sc.ID = NewEntityID("sch")
		if sc.NextRun.IsZero() && sc.Enabled {
			sc.NextRun = now.Add(time.Duration(sc.IntervalMinutes) * time.Minute)
		}
		list = append(list, sc)
	} else {
		found := false
		for i := range list {
			if list[i].ID == sc.ID {
				list[i] = sc
				found = true
				break
			}
		}
		if !found {
			return ScanSchedule{}, errors.New("schedule not found")
		}
	}
	if err := writeJSON(filepath.Join(s.dir, "schedules.json"), list); err != nil {
		return ScanSchedule{}, err
	}
	return sc, nil
}

func (s *Store) DeleteSchedule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ScanSchedule
	if err := readJSON(filepath.Join(s.dir, "schedules.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out := make([]ScanSchedule, 0, len(list))
	removed := false
	for _, sc := range list {
		if sc.ID == id {
			removed = true
			continue
		}
		out = append(out, sc)
	}
	if !removed {
		return errors.New("schedule not found")
	}
	return writeJSON(filepath.Join(s.dir, "schedules.json"), out)
}

func (s *Store) AllHostTags() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var m map[string][]string
	if err := readJSON(filepath.Join(s.dir, "host_tags.json"), &m); err != nil || m == nil {
		return map[string][]string{}
	}
	return m
}

func (s *Store) HostTags(ip string) []string {
	m := s.AllHostTags()
	return m[ip]
}

func (s *Store) SetHostTags(ip string, tags []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string][]string{}
	if err := readJSON(filepath.Join(s.dir, "host_tags.json"), &m); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seen := map[string]bool{}
	cleaned := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" || len(t) > 40 {
			continue
		}
		k := strings.ToLower(t)
		if !seen[k] {
			seen[k] = true
			cleaned = append(cleaned, t)
		}
		if len(cleaned) >= 20 {
			break
		}
	}
	if len(cleaned) == 0 {
		delete(m, ip)
	} else {
		m[ip] = cleaned
	}
	if err := writeJSON(filepath.Join(s.dir, "host_tags.json"), m); err != nil {
		return nil, err
	}
	return cleaned, nil
}

// Webhook defines an outbound notification endpoint (JSON, Slack, or Discord).
type Webhook struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	URL        string    `json:"url"`
	Format     string    `json:"format"` // json | slack | discord
	Secret     string    `json:"secret,omitempty"`
	Events     []string  `json:"events"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	LastSent   time.Time `json:"last_sent,omitzero"`
	LastStatus int       `json:"last_status,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

func (s *Store) Webhooks() []Webhook {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []Webhook
	if err := readJSON(filepath.Join(s.dir, "webhooks.json"), &list); err != nil {
		return nil
	}
	return list
}

func (s *Store) SaveWebhook(w Webhook) (Webhook, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []Webhook
	if err := readJSON(filepath.Join(s.dir, "webhooks.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Webhook{}, err
	}
	now := time.Now().UTC()
	if w.ID == "" {
		w.ID = NewEntityID("wh")
		w.CreatedAt = now
		list = append(list, w)
	} else {
		found := false
		for i := range list {
			if list[i].ID == w.ID {
				if w.Secret == "" {
					w.Secret = list[i].Secret
				}
				w.CreatedAt = list[i].CreatedAt
				w.LastSent = list[i].LastSent
				w.LastStatus = list[i].LastStatus
				w.LastError = list[i].LastError
				list[i] = w
				found = true
				break
			}
		}
		if !found {
			return Webhook{}, errors.New("webhook not found")
		}
	}
	if err := writeJSON(filepath.Join(s.dir, "webhooks.json"), list); err != nil {
		return Webhook{}, err
	}
	return w, nil
}

func (s *Store) UpdateWebhookStatus(id string, status int, lastErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []Webhook
	if err := readJSON(filepath.Join(s.dir, "webhooks.json"), &list); err != nil {
		return
	}
	for i := range list {
		if list[i].ID == id {
			list[i].LastSent = time.Now().UTC()
			list[i].LastStatus = status
			list[i].LastError = lastErr
			_ = writeJSON(filepath.Join(s.dir, "webhooks.json"), list)
			return
		}
	}
}

func (s *Store) DeleteWebhook(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []Webhook
	if err := readJSON(filepath.Join(s.dir, "webhooks.json"), &list); err != nil {
		return errors.New("webhook not found")
	}
	var out []Webhook
	removed := false
	for _, w := range list {
		if w.ID == id {
			removed = true
			continue
		}
		out = append(out, w)
	}
	if !removed {
		return errors.New("webhook not found")
	}
	return writeJSON(filepath.Join(s.dir, "webhooks.json"), out)
}
