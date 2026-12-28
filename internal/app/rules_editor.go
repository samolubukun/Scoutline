package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"scoutline/internal/engine/audits"
	"scoutline/internal/engine/signatures"
	"scoutline/internal/storage"
)

var safeRuleFileRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\.yaml$`)

// CustomRuleManager persists, validates, hot-reloads, and hashes user YAML rules.
type CustomRuleManager struct {
	dataDir string
	mu      sync.Mutex
	version string
}

// RuleBundle is the gzipped/JSON payload served to remote workers.
type RuleBundle struct {
	Version    string            `json:"version"`
	Checks     map[string]string `json:"checks,omitempty"`
	Signatures map[string]string `json:"signatures,omitempty"`
}

func OpenCustomRules(dataDir string) (*CustomRuleManager, error) {
	m := &CustomRuleManager{dataDir: dataDir}
	for _, sub := range []string{"custom_checks", "custom_signatures"} {
		if err := os.MkdirAll(filepath.Join(dataDir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	if _, err := audits.ReloadCustom(m.dir("checks")); err != nil {
		return nil, fmt.Errorf("custom checks: %w", err)
	}
	if _, err := signatures.ReloadCustom(m.dir("signatures")); err != nil {
		return nil, fmt.Errorf("custom signatures: %w", err)
	}
	m.recomputeLocked()
	return m, nil
}

func (m *CustomRuleManager) dir(kind string) string {
	if kind == "signatures" {
		return filepath.Join(m.dataDir, "custom_signatures")
	}
	return filepath.Join(m.dataDir, "custom_checks")
}

func validRuleKind(kind string) bool {
	return kind == "checks" || kind == "signatures"
}

func validRuleName(name string) bool {
	if filepath.Base(name) != name || strings.Contains(name, "..") {
		return false
	}
	return safeRuleFileRE.MatchString(name)
}

func (m *CustomRuleManager) Version() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *CustomRuleManager) recomputeLocked() {
	h := sha256.New()
	for _, kind := range []string{"checks", "signatures"} {
		dir := m.dir(kind)
		entries, _ := os.ReadDir(dir)
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			_, _ = h.Write([]byte(kind + "/" + e.Name() + "\n"))
			_, _ = h.Write(b)
			_, _ = h.Write([]byte("\n---\n"))
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	m.version = sum[:16]
}

func (m *CustomRuleManager) Bundle() RuleBundle {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := RuleBundle{
		Version:    m.version,
		Checks:     map[string]string{},
		Signatures: map[string]string{},
	}
	for _, kind := range []string{"checks", "signatures"} {
		dir := m.dir(kind)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if kind == "checks" {
				out.Checks[e.Name()] = string(b)
			} else {
				out.Signatures[e.Name()] = string(b)
			}
		}
	}
	return out
}

func (m *CustomRuleManager) List(kind string) ([]string, error) {
	if !validRuleKind(kind) {
		return nil, errors.New("kind must be checks or signatures")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, err := os.ReadDir(m.dir(kind))
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *CustomRuleManager) Read(kind, name string) (string, error) {
	if !validRuleKind(kind) {
		return "", errors.New("kind must be checks or signatures")
	}
	if !validRuleName(name) {
		return "", errors.New("invalid rule filename (use letters, digits, dashes, and .yaml)")
	}
	b, err := os.ReadFile(filepath.Join(m.dir(kind), name))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func validateRuleYAML(kind string, content []byte) (int, error) {
	if !validRuleKind(kind) {
		return 0, errors.New("kind must be checks or signatures")
	}
	if len(content) > 256<<10 {
		return 0, errors.New("rule file must be 256 KB or smaller")
	}
	if kind == "checks" {
		cs, err := audits.ParseRules(content)
		if err != nil {
			return 0, err
		}
		return len(cs), nil
	}
	rs, err := signatures.Parse(content)
	if err != nil {
		return 0, err
	}
	return len(rs), nil
}

func (m *CustomRuleManager) Save(kind, name, content string) (int, error) {
	if !validRuleKind(kind) {
		return 0, errors.New("kind must be checks or signatures")
	}
	if !validRuleName(name) {
		return 0, errors.New("invalid rule filename (use letters, digits, dashes, and .yaml)")
	}
	count, err := validateRuleYAML(kind, []byte(content))
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	path := filepath.Join(m.dir(kind), name)
	prev, hadPrev := os.ReadFile(path)
	if err := storage.WriteFile(path, []byte(content)); err != nil {
		return 0, err
	}
	// Reload and roll back atomically if duplicate IDs collide across files.
	if kind == "checks" {
		_, err = audits.ReloadCustom(m.dir(kind))
	} else {
		_, err = signatures.ReloadCustom(m.dir(kind))
	}
	if err != nil {
		if hadPrev == nil {
			_ = storage.WriteFile(path, prev)
		} else {
			_ = os.Remove(path)
		}
		if kind == "checks" {
			_, _ = audits.ReloadCustom(m.dir(kind))
		} else {
			_, _ = signatures.ReloadCustom(m.dir(kind))
		}
		return 0, err
	}
	m.recomputeLocked()
	return count, nil
}

func (m *CustomRuleManager) Delete(kind, name string) error {
	if !validRuleKind(kind) {
		return errors.New("kind must be checks or signatures")
	}
	if !validRuleName(name) {
		return errors.New("invalid rule filename")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.Remove(filepath.Join(m.dir(kind), name)); err != nil {
		return err
	}
	if kind == "checks" {
		_, _ = audits.ReloadCustom(m.dir(kind))
	} else {
		_, _ = signatures.ReloadCustom(m.dir(kind))
	}
	m.recomputeLocked()
	return nil
}

func (s *Server) bundleVersion() string {
	if s.Rules == nil {
		return ""
	}
	return s.Rules.Version()
}

func (s *Server) listCustomRules(w http.ResponseWriter, r *http.Request) {
	if s.Rules == nil {
		writeJSON(w, map[string]any{"files": []string{}, "version": ""})
		return
	}
	files, err := s.Rules.List(r.PathValue("kind"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"files": files, "version": s.Rules.Version()})
}

func (s *Server) getCustomRule(w http.ResponseWriter, r *http.Request) {
	if s.Rules == nil {
		writeErr(w, http.StatusNotFound, "custom rules not enabled")
		return
	}
	content, err := s.Rules.Read(r.PathValue("kind"), r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]any{"name": r.PathValue("name"), "content": content})
}

func (s *Server) saveCustomRule(w http.ResponseWriter, r *http.Request) {
	if s.Rules == nil {
		writeErr(w, http.StatusNotImplemented, "custom rules not enabled")
		return
	}
	var in struct {
		Content string `json:"content"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	count, err := s.Rules.Save(r.PathValue("kind"), r.PathValue("name"), in.Content)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("custom rule saved", "kind", r.PathValue("kind"), "name", r.PathValue("name"), "rules", count, "by", User(r))
	}
	writeJSON(w, map[string]any{"saved": r.PathValue("name"), "count": count, "version": s.Rules.Version()})
}

func (s *Server) deleteCustomRule(w http.ResponseWriter, r *http.Request) {
	if s.Rules == nil {
		writeErr(w, http.StatusNotImplemented, "custom rules not enabled")
		return
	}
	if err := s.Rules.Delete(r.PathValue("kind"), r.PathValue("name")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("custom rule deleted", "kind", r.PathValue("kind"), "name", r.PathValue("name"), "by", User(r))
	}
	writeJSON(w, map[string]any{"deleted": r.PathValue("name"), "version": s.Rules.Version()})
}

func (s *Server) validateCustomRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Content string `json:"content"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	count, err := validateRuleYAML(r.PathValue("kind"), []byte(in.Content))
	if err != nil {
		writeJSON(w, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"valid": true, "count": count})
}
