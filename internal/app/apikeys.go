package app

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"scoutline/internal/storage"
)

const apiKeyPrefix = "sk_sl_"

// APIKey is stored metadata for an API key. Plaintext keys are never persisted.
type APIKey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Prefix    string    `json:"prefix"`
	Hash      string    `json:"-"`
	Role      string    `json:"role"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	LastUsed  time.Time `json:"last_used,omitzero"`
	Revoked   bool      `json:"revoked,omitempty"`
}

type apiKeyRecord struct {
	APIKey
	HashHex string `json:"hash"`
}

// APIKeyStore manages hashed X-API-Key tokens in <data>/apikeys.json.
type APIKeyStore struct {
	path string
	mu   sync.Mutex
	keys []apiKeyRecord
}

func OpenAPIKeys(dir string) (*APIKeyStore, error) {
	ks := &APIKeyStore{path: filepath.Join(dir, "apikeys.json")}
	b, err := os.ReadFile(ks.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ks, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, &ks.keys); err != nil {
		return nil, err
	}
	return ks, nil
}

func (k *APIKeyStore) List() []APIKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]APIKey, 0, len(k.keys))
	for _, r := range k.keys {
		out = append(out, r.APIKey)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (k *APIKeyStore) Create(name, role, by string) (APIKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return APIKey{}, "", errors.New("enter a name for this API key")
	}
	if !ValidRole(role) {
		return APIKey{}, "", errors.New("role must be admin, operator, or viewer")
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return APIKey{}, "", err
	}
	secret := apiKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(secret))
	rec := apiKeyRecord{
		APIKey: APIKey{
			ID:        storage.NewEntityID("key"),
			Name:      name,
			Prefix:    secret[:12] + "…",
			Role:      role,
			CreatedBy: by,
			CreatedAt: time.Now().UTC(),
		},
		HashHex: hex.EncodeToString(sum[:]),
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys = append(k.keys, rec)
	if err := k.saveLocked(); err != nil {
		return APIKey{}, "", err
	}
	return rec.APIKey, secret, nil
}

func (k *APIKeyStore) Revoke(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.keys {
		if k.keys[i].ID == id {
			k.keys[i].Revoked = true
			return k.saveLocked()
		}
	}
	return errors.New("API key not found")
}

// Verify checks a plaintext X-API-Key token and returns the pseudo-user and role.
func (k *APIKeyStore) Verify(token string) (user, role string, ok bool) {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, apiKeyPrefix) {
		return "", "", false
	}
	sum := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(sum[:])

	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.keys {
		r := &k.keys[i]
		if r.Revoked {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(r.HashHex), []byte(want)) == 1 {
			r.LastUsed = time.Now().UTC()
			_ = k.saveLocked()
			return "key:" + r.Name, r.Role, true
		}
	}
	return "", "", false
}

func (k *APIKeyStore) saveLocked() error {
	b, _ := json.MarshalIndent(k.keys, "", "  ")
	return storage.WriteFile(k.path, b)
}

func (s *Server) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	if s.Keys == nil {
		writeJSON(w, []APIKey{})
		return
	}
	writeJSON(w, s.Keys.List())
}

func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	if s.Keys == nil {
		writeErr(w, http.StatusNotImplemented, "API keys are not enabled")
		return
	}
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Role == "" {
		in.Role = RoleOperator
	}
	meta, secret, err := s.Keys.Create(in.Name, in.Role, User(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("api key created", "id", meta.ID, "name", meta.Name, "role", meta.Role, "by", User(r))
	}
	writeJSON(w, map[string]any{"key": meta, "token": secret})
}

func (s *Server) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	if s.Keys == nil {
		writeErr(w, http.StatusNotImplemented, "API keys are not enabled")
		return
	}
	id := r.PathValue("id")
	if err := s.Keys.Revoke(id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("api key revoked", "id", id, "by", User(r))
	}
	writeJSON(w, map[string]any{"revoked": id})
}
