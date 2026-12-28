package app

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"scoutline/internal/storage"
)

// Roles for multi-user RBAC and API keys.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

func ValidRole(role string) bool {
	return role == RoleAdmin || role == RoleOperator || role == RoleViewer
}

func roleRank(role string) int {
	switch role {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

type ctxRole struct{}

// Role returns the authenticated user's role from the request context.
func Role(r *http.Request) string {
	role, _ := r.Context().Value(ctxRole{}).(string)
	if role == "" {
		return RoleAdmin
	}
	return role
}

// UserInfo is the public representation of a user account (no hash/salt).
type UserInfo struct {
	User       string    `json:"user"`
	Role       string    `json:"role"`
	MustChange bool      `json:"must_change"`
	CreatedAt  time.Time `json:"created_at,omitzero"`
}

type userRecord struct {
	User       string    `json:"user"`
	Role       string    `json:"role"`
	Salt       string    `json:"salt"`
	Hash       string    `json:"hash"`
	Iterations int       `json:"iterations"`
	MustChange bool      `json:"must_change"`
	CreatedAt  time.Time `json:"created_at,omitzero"`
}

var usernameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,48}$`)

func (a *Auth) usersPath() string { return filepath.Join(a.dir, "users.json") }

func (a *Auth) loadUsersLocked() ([]userRecord, error) {
	b, err := os.ReadFile(a.usersPath())
	if err == nil {
		var list []userRecord
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].Role == "" {
				list[i].Role = RoleAdmin
			}
		}
		return list, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Transparent migration from single account.json.
	if a.acc.User != "" {
		return []userRecord{{
			User:       a.acc.User,
			Role:       RoleAdmin,
			Salt:       a.acc.Salt,
			Hash:       a.acc.Hash,
			Iterations: a.acc.Iterations,
			MustChange: a.acc.MustChange,
		}}, nil
	}
	return nil, nil
}

func (a *Auth) saveUsersLocked(list []userRecord) error {
	b, _ := json.MarshalIndent(list, "", "  ")
	return storage.WriteFile(a.usersPath(), b)
}

func hashPassword(pw string) (saltB64, hashB64 string, iter int, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", 0, err
	}
	h, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", "", 0, err
	}
	return base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(h), pbkdf2Iterations, nil
}

func checkUserHash(u userRecord, pw string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(u.Salt)
	want, err2 := base64.StdEncoding.DecodeString(u.Hash)
	if err1 != nil || err2 != nil || u.Iterations <= 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, u.Iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ListUsers returns all accounts without password hashes.
func (a *Auth) ListUsers() []UserInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.loadUsersLocked()
	if err != nil {
		return []UserInfo{}
	}
	out := make([]UserInfo, 0, len(list))
	for _, u := range list {
		out = append(out, UserInfo{User: u.User, Role: u.Role, MustChange: u.MustChange, CreatedAt: u.CreatedAt})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].User) < strings.ToLower(out[j].User) })
	return out
}

// RoleOf returns a user's current role (defaults to admin for legacy single account).
func (a *Auth) RoleOf(user string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.loadUsersLocked()
	if err != nil {
		return RoleAdmin
	}
	for _, u := range list {
		if u.User == user {
			return u.Role
		}
	}
	return ""
}

// MustChangeFor reports whether the specified user must change their password.
func (a *Auth) MustChangeFor(user string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.loadUsersLocked()
	if err != nil {
		return a.acc.MustChange
	}
	for _, u := range list {
		if u.User == user {
			return u.MustChange
		}
	}
	return false
}

// CreateUser adds a new account with a role.
func (a *Auth) CreateUser(user, password, role string) (UserInfo, error) {
	user = strings.TrimSpace(user)
	if !usernameRE.MatchString(user) {
		return UserInfo{}, errors.New("username must be 2–49 characters (letters, digits, ., _, -)")
	}
	if utf8.RuneCountInString(password) < MinPasswordLen {
		return UserInfo{}, errors.New("choose a password of at least 12 characters")
	}
	if !ValidRole(role) {
		return UserInfo{}, errors.New("role must be admin, operator, or viewer")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.loadUsersLocked()
	if err != nil {
		return UserInfo{}, err
	}
	for _, u := range list {
		if strings.EqualFold(u.User, user) {
			return UserInfo{}, errors.New("a user with that name already exists")
		}
	}
	salt, hash, iter, err := hashPassword(password)
	if err != nil {
		return UserInfo{}, err
	}
	rec := userRecord{
		User:       user,
		Role:       role,
		Salt:       salt,
		Hash:       hash,
		Iterations: iter,
		CreatedAt:  time.Now().UTC(),
	}
	list = append(list, rec)
	if err := a.saveUsersLocked(list); err != nil {
		return UserInfo{}, err
	}
	return UserInfo{User: rec.User, Role: rec.Role, MustChange: rec.MustChange, CreatedAt: rec.CreatedAt}, nil
}

// UpdateUser updates role and/or resets password for an existing account.
func (a *Auth) UpdateUser(user, role, newPassword string) (UserInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.loadUsersLocked()
	if err != nil {
		return UserInfo{}, err
	}
	idx := -1
	admins := 0
	for i, u := range list {
		if u.Role == RoleAdmin {
			admins++
		}
		if u.User == user {
			idx = i
		}
	}
	if idx < 0 {
		return UserInfo{}, errors.New("user not found")
	}
	if role != "" {
		if !ValidRole(role) {
			return UserInfo{}, errors.New("role must be admin, operator, or viewer")
		}
		if list[idx].Role == RoleAdmin && role != RoleAdmin && admins <= 1 {
			return UserInfo{}, errors.New("cannot demote the last admin account")
		}
		list[idx].Role = role
	}
	if newPassword != "" {
		if utf8.RuneCountInString(newPassword) < MinPasswordLen {
			return UserInfo{}, errors.New("choose a password of at least 12 characters")
		}
		salt, hash, iter, err := hashPassword(newPassword)
		if err != nil {
			return UserInfo{}, err
		}
		list[idx].Salt, list[idx].Hash, list[idx].Iterations, list[idx].MustChange = salt, hash, iter, false
		if list[idx].User == a.acc.User {
			a.acc.Salt, a.acc.Hash, a.acc.Iterations, a.acc.MustChange = salt, hash, iter, false
			b, _ := json.MarshalIndent(a.acc, "", " ")
			_ = storage.WriteFile(filepath.Join(a.dir, "account.json"), b)
		}
	}
	if err := a.saveUsersLocked(list); err != nil {
		return UserInfo{}, err
	}
	u := list[idx]
	return UserInfo{User: u.User, Role: u.Role, MustChange: u.MustChange, CreatedAt: u.CreatedAt}, nil
}

// DeleteUser removes an account unless it is the last admin.
func (a *Auth) DeleteUser(user string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	list, err := a.loadUsersLocked()
	if err != nil {
		return err
	}
	admins := 0
	for _, u := range list {
		if u.Role == RoleAdmin {
			admins++
		}
	}
	out := make([]userRecord, 0, len(list))
	found := false
	for _, u := range list {
		if u.User == user {
			if u.Role == RoleAdmin && admins <= 1 {
				return errors.New("cannot delete the last admin account")
			}
			found = true
			continue
		}
		out = append(out, u)
	}
	if !found {
		return errors.New("user not found")
	}
	for tok, s := range a.sessions {
		if s.User == user {
			delete(a.sessions, tok)
		}
	}
	return a.saveUsersLocked(out)
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Auth.ListUsers())
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		User     string `json:"user"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Role == "" {
		in.Role = RoleViewer
	}
	u, err := s.Auth.CreateUser(in.User, in.Password, in.Role)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("user created", "user", u.User, "role", u.Role, "by", User(r))
	}
	writeJSON(w, u)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("user")
	var in struct {
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	u, err := s.Auth.UpdateUser(target, in.Role, in.Password)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("user updated", "user", u.User, "role", u.Role, "by", User(r))
	}
	writeJSON(w, u)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("user")
	if target == User(r) {
		writeErr(w, http.StatusBadRequest, "cannot delete your own signed-in account")
		return
	}
	if err := s.Auth.DeleteUser(target); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("user deleted", "user", target, "by", User(r))
	}
	writeJSON(w, map[string]any{"deleted": target})
}

func withRole(r *http.Request, role string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxRole{}, role))
}
