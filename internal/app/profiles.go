package app

import (
	"net/http"
	"strings"

	"scoutline/internal/engine/probe"
	"scoutline/internal/storage"
)

func (s *Server) listProfiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Store.Profiles())
}

func (s *Server) saveProfile(w http.ResponseWriter, r *http.Request) {
	var in storage.ScanProfile
	if !readJSON(w, r, &in) {
		return
	}
	if id := r.PathValue("id"); id != "" {
		in.ID = id
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(w, http.StatusBadRequest, "enter a profile name")
		return
	}
	in.Targets = clean(in.Targets)
	in.Skip = clean(in.Skip)
	if in.Ports == "" {
		in.Ports = "top"
	}
	if _, err := probe.ParsePorts(in.Ports); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	in.UpdatedBy = User(r)
	saved, err := s.Store.SaveProfile(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("scan profile saved", "id", saved.ID, "name", saved.Name, "by", User(r))
	}
	writeJSON(w, saved)
}

func (s *Server) deleteProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteProfile(id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]any{"deleted": id})
}

func (s *Server) runProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.Store.Profile(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	req := storage.ScanRequest{
		Targets:        p.Targets,
		Skip:           p.Skip,
		Ports:          p.Ports,
		Gentle:         p.Gentle,
		Passive:        p.Passive,
		Network:        p.Network,
		Credentials:    p.Credentials,
		Scanner:        p.Scanner,
		DisabledChecks: p.DisabledChecks,
	}
	if req.Ports == "" {
		req.Ports = "top"
	}
	sc, err := s.Runner.Enqueue(req, User(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("scan queued from profile", "scan", sc.ID, "profile", p.Name, "by", User(r))
	}
	writeJSON(w, sc)
}
