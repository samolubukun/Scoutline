package app

import (
	"context"
	"net/http"
	"strings"
	"time"

	"scoutline/internal/storage"
)

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Store.Schedules())
}

func (s *Server) saveSchedule(w http.ResponseWriter, r *http.Request) {
	var in storage.ScanSchedule
	if !readJSON(w, r, &in) {
		return
	}
	if id := r.PathValue("id"); id != "" {
		in.ID = id
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(w, http.StatusBadRequest, "enter a schedule name")
		return
	}
	if in.IntervalMinutes < 15 || in.IntervalMinutes > 60*24*30 {
		writeErr(w, http.StatusBadRequest, "interval must be between 15 minutes and 30 days (43200 minutes)")
		return
	}
	if _, ok := s.Store.Profile(in.ProfileID); !ok {
		writeErr(w, http.StatusBadRequest, "select a valid scan profile")
		return
	}
	in.CreatedBy = User(r)
	if in.Enabled && in.NextRun.IsZero() {
		in.NextRun = time.Now().UTC().Add(time.Duration(in.IntervalMinutes) * time.Minute)
	}
	saved, err := s.Store.SaveSchedule(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Log != nil {
		s.Log.Info("schedule saved", "id", saved.ID, "name", saved.Name, "interval_min", saved.IntervalMinutes, "enabled", saved.Enabled)
	}
	writeJSON(w, saved)
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteSchedule(id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]any{"deleted": id})
}

// RunScheduler wakes every 30 seconds and launches any enabled schedule whose NextRun has passed.
func (s *Server) RunScheduler(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.tickSchedules(now.UTC())
		}
	}
}

func (s *Server) tickSchedules(now time.Time) {
	for _, sc := range s.Store.Schedules() {
		if !sc.Enabled || sc.NextRun.IsZero() || now.Before(sc.NextRun) {
			continue
		}
		sc.LastRun = now
		sc.NextRun = now.Add(time.Duration(sc.IntervalMinutes) * time.Minute)
		sc.LastError = ""

		profile, ok := s.Store.Profile(sc.ProfileID)
		if !ok {
			sc.LastError = "linked scan profile no longer exists"
			_, _ = s.Store.SaveSchedule(sc)
			continue
		}
		req := storage.ScanRequest{
			Targets:        profile.Targets,
			Skip:           profile.Skip,
			Ports:          profile.Ports,
			Gentle:         profile.Gentle,
			Passive:        profile.Passive,
			Network:        profile.Network,
			Credentials:    profile.Credentials,
			Scanner:        profile.Scanner,
			DisabledChecks: profile.DisabledChecks,
		}
		if req.Ports == "" {
			req.Ports = "top"
		}
		scanRec, err := s.Runner.Enqueue(req, "schedule:"+sc.Name)
		if err != nil {
			sc.LastError = err.Error()
			if s.Log != nil {
				s.Log.Warn("scheduled scan failed", "schedule", sc.Name, "err", err)
			}
		} else {
			sc.LastScanID = scanRec.ID
			if s.Log != nil {
				s.Log.Info("scheduled scan queued", "schedule", sc.Name, "scan", scanRec.ID)
			}
		}
		_, _ = s.Store.SaveSchedule(sc)
	}
}
