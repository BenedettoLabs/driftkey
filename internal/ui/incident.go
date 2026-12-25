package ui

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// handleIncidents links the fleet's alerts and unreviewed changes into
// incidents, with any saved AI story of each.
func (s *Server) handleIncidents(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	prints, err := scan.ItemPrints(r.Context(), s.opts.Store) // before the incidents
	if err != nil {
		return storeError(err)
	}
	incs, common, err := scan.Incidents(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	if incs == nil {
		incs = []incident.Incident{}
	}
	if len(common) > 20 {
		common = common[:20]
	}
	if common == nil {
		common = []incident.Link{}
	}
	stories := map[string]*agent.Story{}
	working := []string{}
	failed := map[string]string{}
	s.mu.Lock()
	for _, inc := range incs {
		if s.telling[inc.ID] {
			working = append(working, inc.ID)
		}
		if msg := s.tellFailed[inc.ID]; msg != "" {
			failed[inc.ID] = msg
		}
	}
	s.mu.Unlock()
	for _, inc := range incs {
		st, err := scan.LoadStory(r.Context(), s.opts.Store, inc.ID)
		if err != nil {
			return storeError(err)
		}
		if st != nil {
			stories[inc.ID] = st
		}
	}
	plans := map[string][]scan.Action{}
	steps := map[string][]string{}
	seen := map[string]scan.Shown{} // sent back with a decision
	for _, inc := range incs {
		seen[inc.ID] = scan.ShownOf(inc, prints)
		plan, err := scan.ResponsePlan(r.Context(), s.opts.Store, inc)
		if err != nil {
			return storeError(err)
		}
		plans[inc.ID] = plan
		for _, e := range inc.Events {
			steps[inc.ID] = append(steps[inc.ID], scan.StepID(e))
		}
	}
	notes, err := s.opts.Store.CaseNotes(r.Context())
	if err != nil {
		return storeError(err)
	}
	closed, err := scan.ClosedIncidents(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	for i := range closed {
		closed[i].Report = "" // fetched when asked for
	}
	gaps := map[string][]agent.Gap{}
	for _, inc := range incs {
		g, err := scan.GapsOn(r.Context(), s.opts.Store, inc.Hosts, time.Now())
		if err != nil {
			return storeError(err)
		}
		if g != nil {
			gaps[inc.ID] = g
		}
	}
	_, aiErr := s.provider(r.Context())
	return http.StatusOK, map[string]any{"not_checked": gaps, "plans": plans, "steps": steps, "seen": seen, "notes": notes, "closed": closed, "incidents": incs, "stories": stories, "working": working, "failed": failed, "widespread": common, "ai": aiErr == nil}
}

// handleTellIncident asks the AI for an incident's story, in the
// background.
func (s *Server) handleTellIncident(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	p, err := s.provider(r.Context())
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	id := r.PathValue("id")
	incs, _, err := scan.Incidents(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	var inc *incident.Incident
	for i := range incs {
		if incs[i].ID == id {
			inc = &incs[i]
		}
	}
	if inc == nil {
		return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	}
	s.mu.Lock()
	if s.telling[id] {
		s.mu.Unlock()
		return http.StatusOK, map[string]any{"working": true}
	}
	s.telling[id] = true
	delete(s.tellFailed, id)
	s.mu.Unlock()
	s.background.Add(1)
	go func(inc incident.Incident) {
		defer s.background.Done()
		defer func() {
			s.mu.Lock()
			delete(s.telling, inc.ID)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(s.lifetime, 10*time.Minute)
		defer cancel()
		select {
		case s.profileSlot <- struct{}{}:
			defer func() { <-s.profileSlot }()
		case <-ctx.Done():
			return
		}
		if _, err := scan.TellIncident(ctx, s.opts.Store, p, inc, s.conf(ctx).AI.Redact); err != nil {
			s.mu.Lock()
			if len(s.tellFailed) >= 100 {
				clear(s.tellFailed)
			}
			s.tellFailed[inc.ID] = err.Error()
			s.mu.Unlock()
		}
	}(*inc)
	return http.StatusOK, map[string]any{"working": true}
}

// handleIncidentReport writes a draft report of an incident, in Markdown.
func (s *Server) handleIncidentReport(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	id := r.PathValue("id")
	inc, err := scan.FindIncident(r.Context(), s.opts.Store, id)
	if errors.Is(err, scan.ErrNoIncident) || (err == nil && inc.ID != id) {
		return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	}
	if err != nil {
		return storeError(err)
	}
	md, err := scan.IncidentReport(r.Context(), s.opts.Store, inc, s.opts.Version, s.conf(r.Context()).AI.Redact)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"markdown": md, "filename": "incident-" + inc.ID[:12] + ".md"}
}

// handleIncidentLogins lists the SSH logins around an incident. It is apart
// from the list of incidents because it reads whole scans.
func (s *Server) handleIncidentLogins(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	id := r.PathValue("id")
	inc, err := scan.FindIncident(r.Context(), s.opts.Store, id)
	if errors.Is(err, scan.ErrNoIncident) || (err == nil && inc.ID != id) {
		return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	}
	if err != nil {
		return storeError(err)
	}
	hosts, err := scan.IncidentLogins(r.Context(), s.opts.Store, inc)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"hosts": hosts, "reasons": incident.LoginReasons}
}
