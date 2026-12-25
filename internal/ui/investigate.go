package ui

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Follow-up investigations: the AI (or fixed rules) proposes read-only
// checks from Driftkey's catalog, the person approves some, Driftkey runs
// them and the AI reads the results. Nothing runs without the approval
// call, and only checks the investigation itself proposed can be approved.

func (s *Server) investigationReply(inv *scan.Investigation) map[string]any {
	working := false
	if inv != nil {
		s.mu.Lock()
		working = s.investigating[inv.ID]
		s.mu.Unlock()
	}
	_, aiErr := s.provider(context.Background())
	out := map[string]any{"investigation": inv, "working": working, "ai": aiErr == nil, "catalog": transport.FollowUps}
	if inv != nil && s.opts.Store != nil {
		// A failed read leaves the line out; the case still shows.
		out["not_checked"], _ = scan.GapsOn(context.Background(), s.opts.Store, inv.Incident.Hosts, time.Now())
	}
	return out
}

// handleInvestigation returns an investigation by id, or the newest of a
// scope ("incident:<id>" or "host:<target>").
func (s *Server) handleInvestigation(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	q := r.URL.Query()
	if q.Get("id") == "" && q.Get("scope") == "" {
		return http.StatusBadRequest, apiError("give an id or a scope")
	}
	inv, err := scan.LoadInvestigation(r.Context(), s.opts.Store, q.Get("id"), q.Get("scope"))
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, s.investigationReply(inv)
}

func (s *Server) handleStartInvestigation(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Incident string `json:"incident"`
		Host     string `json:"host"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if (req.Incident == "") == (req.Host == "") {
		return http.StatusBadRequest, apiError("name an incident or a host")
	}
	if req.Incident != "" && len(req.Incident) < 24 {
		return http.StatusBadRequest, apiError("give the incident's full ID")
	}
	inv, err := scan.NewInvestigation(r.Context(), s.opts.Store, req.Incident, req.Host)
	switch {
	case errors.Is(err, scan.ErrNoIncident):
		return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	case errors.Is(err, scan.ErrImported), err != nil && req.Host != "":
		return http.StatusBadRequest, apiError(err.Error())
	case err != nil:
		return storeError(err)
	}
	if req.Incident != "" && inv.Incident.ID != req.Incident {
		return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	}
	if err := inv.Save(r.Context(), s.opts.Store); err != nil {
		return storeError(err)
	}
	s.investigate(inv.ID, func(ctx context.Context, inv *scan.Investigation, p ai.Provider) error {
		return s.withAI(ctx, p, func() error { return inv.Propose(ctx, s.opts.Store, p, s.conf(ctx).AI.Redact) })
	})
	return http.StatusOK, s.investigationReply(inv)
}

func (s *Server) handleRunInvestigation(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Approve []int `json:"approve"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	inv, err := scan.LoadInvestigation(r.Context(), s.opts.Store, r.PathValue("id"), "")
	if err != nil {
		return storeError(err)
	}
	if inv == nil {
		return http.StatusNotFound, apiError("no such investigation")
	}
	s.mu.Lock()
	busy := s.investigating[inv.ID]
	s.mu.Unlock()
	if busy || inv.Status != scan.InvProposed {
		return http.StatusConflict, apiError("this investigation has no checks waiting for approval")
	}
	if len(req.Approve) == 0 || len(req.Approve) > scan.MaxChecksAtOnce {
		return http.StatusBadRequest, apiError("approve between 1 and 8 checks")
	}
	approve := req.Approve
	// The work outlives the request, so carry the approver into it.
	who := store.Actor(r.Context())
	s.investigate(inv.ID, func(ctx context.Context, inv *scan.Investigation, p ai.Provider) error {
		ctx = store.WithActor(ctx, who)
		if err := inv.Run(ctx, s.opts.FollowUp, approve); err != nil {
			return err
		}
		if err := inv.Save(ctx, s.opts.Store); err != nil {
			return err
		}
		return s.withAI(ctx, p, func() error { return inv.Analyze(ctx, s.opts.Store, p, s.conf(ctx).AI.Redact) })
	})
	inv.Status = scan.InvRunning
	return http.StatusOK, s.investigationReply(inv)
}

// investigate runs one step of an investigation in the background and
// saves the outcome, failures included.
func (s *Server) investigate(id string, step func(ctx context.Context, inv *scan.Investigation, p ai.Provider) error) {
	s.mu.Lock()
	if s.investigating[id] {
		s.mu.Unlock()
		return
	}
	s.investigating[id] = true
	s.mu.Unlock()
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		defer func() {
			s.mu.Lock()
			delete(s.investigating, id)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(s.lifetime, 20*time.Minute)
		defer cancel()
		inv, err := scan.LoadInvestigation(ctx, s.opts.Store, id, "")
		if err != nil || inv == nil {
			return
		}
		p, err := s.provider(ctx)
		if err != nil {
			p = nil
		}
		if inv.Status == scan.InvProposed {
			// Show that the checks are running; the step itself still
			// sees them waiting.
			shown := *inv
			shown.Status = scan.InvRunning
			_ = shown.Save(ctx, s.opts.Store)
		}
		if err := step(ctx, inv, p); err != nil {
			inv.Status, inv.Error = scan.InvFailed, err.Error()
		}
		// Save even when the server is closing, so the record is kept.
		sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		_ = inv.Save(sctx, s.opts.Store)
	}()
}

// withAI waits for the shared AI slot around a model call, so background
// AI work never makes a request the user waits for report the AI busy.
func (s *Server) withAI(ctx context.Context, p ai.Provider, f func() error) error {
	if p == nil {
		return f()
	}
	select {
	case s.profileSlot <- struct{}{}:
		defer func() { <-s.profileSlot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return f()
}
