package ui

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/inventory"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

const maxRole = 200

func (s *Server) profileHost(r *http.Request) (store.Host, int, any) {
	if s.opts.Store == nil {
		return store.Host{}, http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	h, err := s.opts.Store.HostByTarget(r.Context(), r.PathValue("target"))
	if err != nil {
		code, body := storeError(err)
		return h, code, body
	}
	return h, 0, nil
}

func (s *Server) profileReply(ctx context.Context, id int64) (int, any) {
	p, role, err := scan.LoadProfile(ctx, s.opts.Store, id)
	if err != nil {
		return storeError(err)
	}
	s.mu.Lock()
	working := s.profiling[id]
	s.mu.Unlock()
	gaps, err := scan.HostGaps(ctx, s.opts.Store, id, time.Now())
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"profile": p, "role": role, "working": working, "not_checked": gaps}
}

func (s *Server) handleProfile(r *http.Request) (int, any) {
	h, code, body := s.profileHost(r)
	if code != 0 {
		return code, body
	}
	return s.profileReply(r.Context(), h.ID)
}

// handleMakeProfile asks the AI about the host's latest scan, in the
// background: a local model can take minutes.
func (s *Server) handleMakeProfile(r *http.Request) (int, any) {
	h, code, body := s.profileHost(r)
	if code != 0 {
		return code, body
	}
	if _, err := s.provider(r.Context()); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	id, err := s.opts.Store.LatestScanID(r.Context(), h.ID)
	if err != nil {
		return storeError(err)
	}
	s.startProfile(h.ID, id)
	return s.profileReply(r.Context(), h.ID)
}

// startProfile describes a host in the background.
func (s *Server) startProfile(hostID, scanID int64) {
	if _, err := s.provider(s.lifetime); err != nil {
		return
	}
	s.mu.Lock()
	if s.profiling[hostID] {
		s.mu.Unlock()
		return
	}
	s.profiling[hostID] = true
	s.mu.Unlock()
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		ctx, cancel := context.WithTimeout(s.lifetime, 10*time.Minute)
		defer cancel()
		defer func() {
			s.mu.Lock()
			delete(s.profiling, hostID)
			s.mu.Unlock()
		}()
		// Profiles queue among themselves, so they never make a request the
		// user is waiting for report that the AI is busy.
		select {
		case s.profileSlot <- struct{}{}:
			defer func() { <-s.profileSlot }()
		case <-ctx.Done():
			return
		}
		// Asked again here: the choice may have changed while queued.
		p, err := s.provider(ctx)
		if err != nil {
			return
		}
		// A failure leaves no profile; the page offers to try again.
		_, _ = scan.Profile(ctx, s.opts.Store, p, scanID, s.conf(ctx).AI.Redact)
	}()
}

// Close stops background AI work and waits for it, before the store closes.
func (s *Server) Close() {
	s.stop()
	s.background.Wait()
}

func (s *Server) handleSetRole(r *http.Request) (int, any) {
	h, code, body := s.profileHost(r)
	if code != 0 {
		return code, body
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	role := strings.Join(strings.Fields(req.Role), " ")
	if len(role) > maxRole {
		return http.StatusBadRequest, apiError("keep the description under 200 characters")
	}
	if err := s.opts.Store.SetHostRole(r.Context(), h.ID, role); err != nil {
		return storeError(err)
	}
	return s.profileReply(r.Context(), h.ID)
}

func (s *Server) handleAddToGroup(r *http.Request) (int, any) {
	h, code, body := s.profileHost(r)
	if code != 0 {
		return code, body
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	name := strings.TrimSpace(req.Name)
	if !inventory.ValidGroup(name) {
		return http.StatusBadRequest, apiError("that group name is empty or too long")
	}
	if err := s.opts.Store.AddToGroup(r.Context(), name, h.Target); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"ok": true}
}
