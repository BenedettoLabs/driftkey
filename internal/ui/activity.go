package ui

import (
	"net/http"
	"strconv"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// handleThreads groups the latest assistant calls into topics, each with
// the questions asked, the answers and the lookups made.
func (s *Server) handleThreads(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	list, err := s.opts.Store.ActivitySince(r.Context(), 0, 500)
	if err != nil {
		return storeError(err)
	}
	last := int64(0)
	if len(list) > 0 {
		last = list[0].ID
	}
	gaps, err := scan.FleetGaps(r.Context(), s.opts.Store, nil, time.Now())
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"threads": mcpserver.Threads(list), "last": last, "not_checked": gaps}
}

// handleActivity lists what AI assistants asked through `driftkey mcp`,
// newest first; ?after=<id> returns only newer records.
func (s *Server) handleActivity(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	list, err := s.opts.Store.ActivitySince(r.Context(), after, 200)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"activity": list}
}

// handleActivityItem returns one record with its result.
func (s *Server) handleActivityItem(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return http.StatusBadRequest, apiError("bad id")
	}
	a, err := s.opts.Store.ActivityByID(r.Context(), id)
	if err != nil {
		return storeError(err)
	}
	if a == nil {
		return http.StatusNotFound, apiError("no such activity")
	}
	return http.StatusOK, a
}
