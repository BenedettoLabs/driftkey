package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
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
	threads := mcpserver.Threads(list)
	for _, t := range threads {
		for _, k := range t.Asks {
			if k.NotChecked, err = s.askGaps(r.Context(), k); err != nil {
				return storeError(err)
			}
		}
	}
	return http.StatusOK, map[string]any{"threads": threads, "last": last, "not_checked": gaps}
}

// askGaps collects what the searches behind an answer recorded as not
// checked, one entry per gap.
func (s *Server) askGaps(ctx context.Context, k *mcpserver.Ask) ([]agent.Gap, error) {
	var out []agent.Gap
	seen := map[string]bool{}
	for _, c := range k.Calls {
		if k.Answer == "" || c.Tool != "search_fleet" && c.Tool != scan.HuntTool && c.Tool != scan.CaseAskTool && c.Tool != scan.CaseSaveTool {
			continue
		}
		a, err := s.opts.Store.ActivityByID(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		var res struct {
			NotChecked []agent.Gap `json:"not_checked"`
			Hunt       struct {
				NotChecked []agent.Gap `json:"not_checked"`
			} `json:"hunt"`
		}
		if a == nil || json.Unmarshal(a.Result, &res) != nil {
			continue
		}
		for _, g := range append(res.NotChecked, res.Hunt.NotChecked...) {
			if !seen[g.What] {
				seen[g.What] = true
				out = append(out, g)
			}
		}
	}
	return out, nil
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
