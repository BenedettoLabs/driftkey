package ui

import (
	"errors"
	"net/http"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// handleAskSchema tells the Ask page what a structured search can use.
func (s *Server) handleAskSchema(r *http.Request) (int, any) {
	_, aiErr := s.opts.Provider(s.opts.Config.AI)
	return http.StatusOK, map[string]any{"ai": aiErr == nil, "fields": fleet.Fields, "kinds": fleet.KindNames, "ops": fleet.Ops}
}

// handleAsk answers a question about the fleet from Driftkey's records. It
// reads only the store: nothing runs on a host.
func (s *Server) handleAsk(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Question string       `json:"question"`
		Query    *fleet.Query `json:"query"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	req.Question = strings.TrimSpace(req.Question)
	if len(req.Question) > agent.MaxQuestion {
		return http.StatusBadRequest, apiError("ask a shorter question")
	}
	if req.Question == "" && req.Query == nil {
		return http.StatusBadRequest, apiError("ask a question")
	}
	var p ai.Provider
	if req.Question != "" {
		var err error
		if p, err = s.opts.Provider(s.opts.Config.AI); err != nil {
			if req.Query == nil {
				return http.StatusBadRequest, apiError(scan.ErrNeedAI.Error())
			}
			p = nil
		}
	}
	var ans *scan.Answer
	err := s.withAI(r.Context(), p, func() error {
		var err error
		ans, err = scan.Ask(r.Context(), s.opts.Store, p, req.Question, req.Query, s.opts.Config.AI.Redact)
		return err
	})
	switch {
	case errors.Is(err, scan.ErrNeedAI):
		return http.StatusBadRequest, apiError(err.Error())
	case err != nil && req.Query != nil:
		return http.StatusBadRequest, apiError(err.Error())
	case err != nil:
		return http.StatusBadGateway, apiError(err.Error())
	}
	return http.StatusOK, ans
}
