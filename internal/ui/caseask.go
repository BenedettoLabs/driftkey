package ui

import (
	"errors"
	"net/http"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Questions about one incident or host, answered from its own records.

// handleCaseAnswers lists the latest answers on a case, by its scope
// ("incident:<id>" or "host:<target>").
func (s *Server) handleCaseAnswers(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		return http.StatusBadRequest, apiError("give a scope")
	}
	list, err := scan.CaseAnswers(r.Context(), s.opts.Store, scope)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"answers": list}
}

func caseError(err error) (int, any) {
	switch {
	case errors.Is(err, scan.ErrNoIncident):
		return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	case errors.Is(err, scan.ErrNoHostCase):
		return http.StatusNotFound, apiError(err.Error())
	}
	return http.StatusBadRequest, apiError(err.Error())
}

func (s *Server) handleAskCase(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Incident string `json:"incident"`
		Host     string `json:"host"`
		Question string `json:"question"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	p, err := s.provider(r.Context())
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	c, err := scan.LoadCase(r.Context(), s.opts.Store, req.Incident, req.Host, req.Question)
	if err != nil {
		return caseError(err)
	}
	var ans *scan.CaseAnswer
	err = s.withAI(r.Context(), p, func() (err error) {
		ans, err = c.Ask(r.Context(), s.opts.Store, p, s.conf(r.Context()).AI.Redact)
		return err
	})
	_ = c.Record(r.Context(), s.opts.Store, ans, err, scan.AskLog{Who: store.Actor(r.Context()), Client: DashboardClient, Session: "dashboard"})
	if err != nil {
		// Without the AI, the records themselves still help.
		return http.StatusOK, map[string]any{"error": err.Error(), "records": c.Related(5), "not_checked": c.NotChecked}
	}
	return http.StatusOK, map[string]any{"answer": ans}
}

// handleProposeChecks puts checks an answer suggested where the person
// approves them. Nothing runs, and only what Driftkey itself would offer for
// the case is kept.
func (s *Server) handleProposeChecks(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Incident string                `json:"incident"`
		Host     string                `json:"host"`
		Checks   []agent.CheckProposal `json:"checks"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if (req.Incident == "") == (req.Host == "") || len(req.Checks) == 0 || len(req.Checks) > scan.MaxChecksAtOnce {
		return http.StatusBadRequest, apiError("name an incident or a host, and 1 to 8 checks")
	}
	for i := range req.Checks {
		req.Checks[i].Why = strings.TrimSpace(req.Checks[i].Why)
		if len(req.Checks[i].Why) > 500 {
			return http.StatusBadRequest, apiError("a reason is too long")
		}
	}
	by := "the AI"
	if p, err := s.provider(r.Context()); err == nil {
		by = p.Name()
	}
	inv, _, _, err := scan.ProposeForAssistant(r.Context(), s.opts.Store, req.Incident, req.Host, req.Checks, by)
	switch {
	case errors.Is(err, scan.ErrCaseBusy):
		return http.StatusConflict, apiError(err.Error())
	case err != nil:
		return caseError(err)
	}
	return http.StatusOK, s.investigationReply(inv)
}
