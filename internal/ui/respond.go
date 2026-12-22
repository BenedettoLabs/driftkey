package ui

// Responding to and closing incidents. These record what the person did and
// decided; nothing here runs on a host.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// incidentFor finds the incident a request names, exactly as it is now.
func (s *Server) incidentFor(ctx context.Context, id string) (incident.Incident, int, any) {
	if s.opts.Store == nil {
		return incident.Incident{}, http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	inc, err := scan.FindIncident(ctx, s.opts.Store, id)
	if errors.Is(err, scan.ErrNoIncident) || (err == nil && inc.ID != id) {
		return inc, http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
	}
	if err != nil {
		code, body := storeError(err)
		return inc, code, body
	}
	return inc, 0, nil
}

// eventFor finds the event a response step is about.
func eventFor(inc incident.Incident, step string) (incident.Event, bool) {
	for _, e := range inc.Events {
		if scan.StepID(e) == step {
			return e, true
		}
	}
	return incident.Event{}, false
}

func (s *Server) handleStepDone(r *http.Request) (int, any) {
	inc, code, body := s.incidentFor(r.Context(), r.PathValue("id"))
	if body != nil {
		return code, body
	}
	var req struct {
		Step string `json:"step"`
		Done bool   `json:"done"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if _, ok := eventFor(inc, req.Step); !ok {
		return http.StatusNotFound, apiError("that is not part of this incident any more; reload it")
	}
	if err := s.opts.Store.SetStepDone(r.Context(), req.Step, req.Done); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"done": req.Done}
}

func (s *Server) handleStepNormal(r *http.Request) (int, any) {
	inc, code, body := s.incidentFor(r.Context(), r.PathValue("id"))
	if body != nil {
		return code, body
	}
	var req struct {
		Step string `json:"step"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	// The timeline shows the same thing on several hosts as one line, so
	// one decision covers every event of that line.
	first, ok := eventFor(inc, req.Step)
	if !ok {
		return http.StatusNotFound, apiError("that is not part of this incident any more; reload it")
	}
	n := 0
	for _, e := range inc.Members() {
		if e.Source != first.Source || e.Kind != first.Kind || e.Key != first.Key || e.Title != first.Title {
			continue
		}
		if err := scan.Normal(r.Context(), s.opts.Store, e); err != nil {
			return storeError(err)
		}
		n++
	}
	return http.StatusOK, map[string]any{"accepted": n}
}

func (s *Server) handleCaseNote(r *http.Request) (int, any) {
	inc, code, body := s.incidentFor(r.Context(), r.PathValue("id"))
	if body != nil {
		return code, body
	}
	var req struct {
		Note string `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if err := s.opts.Store.SetCaseNote(r.Context(), inc.ID, strings.TrimSpace(req.Note)); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	return http.StatusOK, map[string]any{"saved": true}
}

func (s *Server) handleCloseIncident(r *http.Request) (int, any) {
	s.closing.Lock()
	defer s.closing.Unlock()
	inc, code, body := s.incidentFor(r.Context(), r.PathValue("id"))
	if body != nil {
		return code, body
	}
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if req.Status != store.CaseResolved && req.Status != store.CaseFalseAlarm {
		return http.StatusBadRequest, apiError("status must be resolved or false_alarm")
	}
	if err := store.CheckNote(strings.TrimSpace(req.Note)); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	err := scan.CloseIncident(r.Context(), s.opts.Store, inc, req.Status, strings.TrimSpace(req.Note), s.opts.Version, s.conf(r.Context()).AI.Redact)
	if errors.Is(err, scan.ErrStillThere) {
		return http.StatusConflict, apiError(err.Error())
	}
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"closed": true}
}

func (s *Server) handleClosedReport(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	n, err := strconv.ParseInt(r.PathValue("n"), 10, 64)
	if err != nil {
		return http.StatusNotFound, apiError("no such record")
	}
	all, err := scan.ClosedIncidents(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	for _, c := range all {
		if c.ID == n {
			return http.StatusOK, map[string]any{"markdown": c.Report, "filename": "incident-closed-" + strconv.FormatInt(n, 10) + ".md"}
		}
	}
	return http.StatusNotFound, apiError("no such record")
}
