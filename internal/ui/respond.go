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

// handleStepNormal accepts one line of the timeline: {step, seen}. The same
// thing on several hosts is one line, so seen names every event of it that the
// person was shown, with its fingerprint from GET /api/incidents. Exactly
// those are accepted, all or none; one that joined since stays in the incident.
func (s *Server) handleStepNormal(r *http.Request) (int, any) {
	inc, code, body := s.incidentFor(r.Context(), r.PathValue("id"))
	if body != nil {
		return code, body
	}
	var req struct {
		Step string            `json:"step"`
		Seen map[string]string `json:"seen"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	first, ok := eventFor(inc, req.Step)
	if !ok {
		return http.StatusNotFound, apiError("that is not part of this incident any more; reload it")
	}
	if req.Seen[req.Step] == "" {
		return http.StatusBadRequest, apiError(noSeen)
	}
	var events []incident.Event
	for _, e := range inc.Members() {
		if e.Source == first.Source && e.Kind == first.Kind && e.Key == first.Key && e.Title == first.Title && req.Seen[scan.StepID(e)] != "" {
			events = append(events, e)
		}
	}
	if err := scan.Normal(r.Context(), s.opts.Store, events, req.Seen); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"accepted": len(events)}
}

const noSeen = "seen is missing: it says which items you were shown; reload the page"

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
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	// Before the incident, see ItemPrints.
	prints, err := scan.ItemPrints(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	inc, code, body := s.incidentFor(r.Context(), r.PathValue("id"))
	if body != nil {
		return code, body
	}
	var req struct {
		Status string      `json:"status"`
		Note   string      `json:"note"`
		Seen   *scan.Shown `json:"seen"` // for a false alarm, as GET /api/incidents gave it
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
	note, redact := strings.TrimSpace(req.Note), s.conf(r.Context()).AI.Redact
	switch {
	case req.Status == store.CaseResolved:
		err = scan.CloseIncident(r.Context(), s.opts.Store, inc, req.Status, note, s.opts.Version, redact)
	case req.Seen == nil:
		return http.StatusBadRequest, apiError(noSeen)
	default:
		err = scan.CloseFalseAlarm(r.Context(), s.opts.Store, inc, *req.Seen, prints, note, s.opts.Version, redact)
	}
	if errors.Is(err, scan.ErrStillThere) || errors.As(err, new(scan.ErrNotShown)) {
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
