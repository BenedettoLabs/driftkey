package ui

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// briefingTime reads how far back to look; 0 means since the last briefing.
func briefingTime(hours int) (time.Duration, error) {
	if hours < 0 || hours > 8760 {
		return 0, errors.New("hours must be between 0 and 8760")
	}
	return time.Duration(hours) * time.Hour, nil
}

// handleBriefing says what is new on the fleet, most urgent first.
func (s *Server) handleBriefing(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	hours := 0
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return http.StatusBadRequest, apiError("hours must be a number")
		}
		hours = n
	}
	ahead, err := briefingTime(hours)
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	b, err := scan.BuildBriefing(r.Context(), s.opts.Store, ahead)
	if err != nil {
		return storeError(err)
	}
	_, aiErr := s.provider(r.Context())
	return http.StatusOK, map[string]any{"briefing": b, "ai": aiErr == nil}
}

// handleSumUpBriefing has the built-in AI put the briefing in a few sentences.
func (s *Server) handleSumUpBriefing(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Hours int `json:"hours"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	ahead, err := briefingTime(req.Hours)
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	p, err := s.provider(r.Context())
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	b, err := scan.BuildBriefing(r.Context(), s.opts.Store, ahead)
	if err != nil {
		return storeError(err)
	}
	err = s.withAI(r.Context(), p, func() error {
		return scan.SummarizeBriefing(r.Context(), s.opts.Store, p, b, s.conf(r.Context()).AI.Redact)
	})
	switch {
	case errors.Is(err, scan.ErrNothingNew):
		return http.StatusConflict, apiError(err.Error())
	case err != nil:
		return http.StatusBadGateway, apiError(err.Error())
	}
	return http.StatusOK, map[string]any{"briefing": b, "ai": true}
}

// handleReadBriefing makes the next briefing start after the one shown.
func (s *Server) handleReadBriefing(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var mark scan.BriefingMark
	if err := readJSON(r, &mark); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if err := scan.MarkBriefingRead(r.Context(), s.opts.Store, mark); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	return http.StatusOK, map[string]any{"ok": true}
}
