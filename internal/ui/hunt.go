package ui

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

// huntSlots bounds the hunts at once. They have their own: one waits for the
// model, and a sweep must not wait for that.
var huntSlots = make(chan struct{}, 2)

// handleHunt looks for a pasted threat report in the stored scans. It reads
// only the store: nothing runs on a host and no address in the report is
// contacted. Without the built-in AI it still looks for the indicators.
func (s *Server) handleHunt(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Report string `json:"report"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2*sweep.MaxInput)).Decode(&req); err != nil {
		return http.StatusBadRequest, apiError("the report is too large (at most 64 KiB) or the request is not valid")
	}
	if _, _, err := sweep.FromReport(req.Report); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	var p ai.Provider
	if !s.opts.ModelNeedsRespond || mayRespond(r.Context()) {
		if got, err := s.provider(r.Context()); err == nil {
			p = got
		}
	}
	select {
	case huntSlots <- struct{}{}:
		defer func() { <-huntSlots }()
	default:
		return http.StatusTooManyRequests, apiError("two hunts are already running; wait for one to finish")
	}
	var h *scan.Hunt
	err := s.withAI(r.Context(), p, func() (err error) {
		h, err = scan.RunHunt(r.Context(), s.opts.Store, p, scan.HuntRequest{Report: req.Report, Redact: s.conf(r.Context()).AI.Redact})
		return err
	})
	if err != nil {
		return storeError(err)
	}
	if err := scan.RecordHunt(r.Context(), s.opts.Store, h, req.Report, scan.AskLog{Who: store.Actor(r.Context()), Client: DashboardClient, Session: "dashboard"}); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"hunt": h, "report_id": h.ID}
}

// handleLatestHunt returns the newest hunt, or with ?report= the newest one
// for that report, which an assistant may have added to since.
func (s *Server) handleLatestHunt(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	root := int64(0)
	if v := r.URL.Query().Get("report"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return http.StatusBadRequest, apiError("bad report ID")
		}
		root = n
	}
	h, first, err := scan.LatestHunt(r.Context(), s.opts.Store, root)
	if errors.Is(err, scan.ErrNoHunt) {
		return http.StatusOK, map[string]any{"hunt": nil}
	}
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"hunt": h, "report_id": first}
}
