package ui

import (
	"encoding/json"
	"net/http"

	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

// sweepSlots bounds how many sweeps read the whole store at once.
var sweepSlots = make(chan struct{}, 2)

// handleSweep looks for indicators in the stored scans. It reads only the
// store: nothing runs on a host.
func (s *Server) handleSweep(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Indicators string `json:"indicators"`
	}
	// JSON escaping can make the list longer than its own limit.
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2*sweep.MaxInput)).Decode(&req); err != nil {
		return http.StatusBadRequest, apiError("body must be JSON like {\"indicators\": \"203.0.113.7\"}, at most 64 KiB of indicators")
	}
	in, err := sweep.Parse(req.Indicators)
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	select {
	case sweepSlots <- struct{}{}:
		defer func() { <-sweepSlots }()
	default:
		return http.StatusTooManyRequests, apiError("two sweeps are already running; wait for one to finish")
	}
	res, err := sweep.Run(r.Context(), s.opts.Store, in)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"result": res, "coverage": res.Coverage(), "csv": res.CSV()}
}
