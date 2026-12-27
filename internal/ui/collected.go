package ui

import (
	"errors"
	"net/http"

	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Hosts Driftkey cannot reach: the script to run there, and importing the
// file it writes.

func (s *Server) handleCollectScript(r *http.Request) (int, any) {
	script := transport.CollectScript(s.opts.Version)
	if r.URL.Query().Get("os") == "windows" {
		script = transport.WindowsCollectScript(s.opts.Version)
	}
	return http.StatusOK, map[string]any{"script": script, "sha256": transport.CollectScriptSum(script)}
}

// handleImportCollected takes the file as the request body, as it is.
func (s *Server) handleImportCollected(r *http.Request) (int, any) {
	if code, body, ok := s.needStore(); !ok {
		return code, body
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return http.StatusTooManyRequests, apiError("other scans are running; wait for one to finish")
	}
	body := http.MaxBytesReader(nil, r.Body, transport.MaxCollectedFile)
	res, notes, err := scan.Import(r.Context(), body, scan.ImportOptions{Store: s.opts.Store, Name: r.URL.Query().Get("name")})
	var large *http.MaxBytesError
	var limit *store.HostLimitError
	switch {
	case errors.As(err, &large):
		return http.StatusRequestEntityTooLarge, apiError("that file is too large to be one made by Driftkey's collection script")
	case errors.As(err, &limit):
		return http.StatusConflict, apiError(limit.Error())
	case err != nil:
		return http.StatusBadRequest, map[string]any{"error": err.Error(), "need_name": errors.Is(err, scan.ErrNeedName)}
	}
	if res.Mode == store.ModeDeep {
		if rec, _, _, err := s.opts.Store.GetScan(r.Context(), res.ScanID); err == nil {
			s.startProfile(rec.HostID, res.ScanID)
		}
	}
	return http.StatusOK, map[string]any{"scan_id": res.ScanID, "target": res.Target, "notes": notes}
}
