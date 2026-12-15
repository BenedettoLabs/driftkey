package ui

import (
	"net/http"

	"github.com/BenedettoLabs/driftkey/internal/license"
)

// edition names this build. Other editions will set their own.
const edition = license.Edition

const themeSetting = "theme"

func (s *Server) handleSetTheme(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Theme string `json:"theme"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if req.Theme != "system" && req.Theme != "light" && req.Theme != "dark" {
		return http.StatusBadRequest, apiError("choose system, light or dark")
	}
	if err := s.opts.Store.SetSetting(r.Context(), themeSetting, req.Theme); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"theme": req.Theme}
}
