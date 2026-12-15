package ui

import (
	"context"
	"errors"
	"net/http"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

var errOwnAssistant = errors.New("Driftkey is set to use your own AI assistant; change “AI in Driftkey” to use the built-in AI")

// provider is the only way the dashboard gets a model client, so choosing
// your own assistant stops every call to the configured model.
func (s *Server) provider(ctx context.Context) (ai.Provider, error) {
	if !scan.ModelAllowed(ctx, s.opts.Store) {
		return nil, errOwnAssistant
	}
	return s.opts.Provider(s.opts.Config.AI)
}

// aiInfo says what AI is set up and which the person chose to see.
// "configured" means the built-in AI may be used now.
func (s *Server) aiInfo(ctx context.Context) map[string]any {
	info := map[string]any{"configured": false}
	available := false
	if s.opts.Config.AI.Provider != "" && s.opts.Store != nil {
		p, err := s.opts.Provider(s.opts.Config.AI)
		if err != nil {
			info["error"] = err.Error()
		} else {
			available, info["model"] = true, p.Name()
		}
	}
	mode := scan.AIBoth
	if s.opts.Store != nil {
		m, err := scan.AIMode(ctx, s.opts.Store, available)
		if err != nil {
			m = scan.AIOwn
		}
		mode = m
	}
	info["mode"], info["available"], info["configured"] = mode, available, available && mode != scan.AIOwn
	return info
}

func (s *Server) handleSetAIMode(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if req.Mode != scan.AIBuiltin && req.Mode != scan.AIOwn && req.Mode != scan.AIBoth {
		return http.StatusBadRequest, apiError("choose builtin, own or both")
	}
	if err := scan.SetAIMode(r.Context(), s.opts.Store, req.Mode); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"ai": s.aiInfo(r.Context())}
}
