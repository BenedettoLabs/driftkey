package ui

// Who is asking, and what they may do. The local dashboard has one person,
// who may do everything.

import (
	"context"
	"crypto/subtle"
	"net/http"

	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Level is what a person may do. Each includes the ones before it.
type Level int

const (
	// LevelRead reads hosts, findings, incidents and reports, and searches.
	LevelRead Level = iota + 1
	// LevelRespond also scans saved hosts, runs checks and records decisions.
	LevelRespond
	// LevelAdmin also manages hosts, schedules and settings.
	LevelAdmin
)

// Person is who sent a request.
type Person struct {
	Name  string
	Level Level
}

// tokenAuth is the local dashboard's sign-in: the per-run token.
func (s *Server) tokenAuth(r *http.Request) (Person, bool) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get(TokenHeader)), []byte(s.token)) != 1 {
		return Person{}, false
	}
	return Person{Name: mcpserver.LocalUser(), Level: LevelAdmin}, true
}

type levelKey struct{}

// isAdmin reports whether the request behind ctx may manage hosts.
func isAdmin(ctx context.Context) bool {
	level, _ := ctx.Value(levelKey{}).(Level)
	return level >= LevelAdmin
}

// mayRespond reports whether the request behind ctx may change findings.
func mayRespond(ctx context.Context) bool {
	level, _ := ctx.Value(levelKey{}).(Level)
	return level >= LevelRespond
}

// savedHost reports whether target was added or scanned before.
func (s *Server) savedHost(ctx context.Context, target string) bool {
	if s.opts.Store == nil {
		return false
	}
	if _, ok, err := s.opts.Store.InventoryHost(ctx, target); err == nil && ok {
		return true
	}
	_, err := s.opts.Store.HostByTarget(ctx, target)
	return err == nil
}

// route registers an API handler with the level it needs.
func (s *Server) route(mux *http.ServeMux, pattern string, need Level, fn func(*http.Request) (int, any)) {
	s.access[pattern] = need
	mux.HandleFunc(pattern, s.api(need, fn))
}

// api wraps a JSON handler with the sign-in and level checks.
func (s *Server) api(need Level, fn func(*http.Request) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := s.opts.Authenticate
		if auth == nil {
			auth = s.tokenAuth
		}
		who, ok := auth(r)
		if !ok {
			msg := "missing or wrong token: open the link that `driftkey ui` printed"
			if s.opts.Authenticate != nil {
				msg = "you are not signed in"
			}
			writeJSON(w, http.StatusUnauthorized, apiError(msg))
			return
		}
		if who.Level < need {
			writeJSON(w, http.StatusForbidden, apiError("your account is not allowed to do this"))
			return
		}
		ctx := context.WithValue(store.WithActor(r.Context(), who.Name), levelKey{}, who.Level)
		code, body := fn(r.WithContext(ctx))
		if d, ok := body.(download); ok {
			d.send(w)
			return
		}
		writeJSON(w, code, body)
	}
}
