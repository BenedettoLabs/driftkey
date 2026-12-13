// Package ui serves Driftkey's local web interface.
//
// The server listens on the loopback interface only. Every API request
// must carry a random per-run token (handed to the browser in the URL
// fragment, which is never sent to the server or written to logs), and the
// Host header must name the loopback address, which blocks DNS-rebinding
// and cross-site requests from other pages in the same browser.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

//go:embed static
var staticFiles embed.FS

// TokenHeader carries the per-run API token.
const TokenHeader = "X-Driftkey-Token"

const (
	maxHistory    = 100
	maxConcurrent = 4
)

// Options configures the server.
type Options struct {
	Config     *config.Config
	SSHConfigs []string // extra ssh config files, searched first
	Version    string
	// Scan runs one scan; tests replace it. Defaults to scan.Run.
	Scan func(ctx context.Context, cfg *config.Config, dest string, o scan.Options) (*scan.Result, error)
}

// Scan is one entry in the scan history.
type Scan struct {
	ID      int          `json:"id"`
	Target  string       `json:"target"`
	Status  string       `json:"status"` // "ok" or "error"
	Error   string       `json:"error,omitempty"`
	Started time.Time    `json:"started_at"`
	Result  *scan.Result `json:"result,omitempty"`
}

// Summary is a history entry without the full results.
type Summary struct {
	ID           int       `json:"id"`
	Target       string    `json:"target"`
	Status       string    `json:"status"`
	Error        string    `json:"error,omitempty"`
	Started      time.Time `json:"started_at"`
	Hostname     string    `json:"hostname,omitempty"`
	DurationMS   int64     `json:"duration_ms"`
	ProcessCount int       `json:"process_count"`
}

// Server is the local web UI.
type Server struct {
	opts  Options
	token string
	slots chan struct{}

	mu     sync.Mutex
	nextID int
	scans  []*Scan // oldest first
}

// New creates a server with a fresh random token.
func New(o Options) (*Server, error) {
	if o.Config == nil {
		return nil, errors.New("ui: no config")
	}
	if o.Scan == nil {
		o.Scan = scan.Run
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Server{opts: o, token: hex.EncodeToString(b), slots: make(chan struct{}, maxConcurrent), nextID: 1}, nil
}

// Token is the per-run API token.
func (s *Server) Token() string { return s.token }

// Handler returns the HTTP handler. addr is the address the server listens
// on; requests whose Host header names anything else are refused.
func (s *Server) Handler(addr string) http.Handler {
	static, _ := fs.Sub(staticFiles, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/info", s.api(s.handleInfo))
	mux.HandleFunc("GET /api/hosts", s.api(s.handleHosts))
	mux.HandleFunc("GET /api/scans", s.api(s.handleListScans))
	mux.HandleFunc("POST /api/scans", s.api(s.handleScan))
	mux.HandleFunc("GET /api/scans/{id}", s.api(s.handleGetScan))
	return s.guard(addr, mux)
}

// guard enforces the Host check and security headers on every request.
func (s *Server) guard(addr string, next http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(addr)
	allowed := map[string]bool{
		"127.0.0.1:" + port: true,
		"localhost:" + port: true,
		"[::1]:" + port:     true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !allowed[r.Host] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// api wraps a JSON handler with the token check.
func (s *Server) api(fn func(*http.Request) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(TokenHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, apiError("missing or wrong token: open the link that `driftkey ui` printed"))
			return
		}
		code, body := fn(r)
		writeJSON(w, code, body)
	}
}

func (s *Server) handleInfo(*http.Request) (int, any) {
	return http.StatusOK, map[string]any{
		"version":     s.opts.Version,
		"ssh_configs": s.sshConfigs(),
	}
}

func (s *Server) handleHosts(*http.Request) (int, any) {
	hosts, err := transport.ListHosts(s.sshConfigs())
	if err != nil {
		return http.StatusInternalServerError, apiError(err.Error())
	}
	if hosts == nil {
		hosts = []transport.HostEntry{}
	}
	return http.StatusOK, map[string]any{"hosts": hosts}
}

func (s *Server) handleListScans(*http.Request) (int, any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Summary, 0, len(s.scans))
	for i := len(s.scans) - 1; i >= 0; i-- { // newest first
		out = append(out, summarize(s.scans[i]))
	}
	return http.StatusOK, map[string]any{"scans": out}
}

func (s *Server) handleGetScan(r *http.Request) (int, any) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		return http.StatusNotFound, apiError("no such scan")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sc := range s.scans {
		if sc.ID == id {
			return http.StatusOK, sc
		}
	}
	return http.StatusNotFound, apiError("no such scan")
}

func (s *Server) handleScan(r *http.Request) (int, any) {
	var req struct {
		Target string `json:"target"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4096))
	if err := dec.Decode(&req); err != nil {
		return http.StatusBadRequest, apiError("request body must be JSON like {\"target\": \"myserver\"}")
	}
	target := strings.TrimSpace(req.Target)
	if err := validTarget(target); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return http.StatusTooManyRequests, apiError(fmt.Sprintf("%d scans are already running; wait for one to finish", maxConcurrent))
	}

	sc := &Scan{Target: target, Started: time.Now()}
	res, err := s.opts.Scan(r.Context(), s.opts.Config, target, scan.Options{SSHConfigs: s.opts.SSHConfigs})
	if err != nil {
		sc.Status, sc.Error = "error", err.Error()
	} else {
		sc.Status, sc.Result = "ok", res
	}

	s.mu.Lock()
	sc.ID = s.nextID
	s.nextID++
	s.scans = append(s.scans, sc)
	if len(s.scans) > maxHistory {
		s.scans = s.scans[len(s.scans)-maxHistory:]
	}
	s.mu.Unlock()
	return http.StatusOK, sc
}

func (s *Server) sshConfigs() []string {
	return append(append([]string{}, s.opts.SSHConfigs...), s.opts.Config.SSH.ConfigFiles...)
}

func summarize(sc *Scan) Summary {
	out := Summary{ID: sc.ID, Target: sc.Target, Status: sc.Status, Error: sc.Error, Started: sc.Started}
	if sc.Result != nil {
		out.Hostname = sc.Result.Hostname
		out.DurationMS = sc.Result.DurationMS
		out.ProcessCount = len(sc.Result.Processes)
	}
	return out
}

// validTarget accepts an ssh alias or user@host[:port], nothing else.
func validTarget(t string) error {
	if t == "" {
		return errors.New("enter a host: an alias from your ssh config, or user@host[:port]")
	}
	if len(t) > 255 {
		return errors.New("host is too long")
	}
	if strings.HasPrefix(t, "-") {
		return errors.New("host cannot start with '-'")
	}
	for _, r := range t {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("host cannot contain spaces or control characters")
		}
	}
	return nil
}

func apiError(msg string) map[string]string { return map[string]string{"error": msg} }

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// IsLoopback reports whether addr (host:port) is on the loopback interface.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
