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
	"github.com/BenedettoLabs/driftkey/internal/license"
	"io"
	"io/fs"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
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
	// Store keeps scans, baselines and triage decisions. When nil the server
	// keeps a short in-memory history only and has no baseline views.
	Store *store.Store
	// Scan runs one scan; tests replace it. Defaults to scan.Run.
	Scan func(ctx context.Context, cfg *config.Config, dest string, o scan.Options) (*scan.Result, error)
	// Provider builds the AI model client; tests replace it. Defaults to ai.New.
	Provider func(config.AI) (ai.Provider, error)
	// FollowUp runs follow-up checks on a host; tests replace it. Defaults
	// to scan.SSHRunner.
	FollowUp scan.Runner
}

// Scan is one entry in the scan history.
type Scan struct {
	ID      int          `json:"id"`
	Target  string       `json:"target"`
	Status  string       `json:"status"` // "ok" or "error"
	Error   string       `json:"error,omitempty"`
	Started time.Time    `json:"started_at"`
	Result  *scan.Result `json:"result,omitempty"`
	Mode    string       `json:"mode,omitempty"`
	// AI is the saved AI triage report, if one was made.
	AI *agent.Report `json:"ai,omitempty"`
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
	Mode         string    `json:"mode,omitempty"`
	// Findings counts the active findings by severity.
	Findings map[string]int `json:"findings"`
}

// Server is the local web UI.
type Server struct {
	opts  Options
	token string
	slots chan struct{}

	aiBusy atomic.Bool // one AI request at a time
	// lifetime ends, and background is waited on, when the server closes.
	lifetime    context.Context
	stop        context.CancelFunc
	background  sync.WaitGroup
	profiling   map[int64]bool // host id, guarded by mu
	profileSlot chan struct{}
	telling     map[string]bool   // incident ids, guarded by mu
	tellFailed  map[string]string // incident id -> last error, guarded by mu
	// investigating marks investigations with work in the background,
	// guarded by mu.
	investigating map[string]bool
	sched         *scheduler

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
	if o.Provider == nil {
		o.Provider = ai.New
	}
	if o.FollowUp == nil {
		o.FollowUp = scan.SSHRunner(o.Config, o.Store, o.SSHConfigs)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	lifetime, stop := context.WithCancel(context.Background())
	return &Server{opts: o, token: hex.EncodeToString(b), slots: make(chan struct{}, maxConcurrent), nextID: 1, sched: newScheduler(),
		lifetime: lifetime, stop: stop, profiling: map[int64]bool{}, telling: map[string]bool{}, investigating: map[string]bool{}, tellFailed: map[string]string{}, profileSlot: make(chan struct{}, 1)}, nil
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
	mux.HandleFunc("PUT /api/settings/ai", s.api(s.handleSetAIMode))
	mux.HandleFunc("PUT /api/settings/theme", s.api(s.handleSetTheme))
	mux.HandleFunc("GET /api/settings", s.api(s.handleSettings))
	mux.HandleFunc("PUT /api/settings/alerts", s.api(s.handleSetAlerts))
	mux.HandleFunc("DELETE /api/settings/alerts", s.api(s.handleResetAlerts))
	mux.HandleFunc("PUT /api/settings/data", s.api(s.handleSetData))
	mux.HandleFunc("PUT /api/settings/model", s.api(s.handleSetModel))
	mux.HandleFunc("DELETE /api/settings/model", s.api(s.handleResetModel))
	mux.HandleFunc("POST /api/settings/model/test", s.api(s.handleTestModel))
	mux.HandleFunc("GET /api/hosts", s.api(s.handleHosts))
	mux.HandleFunc("GET /api/alerts", s.api(s.handleAlerts))
	mux.HandleFunc("POST /api/alerts/decisions", s.api(s.handleGroupDecision))
	mux.HandleFunc("GET /api/review", s.api(s.handleFleetReview))
	mux.HandleFunc("POST /api/review/decisions", s.api(s.handleFleetDecision))
	mux.HandleFunc("GET /api/incidents", s.api(s.handleIncidents))
	mux.HandleFunc("POST /api/incidents/{id}/story", s.api(s.handleTellIncident))
	mux.HandleFunc("GET /api/incidents/{id}/report", s.api(s.handleIncidentReport))
	mux.HandleFunc("POST /api/incidents/{id}/done", s.api(s.handleStepDone))
	mux.HandleFunc("POST /api/incidents/{id}/normal", s.api(s.handleStepNormal))
	mux.HandleFunc("POST /api/incidents/{id}/note", s.api(s.handleCaseNote))
	mux.HandleFunc("POST /api/incidents/{id}/close", s.api(s.handleCloseIncident))
	mux.HandleFunc("GET /api/closed/{n}/report", s.api(s.handleClosedReport))
	mux.HandleFunc("GET /api/investigations", s.api(s.handleInvestigation))
	mux.HandleFunc("POST /api/investigations", s.api(s.handleStartInvestigation))
	mux.HandleFunc("POST /api/investigations/{id}/run", s.api(s.handleRunInvestigation))
	mux.HandleFunc("GET /api/assistant", s.api(s.handleThreads))
	mux.HandleFunc("GET /api/activity", s.api(s.handleActivity))
	mux.HandleFunc("GET /api/activity/{id}", s.api(s.handleActivityItem))
	mux.HandleFunc("GET /api/ask", s.api(s.handleAskSchema))
	mux.HandleFunc("POST /api/ask", s.api(s.handleAsk))
	mux.HandleFunc("GET /api/groups", s.api(s.handleGroups))
	mux.HandleFunc("POST /api/groups", s.api(s.handleCreateGroup))
	mux.HandleFunc("PUT /api/groups/{id}/members", s.api(s.handleGroupMembers))
	mux.HandleFunc("DELETE /api/groups/{id}", s.api(s.handleDeleteGroup))
	mux.HandleFunc("POST /api/groups/{id}/scan", s.api(s.handleScanGroup))
	mux.HandleFunc("POST /api/schedules", s.api(s.handleCreateSchedule))
	mux.HandleFunc("DELETE /api/schedules/{id}", s.api(s.handleDeleteSchedule))
	mux.HandleFunc("GET /api/inventory", s.api(s.handleInventory))
	mux.HandleFunc("POST /api/inventory", s.api(s.handleSaveHost))
	mux.HandleFunc("DELETE /api/inventory/{name}", s.api(s.handleDeleteHost))
	mux.HandleFunc("DELETE /api/hosts/{target}", s.api(s.handleRemoveHost))
	mux.HandleFunc("POST /api/inventory/import", s.api(s.handleImport))
	mux.HandleFunc("POST /api/check", s.api(s.handleCheck))
	mux.HandleFunc("POST /api/setup", s.api(s.handleSetup))
	mux.HandleFunc("POST /api/alerting/test", s.api(s.handleTestAlert))
	mux.HandleFunc("GET /api/scans", s.api(s.handleListScans))
	mux.HandleFunc("POST /api/scans", s.api(s.handleScan))
	mux.HandleFunc("GET /api/scans/{id}", s.api(s.handleGetScan))
	mux.HandleFunc("POST /api/scans/{id}/ai", s.api(s.handleExplain))
	mux.HandleFunc("GET /api/hosts/{target}/scans", s.api(s.handleHostScans))
	mux.HandleFunc("GET /api/hosts/{target}/profile", s.api(s.handleProfile))
	mux.HandleFunc("POST /api/hosts/{target}/profile", s.api(s.handleMakeProfile))
	mux.HandleFunc("PUT /api/hosts/{target}/role", s.api(s.handleSetRole))
	mux.HandleFunc("POST /api/hosts/{target}/groups", s.api(s.handleAddToGroup))
	mux.HandleFunc("GET /api/hosts/{target}/baseline", s.api(s.handleBaseline))
	mux.HandleFunc("POST /api/hosts/{target}/baseline/decisions", s.api(s.handleDecisions))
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

func (s *Server) handleInfo(r *http.Request) (int, any) {
	theme, data, hosts := "", "", 0
	if s.opts.Store != nil {
		hosts, _ = s.opts.Store.ManagedHosts(r.Context())
		theme, _ = s.opts.Store.Setting(r.Context(), themeSetting)
		data = s.opts.Store.Path()
	}
	return http.StatusOK, map[string]any{
		"version":     s.opts.Version,
		"edition":     edition,
		"host_limit":  license.MaxHosts,
		"hosts_used":  hosts,
		"theme":       theme,
		"data_path":   data,
		"ssh_configs": s.sshConfigs(),
		"ai":          s.aiInfo(r.Context()),
		"alerting":    s.conf(r.Context()).Alerts.Destinations(),
	}
}

// handleExplain asks the AI about a stored scan and returns the report.
func (s *Server) handleExplain(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusNotFound, apiError("AI triage needs the database")
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return http.StatusNotFound, apiError("no such scan")
	}
	p, err := s.provider(r.Context())
	if err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if !s.aiBusy.CompareAndSwap(false, true) {
		return http.StatusConflict, apiError("the AI is already working on another request; try again in a moment")
	}
	defer s.aiBusy.Store(false)
	rep, err := scan.Explain(context.WithoutCancel(r.Context()), s.opts.Store, p, id, s.conf(r.Context()).AI.Redact)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, apiError("no such scan")
	case errors.Is(err, agent.ErrNothing):
		return http.StatusOK, map[string]any{"report": nil, "message": "Nothing to explain: no active findings and nothing waiting for review."}
	case err != nil:
		return http.StatusBadGateway, apiError("AI request failed: " + err.Error())
	}
	return http.StatusOK, map[string]any{"report": rep}
}

func (s *Server) handleHosts(r *http.Request) (int, any) {
	hosts, err := transport.ListHosts(s.sshConfigs())
	if err != nil {
		return http.StatusInternalServerError, apiError(err.Error())
	}
	if hosts == nil {
		hosts = []transport.HostEntry{}
	}
	// "hosts" is the ssh config; "known" are the hosts in the store, with
	// their latest numbers.
	known := []store.HostSummary{}
	if s.opts.Store != nil {
		k, err := s.opts.Store.Hosts(r.Context())
		if err != nil {
			return http.StatusInternalServerError, apiError("read hosts: " + err.Error())
		}
		known = append(known, k...)
		if err := s.countUnclaimed(r.Context(), known); err != nil {
			return http.StatusInternalServerError, apiError("read hosts: " + err.Error())
		}
	}
	return http.StatusOK, map[string]any{"hosts": hosts, "known": known}
}

// alert is an active finding as the alerts page shows it.
type alert struct {
	store.Alert
	// Group is shared by hosts reporting the same thing.
	Group string `json:"group"`
	// AI is the AI's note on the finding from the same scan, if any.
	AI *agent.FindingNote `json:"ai,omitempty"`
	// Fix is the response guide.
	Fix *remedy.Guide `json:"fix,omitempty"`
	// Incident is the incident that handles this alert, if one does.
	Incident string `json:"incident,omitempty"`
}

// handleAlerts lists the active findings of every host's latest scan, worst
// first, then newest.
func (s *Server) handleAlerts(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusOK, map[string]any{"alerts": []alert{}}
	}
	as, err := s.opts.Store.Alerts(r.Context())
	if err != nil {
		return http.StatusInternalServerError, apiError("read alerts: " + err.Error())
	}
	claims, err := scan.FleetClaims(r.Context(), s.opts.Store)
	if err != nil {
		return http.StatusInternalServerError, apiError("read incidents: " + err.Error())
	}
	notes := map[int64]map[string]agent.FindingNote{}
	out := make([]alert, 0, len(as))
	for _, a := range as {
		m, ok := notes[a.ScanID]
		if !ok {
			m = map[string]agent.FindingNote{}
			if rep, _ := scan.LoadExplanation(r.Context(), s.opts.Store, a.ScanID); rep != nil {
				for _, n := range rep.Findings {
					m[n.Key] = n
				}
			}
			notes[a.ScanID] = m
		}
		row := alert{Alert: a, Group: groupID(a), Fix: remedy.For(checks.Finding{CheckID: a.CheckID, Evidence: a.Evidence}),
			Incident: claims.Incident(a.Target, a.ItemKind, a.ItemKey)}
		if n, ok := m[agent.FindingID(checks.Finding{Key: a.Key, CheckID: a.CheckID, Title: a.Title})]; ok {
			row.AI = &n
		}
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := checks.Severity(out[i].Severity).Rank(), checks.Severity(out[j].Severity).Rank()
		if ri != rj {
			return ri > rj
		}
		return out[i].FirstSeen.After(out[j].FirstSeen)
	})
	hs, err := s.opts.Store.Hosts(r.Context())
	if err != nil {
		return http.StatusInternalServerError, apiError("read hosts: " + err.Error())
	}
	scanned := 0
	for _, h := range hs {
		if h.LastScanID != 0 {
			scanned++
		}
	}
	return http.StatusOK, map[string]any{"alerts": out, "scanned_hosts": scanned}
}

func (s *Server) handleListScans(r *http.Request) (int, any) {
	if s.opts.Store != nil {
		recs, err := s.opts.Store.ListScans(r.Context(), maxHistory)
		if err != nil {
			return http.StatusInternalServerError, apiError("read scans: " + err.Error())
		}
		out, err := s.summaries(r.Context(), recs)
		if err != nil {
			return http.StatusInternalServerError, apiError("read scans: " + err.Error())
		}
		return http.StatusOK, map[string]any{"scans": out}
	}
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
	if s.opts.Store != nil {
		sc, err := s.storedScan(r.Context(), int64(id))
		if errors.Is(err, store.ErrNotFound) {
			return http.StatusNotFound, apiError("no such scan")
		}
		if err != nil {
			return http.StatusInternalServerError, apiError("read scan: " + err.Error())
		}
		return http.StatusOK, sc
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
		// Trust holds the host key fingerprints the user approved.
		Trust []string `json:"trust"`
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
	res, err := s.opts.Scan(r.Context(), s.conf(r.Context()), target, scan.Options{SSHConfigs: s.opts.SSHConfigs, Store: s.opts.Store,
		Approve: approveListed(req.Trust)})
	if code, body, ok := unknownKey(err); ok {
		return code, body
	}
	if limit := new(store.HostLimitError); errors.As(err, &limit) {
		return http.StatusConflict, apiError(limit.Error())
	}
	if err != nil {
		sc.Status, sc.Error = "error", err.Error()
		sc.ID = int(scan.RecordFailure(r.Context(), s.opts.Store, target, sc.Started, err))
	} else {
		sc.Status, sc.Result = "ok", res
		sc.ID, sc.Mode = int(res.ScanID), res.Mode
		// A host's first scan is when to ask what it is for.
		if s.opts.Store != nil && res.Mode == store.ModeDeep && res.ScanID != 0 {
			if rec, _, _, err := s.opts.Store.GetScan(r.Context(), res.ScanID); err == nil {
				s.startProfile(rec.HostID, res.ScanID)
			}
		}
	}
	if s.opts.Store != nil {
		return http.StatusOK, sc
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

// storedScan loads a scan from the store in the shape the API returns.
func (s *Server) storedScan(ctx context.Context, id int64) (*Scan, error) {
	res, rec, err := scan.Load(ctx, s.opts.Store, id)
	if err != nil {
		return nil, err
	}
	sc := &Scan{ID: int(rec.ID), Target: rec.Target, Status: rec.Status, Error: rec.Error, Started: rec.StartedAt, Result: res, Mode: rec.Mode}
	if sc.AI, err = scan.LoadExplanation(ctx, s.opts.Store, id); err != nil {
		return nil, err
	}
	return sc, nil
}

// summaries turns stored scans into list entries with finding counts.
func (s *Server) summaries(ctx context.Context, recs []store.ScanRecord) ([]Summary, error) {
	ids := make([]int64, 0, len(recs))
	for _, rec := range recs {
		if rec.Status == store.ScanOK {
			ids = append(ids, rec.ID)
		}
	}
	fc, err := s.opts.Store.FindingCounts(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]Summary, 0, len(recs))
	for _, rec := range recs {
		sm := summarizeRecord(rec)
		if c := fc[rec.ID]; c != nil {
			sm.Findings = c
		}
		out = append(out, sm)
	}
	return out, nil
}

// handleHostScans lists one host's scan history, newest first.
func (s *Server) handleHostScans(r *http.Request) (int, any) {
	h, code, body := s.hostFor(r)
	if body != nil {
		return code, body
	}
	recs, err := s.opts.Store.HostScans(r.Context(), h.ID, maxHistory)
	if err != nil {
		return http.StatusInternalServerError, apiError("read scans: " + err.Error())
	}
	out, err := s.summaries(r.Context(), recs)
	if err != nil {
		return http.StatusInternalServerError, apiError("read scans: " + err.Error())
	}
	return http.StatusOK, map[string]any{"target": h.Target, "scans": out}
}

func summarizeRecord(rec store.ScanRecord) Summary {
	out := Summary{Findings: map[string]int{}, ID: int(rec.ID), Target: rec.Target, Status: rec.Status, Error: rec.Error, Started: rec.StartedAt,
		Hostname: rec.Hostname, DurationMS: rec.DurationMS, Mode: rec.Mode}
	var c scan.Counts
	if json.Unmarshal(rec.Counts, &c) == nil {
		out.ProcessCount = c.Processes
	}
	return out
}

func summarize(sc *Scan) Summary {
	out := Summary{ID: sc.ID, Target: sc.Target, Status: sc.Status, Error: sc.Error, Started: sc.Started, Findings: map[string]int{}}
	if sc.Result != nil {
		for _, f := range sc.Result.Findings {
			out.Findings[string(f.Severity)]++
		}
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

// baselineItem is a baseline item as the API returns it.
type baselineItem struct {
	store.Item
	Question string `json:"question"`
	// AI is the AI's suggestion from the host's latest scan, if any.
	AI *agent.ReviewNote `json:"ai,omitempty"`
	// Gone means the host's latest scan no longer saw the item.
	Gone bool `json:"gone,omitempty"`
	// OtherHosts counts the other hosts with this exact item also waiting
	// for review.
	OtherHosts int `json:"other_hosts,omitempty"`
}

func (s *Server) hostFor(r *http.Request) (store.Host, int, any) {
	if s.opts.Store == nil {
		return store.Host{}, http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	target := r.PathValue("target")
	if err := validTarget(target); err != nil {
		return store.Host{}, http.StatusBadRequest, apiError(err.Error())
	}
	h, err := s.opts.Store.HostByTarget(r.Context(), target)
	if errors.Is(err, store.ErrNotFound) {
		return h, http.StatusNotFound, apiError("no such host: scan it first")
	}
	if err != nil {
		return h, http.StatusInternalServerError, apiError(err.Error())
	}
	return h, 0, nil
}

// handleBaseline lists a host's baseline items. ?status= is pending,
// accepted, suspicious, review (pending plus unreviewed suspicious) or empty
// for all; ?kind= narrows to one kind.
func (s *Server) handleBaseline(r *http.Request) (int, any) {
	h, code, body := s.hostFor(r)
	if body != nil {
		return code, body
	}
	status, kind := r.URL.Query().Get("status"), r.URL.Query().Get("kind")
	switch status {
	case "", "pending", "accepted", "suspicious", "review":
	default:
		return http.StatusBadRequest, apiError("status must be pending, accepted, suspicious or review")
	}
	if kind != "" && !baseline.ValidKind(kind) {
		return http.StatusBadRequest, apiError("unknown kind")
	}
	var items []store.Item
	var err error
	elsewhere := 0
	others := map[string]int{} // by review group ID
	if status == "review" {
		items, err = s.opts.Store.ReviewItems(r.Context(), h.ID)
		if err == nil {
			var claims scan.Claims
			if claims, err = scan.FleetClaims(r.Context(), s.opts.Store); err == nil {
				n := len(items)
				kept := items[:0]
				for _, it := range items {
					if !claims.Taken(h.Target, it.Kind, it.Key) {
						kept = append(kept, it)
					}
				}
				items, elsewhere = kept, n-len(kept)
				var groups []*reviewGroup
				if groups, _, _, err = s.fleetReview(r.Context()); err == nil {
					for _, g := range groups {
						for _, t := range g.Targets {
							if t != h.Target && !claims.Taken(t, g.Kind, g.Key) {
								others[g.ID]++
							}
						}
					}
				}
			}
		}
		if kind != "" {
			kept := items[:0]
			for _, it := range items {
				if it.Kind == kind {
					kept = append(kept, it)
				}
			}
			items = kept
		}
	} else {
		items, err = s.opts.Store.Baseline(r.Context(), h.ID, status, kind)
	}
	if err != nil {
		return http.StatusInternalServerError, apiError(err.Error())
	}
	counts, err := s.opts.Store.BaselineCounts(r.Context(), h.ID)
	if err != nil {
		return http.StatusInternalServerError, apiError(err.Error())
	}
	hints := map[string]agent.ReviewNote{}
	if latest, err := s.opts.Store.LatestScanID(r.Context(), h.ID); err == nil {
		if rep, _ := scan.LoadExplanation(r.Context(), s.opts.Store, latest); rep != nil {
			for _, n := range rep.Review {
				hints[n.Kind+"\x00"+n.Key] = n
			}
		}
	}
	seen := scan.SeenInLatest(r.Context(), s.opts.Store, h.ID)
	out := make([]baselineItem, 0, len(items))
	for _, it := range items {
		bi := baseline.Item{Kind: it.Kind, Key: it.Key, Label: it.Label}
		_ = json.Unmarshal(it.Data, &bi.Data)
		row := baselineItem{Item: it, Question: baseline.Question(bi), OtherHosts: others[reviewGroupID(it)]}
		if n, ok := hints[it.Kind+"\x00"+it.Key]; ok {
			row.AI = &n
		}
		row.Gone = seen != nil && !seen[it.Kind+"\x00"+it.Key]
		out = append(out, row)
	}
	return http.StatusOK, map[string]any{"elsewhere": elsewhere, "target": h.Target, "counts": counts, "items": out}
}

const (
	maxDecisionBody  = 1 << 20
	maxDecisionCount = 20000
)

// handleDecisions records triage decisions: [{kind, key, status}] with
// status accepted or suspicious. All or none are applied.
func (s *Server) handleDecisions(r *http.Request) (int, any) {
	h, code, body := s.hostFor(r)
	if body != nil {
		return code, body
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxDecisionBody))
	dec.DisallowUnknownFields()
	var req []struct {
		Kind   string `json:"kind"`
		Key    string `json:"key"`
		Status string `json:"status"`
	}
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return http.StatusRequestEntityTooLarge, apiError("request body is larger than 1 MiB")
		}
		return http.StatusBadRequest, apiError("body must be a JSON array like [{\"kind\":\"listener\",\"key\":\"...\",\"status\":\"accepted\"}]: " + err.Error())
	}
	if _, err := dec.Token(); err != io.EOF {
		return http.StatusBadRequest, apiError("unexpected data after the JSON array")
	}
	if len(req) == 0 || len(req) > maxDecisionCount {
		return http.StatusBadRequest, apiError(fmt.Sprintf("send between 1 and %d decisions", maxDecisionCount))
	}
	ds := make([]store.Decision, 0, len(req))
	for i, d := range req {
		switch {
		case !baseline.ValidKind(d.Kind):
			return http.StatusBadRequest, apiError(fmt.Sprintf("decision %d: unknown kind", i))
		case d.Status != store.StatusAccepted && d.Status != store.StatusSuspicious:
			return http.StatusBadRequest, apiError(fmt.Sprintf("decision %d: status must be accepted or suspicious", i))
		case d.Key == "" || len(d.Key) > 4096:
			return http.StatusBadRequest, apiError(fmt.Sprintf("decision %d: missing or too long key", i))
		}
		ds = append(ds, store.Decision{Kind: d.Kind, Key: d.Key, Status: d.Status})
	}
	if err := s.opts.Store.Decide(r.Context(), h.ID, ds); err != nil {
		var unk store.ErrUnknownItem
		if errors.As(err, &unk) {
			return http.StatusBadRequest, apiError(err.Error())
		}
		return http.StatusInternalServerError, apiError(err.Error())
	}
	counts, _ := s.opts.Store.BaselineCounts(r.Context(), h.ID)
	return http.StatusOK, map[string]any{"updated": len(ds), "counts": counts}
}

// countUnclaimed narrows each host's count of items to review to those the
// Baseline page shows: the rest are handled on Incidents or Alerts.
func (s *Server) countUnclaimed(ctx context.Context, hosts []store.HostSummary) error {
	claims, err := scan.FleetClaims(ctx, s.opts.Store)
	if err != nil {
		return err
	}
	for i, h := range hosts {
		if h.NeedsReview == 0 {
			continue
		}
		items, err := s.opts.Store.ReviewItems(ctx, h.ID)
		if err != nil {
			return err
		}
		n := 0
		for _, it := range items {
			if !claims.Taken(h.Target, it.Kind, it.Key) {
				n++
			}
		}
		hosts[i].NeedsReview = n
	}
	return nil
}
