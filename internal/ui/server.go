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
	"runtime"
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
	// Authenticate says who sent a request. Defaults to the per-run token,
	// which may do everything.
	Authenticate func(*http.Request) (Person, bool)
	// Hosts are the Host header values to accept, such as "dk.example.com" or
	// "dk.example.com:8443". Empty accepts only the loopback names.
	Hosts []string
	// ModelNeedsRespond keeps questions that would be sent to the AI model
	// for people who may at least respond. Searches built by hand stay open.
	ModelNeedsRespond bool
	// Notice is a sentence shown on top of every page, such as that this is
	// the demo.
	Notice string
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
	// NotChecked is what this scan could not see, shown by the AI's words.
	NotChecked []string `json:"not_checked,omitempty"`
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

	// closing lets one close at a time, so two people closing the same
	// incident make one record.
	closing sync.Mutex

	// access records the level each API route needs.
	access map[string]Level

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
	return &Server{opts: o, token: hex.EncodeToString(b), slots: make(chan struct{}, maxConcurrent), access: map[string]Level{}, nextID: 1, sched: newScheduler(),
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
	s.route(mux, "GET /api/info", LevelRead, s.handleInfo)
	s.route(mux, "PUT /api/settings/ai", LevelAdmin, s.handleSetAIMode)
	s.route(mux, "PUT /api/settings/theme", LevelAdmin, s.handleSetTheme)
	s.route(mux, "GET /api/settings", LevelAdmin, s.handleSettings)
	s.route(mux, "PUT /api/settings/alerts", LevelAdmin, s.handleSetAlerts)
	s.route(mux, "DELETE /api/settings/alerts", LevelAdmin, s.handleResetAlerts)
	s.route(mux, "PUT /api/settings/data", LevelAdmin, s.handleSetData)
	s.route(mux, "PUT /api/settings/model", LevelAdmin, s.handleSetModel)
	s.route(mux, "DELETE /api/settings/model", LevelAdmin, s.handleResetModel)
	s.route(mux, "POST /api/settings/model/test", LevelAdmin, s.handleTestModel)
	s.route(mux, "GET /api/hosts", LevelRead, s.handleHosts)
	s.route(mux, "GET /api/alerts", LevelRead, s.handleAlerts)
	s.route(mux, "POST /api/alerts/decisions", LevelRespond, s.handleGroupDecision)
	s.route(mux, "POST /api/alerts/install", LevelRespond, s.handleInstallDecision)
	s.route(mux, "GET /api/review", LevelRead, s.handleFleetReview)
	s.route(mux, "POST /api/review/decisions", LevelRespond, s.handleFleetDecision)
	s.route(mux, "GET /api/incidents", LevelRead, s.handleIncidents)
	s.route(mux, "GET /api/briefing", LevelRead, s.handleBriefing)
	s.route(mux, "POST /api/briefing/summary", LevelRespond, s.handleSumUpBriefing)
	s.route(mux, "POST /api/briefing/read", LevelRespond, s.handleReadBriefing)
	s.route(mux, "POST /api/incidents/{id}/story", LevelRespond, s.handleTellIncident)
	s.route(mux, "GET /api/incidents/{id}/logins", LevelRead, s.handleIncidentLogins)
	s.route(mux, "GET /api/incidents/{id}/report", LevelRead, s.handleIncidentReport)
	s.route(mux, "POST /api/incidents/{id}/done", LevelRespond, s.handleStepDone)
	s.route(mux, "POST /api/incidents/{id}/normal", LevelRespond, s.handleStepNormal)
	s.route(mux, "POST /api/incidents/{id}/note", LevelRespond, s.handleCaseNote)
	s.route(mux, "POST /api/incidents/{id}/close", LevelRespond, s.handleCloseIncident)
	s.route(mux, "GET /api/closed/{n}/report", LevelRead, s.handleClosedReport)
	// A full export holds secrets as they are, so reading is not enough.
	s.route(mux, "GET /api/incidents/{id}/html", LevelRead, s.handleHTML())
	s.route(mux, "GET /api/closed/{n}/html", LevelRead, s.handleHTML())
	s.route(mux, "GET /api/incidents/{id}/export", LevelRead, s.handleExport(false))
	s.route(mux, "GET /api/incidents/{id}/export-full", LevelRespond, s.handleExport(true))
	s.route(mux, "GET /api/closed/{n}/export", LevelRead, s.handleExport(false))
	s.route(mux, "GET /api/closed/{n}/export-full", LevelRespond, s.handleExport(true))
	s.route(mux, "GET /api/investigations", LevelRead, s.handleInvestigation)
	s.route(mux, "POST /api/investigations", LevelRespond, s.handleStartInvestigation)
	s.route(mux, "POST /api/investigations/{id}/run", LevelRespond, s.handleRunInvestigation)
	s.route(mux, "POST /api/investigations/propose", LevelRespond, s.handleProposeChecks)
	s.route(mux, "GET /api/questions", LevelRead, s.handleCaseAnswers)
	s.route(mux, "POST /api/questions", LevelRespond, s.handleAskCase)
	s.route(mux, "GET /api/assistant", LevelRead, s.handleThreads)
	s.route(mux, "GET /api/activity", LevelRead, s.handleActivity)
	s.route(mux, "GET /api/activity/{id}", LevelRead, s.handleActivityItem)
	s.route(mux, "GET /api/ask", LevelRead, s.handleAskSchema)
	s.route(mux, "POST /api/ask", LevelRead, s.handleAsk)
	s.route(mux, "POST /api/sweep", LevelRead, s.handleSweep)
	s.route(mux, "GET /api/hunt", LevelRead, s.handleLatestHunt)
	s.route(mux, "POST /api/hunt", LevelRead, s.handleHunt)
	s.route(mux, "GET /api/groups", LevelRead, s.handleGroups)
	s.route(mux, "POST /api/groups", LevelAdmin, s.handleCreateGroup)
	s.route(mux, "PUT /api/groups/{id}/members", LevelAdmin, s.handleGroupMembers)
	s.route(mux, "DELETE /api/groups/{id}", LevelAdmin, s.handleDeleteGroup)
	s.route(mux, "POST /api/groups/{id}/scan", LevelRespond, s.handleScanGroup)
	s.route(mux, "POST /api/schedules", LevelAdmin, s.handleCreateSchedule)
	s.route(mux, "DELETE /api/schedules/{id}", LevelAdmin, s.handleDeleteSchedule)
	s.route(mux, "GET /api/inventory", LevelRead, s.handleInventory)
	s.route(mux, "POST /api/inventory", LevelAdmin, s.handleSaveHost)
	s.route(mux, "DELETE /api/inventory/{name}", LevelAdmin, s.handleDeleteHost)
	s.route(mux, "DELETE /api/hosts/{target}", LevelAdmin, s.handleRemoveHost)
	s.route(mux, "POST /api/inventory/import", LevelAdmin, s.handleImport)
	s.route(mux, "GET /api/collect-script", LevelAdmin, s.handleCollectScript)
	s.route(mux, "POST /api/collected", LevelAdmin, s.handleImportCollected)
	s.route(mux, "POST /api/check", LevelRespond, s.handleCheck)
	s.route(mux, "POST /api/setup", LevelAdmin, s.handleSetup)
	s.route(mux, "POST /api/alerting/test", LevelAdmin, s.handleTestAlert)
	s.route(mux, "GET /api/scans", LevelRead, s.handleListScans)
	s.route(mux, "POST /api/scans", LevelRespond, s.handleScan)
	s.route(mux, "GET /api/scans/{id}", LevelRead, s.handleGetScan)
	s.route(mux, "POST /api/scans/{id}/ai", LevelRespond, s.handleExplain)
	s.route(mux, "GET /api/hosts/{target}/scans", LevelRead, s.handleHostScans)
	s.route(mux, "GET /api/hosts/{target}/html", LevelRead, s.handleHTML())
	s.route(mux, "GET /api/hosts/{target}/export", LevelRead, s.handleExport(false))
	s.route(mux, "GET /api/hosts/{target}/export-full", LevelRespond, s.handleExport(true))
	s.route(mux, "GET /api/hosts/{target}/profile", LevelRead, s.handleProfile)
	s.route(mux, "POST /api/hosts/{target}/profile", LevelRespond, s.handleMakeProfile)
	s.route(mux, "PUT /api/hosts/{target}/role", LevelRespond, s.handleSetRole)
	s.route(mux, "POST /api/hosts/{target}/groups", LevelAdmin, s.handleAddToGroup)
	s.route(mux, "GET /api/hosts/{target}/baseline", LevelRead, s.handleBaseline)
	s.route(mux, "POST /api/hosts/{target}/baseline/decisions", LevelRespond, s.handleDecisions)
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
	if len(s.opts.Hosts) > 0 {
		allowed = map[string]bool{}
		for _, h := range s.opts.Hosts {
			allowed[strings.ToLower(h)] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !allowed[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleInfo(r *http.Request) (int, any) {
	theme, data, hosts := "", "", 0
	if s.opts.Store != nil {
		hosts, _ = s.opts.Store.ManagedHosts(r.Context())
		theme, _ = s.opts.Store.Setting(r.Context(), themeSetting)
		data = s.opts.Store.Path()
	}
	return http.StatusOK, map[string]any{
		"version":       s.opts.Version,
		"edition":       edition,
		"notice":        s.opts.Notice,
		"can_scan_self": runtime.GOOS == "linux",
		"host_limit":    license.MaxHosts,
		"hosts_used":    hosts,
		"theme":         theme,
		"data_path":     data,
		"ssh_configs":   s.sshConfigs(),
		"ai":            s.aiInfo(r.Context()),
		"alerting":      s.conf(r.Context()).Alerts.Destinations(),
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
	// The AI's notes are read beside what their hosts' scans could not see.
	var noted []string
	for _, a := range out {
		if a.AI != nil {
			noted = append(noted, a.Target)
		}
	}
	var gaps []agent.Gap
	if len(noted) > 0 {
		if gaps, err = scan.GapsOn(r.Context(), s.opts.Store, noted, time.Now()); err != nil {
			return storeError(err)
		}
	}
	return http.StatusOK, map[string]any{"alerts": out, "scanned_hosts": scanned, "not_checked": gaps}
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

	if transport.IsImported(target) {
		return http.StatusBadRequest, apiError(scan.ErrImported.Error())
	}
	if !isAdmin(r.Context()) && !s.savedHost(r.Context(), target) {
		return http.StatusForbidden, apiError("only an admin can scan a host that is not saved yet")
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
	if errors.Is(err, transport.ErrNotLinux) {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if err != nil {
		sc.Status, sc.Error = "error", err.Error()
		sc.ID = int(scan.RecordFailure(r.Context(), s.opts.Store, target, sc.Started, err))
	} else {
		sc.Status, sc.Result = "ok", res
		sc.ID, sc.Mode = int(res.ScanID), res.Mode
		if s.opts.Store == nil {
		} else if h, err := s.opts.Store.HostByTarget(r.Context(), target); err == nil {
			sc.NotChecked, _ = scan.HostGaps(r.Context(), s.opts.Store, h.ID, time.Now())
		}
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
	if rec.Status == store.ScanOK {
		if sc.NotChecked, err = scan.ScanGaps(ctx, s.opts.Store, rec, time.Now()); err != nil {
			return nil, err
		}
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
	// Seen goes back with a decision, to show what it was made on.
	Seen string `json:"seen"`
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
		row := baselineItem{Item: it, Question: baseline.Question(bi), OtherHosts: others[reviewGroupID(it)], Seen: it.Fingerprint()}
		if n, ok := hints[it.Kind+"\x00"+it.Key]; ok {
			row.AI = &n
		}
		row.Gone = seen != nil && !seen[it.Kind+"\x00"+it.Key]
		out = append(out, row)
	}
	var gaps []string
	if len(hints) > 0 {
		if gaps, err = scan.HostGaps(r.Context(), s.opts.Store, h.ID, time.Now()); err != nil {
			return storeError(err)
		}
	}
	return http.StatusOK, map[string]any{"not_checked": gaps, "elsewhere": elsewhere, "target": h.Target, "counts": counts, "items": out}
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
		Seen   string `json:"seen"`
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
		ds = append(ds, store.Decision{Kind: d.Kind, Key: d.Key, Status: d.Status, Seen: d.Seen})
	}
	if err := s.opts.Store.Decide(r.Context(), h.ID, ds); err != nil {
		var unk store.ErrUnknownItem
		if errors.As(err, &unk) {
			return http.StatusBadRequest, apiError(err.Error())
		}
		var changed store.ErrItemChanged
		if errors.As(err, &changed) {
			return http.StatusBadRequest, apiError(err.Error() + ".")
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
