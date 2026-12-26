package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/notify"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Scheduled and group scans run in the background of the UI server. They
// only scan hosts that already have a successful scan: meeting a host for
// the first time trusts its SSH key, which a person should be there for.

const (
	backgroundScans  = scan.Parallel // at once, leaving room for scans started by hand
	minEveryMinutes  = 15
	maxEveryMinutes  = 31 * 24 * 60
	maxGroupName     = 64
	maxGroupMembers  = 5000
	scheduleInterval = 20 * time.Second
)

type scheduler struct {
	slots chan struct{}
	wg    sync.WaitGroup

	mu   sync.Mutex
	busy map[string]bool // targets being scanned in the background
	ctx  context.Context
}

func newScheduler() *scheduler {
	return &scheduler{slots: make(chan struct{}, backgroundScans), busy: map[string]bool{}, ctx: context.Background()}
}

// RunSchedules starts due schedules until ctx ends, then waits for the scans
// in progress.
func (s *Server) RunSchedules(ctx context.Context) {
	if s.opts.Store == nil {
		return
	}
	s.sched.mu.Lock()
	s.sched.ctx = ctx
	s.sched.mu.Unlock()
	t := time.NewTicker(scheduleInterval)
	defer t.Stop()
	for {
		s.runDue(ctx, time.Now())
		select {
		case <-ctx.Done():
			s.sched.wg.Wait()
			return
		case <-t.C:
		}
	}
}

// runDue starts every schedule whose time has come. A schedule missed while
// the computer slept runs once, not once per missed slot.
func (s *Server) runDue(ctx context.Context, now time.Time) {
	list, err := s.opts.Store.Schedules(ctx)
	if err != nil {
		return
	}
	for _, sc := range list {
		if sc.NextRun.After(now) {
			continue
		}
		next := now.Add(time.Duration(sc.EveryMinutes) * time.Minute)
		if ok, err := s.opts.Store.ClaimSchedule(ctx, sc.ID, sc.NextRun, now, next); err != nil || !ok {
			continue
		}
		s.startSchedule(ctx, sc)
	}
}

func (s *Server) startSchedule(ctx context.Context, sc store.Schedule) {
	targets, err := s.scheduleTargets(ctx, sc)
	if err != nil {
		_ = s.opts.Store.NoteSchedule(ctx, sc.ID, "could not list hosts: "+err.Error())
		return
	}
	_ = s.opts.Store.NoteSchedule(ctx, sc.ID, fmt.Sprintf("scanning %d host(s)", len(targets)))
	s.sched.wg.Add(1)
	go func() {
		defer s.sched.wg.Done()
		sum := s.scanMany(ctx, targets, sc.Explain, false)
		note := sum.String() + s.alert(ctx, sum.news)
		_ = s.opts.Store.NoteSchedule(context.WithoutCancel(ctx), sc.ID, note)
	}()
}

func (s *Server) scheduleTargets(ctx context.Context, sc store.Schedule) ([]string, error) {
	switch sc.Scope {
	case store.ScopeHost:
		return []string{sc.Target}, nil
	case store.ScopeGroup:
		g, err := s.opts.Store.Group(ctx, sc.GroupID)
		return scannable(g.Members), err
	}
	hosts, err := s.opts.Store.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, h := range hosts {
		if h.LastScanID != 0 && !transport.IsImported(h.Target) {
			out = append(out, h.Target)
		}
	}
	return out, nil
}

// scannable leaves out the hosts imported from a file.
func scannable(targets []string) []string {
	return slices.DeleteFunc(slices.Clone(targets), transport.IsImported)
}

type batchResult struct {
	ok, failed, skipped, fresh int
	aiFailed                   int
	// news is what appeared, for alerts.
	news []notify.Host
}

func (b batchResult) String() string {
	parts := []string{fmt.Sprintf("%d scanned", b.ok), fmt.Sprintf("%d new finding(s)", b.fresh)}
	if b.failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", b.failed))
	}
	if b.skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped (scan them once by hand, or already scanning)", b.skipped))
	}
	if b.aiFailed > 0 {
		parts = append(parts, fmt.Sprintf("AI explanation failed on %d", b.aiFailed))
	}
	return strings.Join(parts, ", ")
}

// scanMany scans the targets a few at a time.
// With first set, hosts never scanned before are included; their keys must
// already be trusted, as for every scan made here.
func (s *Server) scanMany(ctx context.Context, targets []string, explain, first bool) batchResult {
	var (
		mu  sync.Mutex
		sum batchResult
	)
	scan.Each(ctx, s.sched.slots, targets, func(target string) {
		one := s.scanOne(ctx, target, explain, first)
		mu.Lock()
		defer mu.Unlock()
		sum.ok += one.ok
		sum.failed += one.failed
		sum.skipped += one.skipped
		sum.fresh += one.fresh
		sum.aiFailed += one.aiFailed
		sum.news = append(sum.news, one.news...)
	})
	return sum
}

func (s *Server) scanOne(ctx context.Context, target string, explain, first bool) batchResult {
	s.sched.mu.Lock()
	busy := s.sched.busy[target]
	s.sched.busy[target] = true
	s.sched.mu.Unlock()
	if busy {
		return batchResult{skipped: 1}
	}
	defer func() {
		s.sched.mu.Lock()
		delete(s.sched.busy, target)
		s.sched.mu.Unlock()
	}()

	st := s.opts.Store
	seen := map[string]bool{}
	h, err := st.HostByTarget(ctx, target)
	var prev int64
	if err == nil {
		prev, err = st.LatestScanID(ctx, h.ID)
	}
	switch {
	case errors.Is(err, store.ErrNotFound) && first:
		// A first scan: nothing to compare with.
	case err != nil:
		return batchResult{skipped: 1}
	default:
		old, err := st.Findings(ctx, prev)
		if err != nil {
			return batchResult{failed: 1}
		}
		// Only what was already an alert counts as seen: something accepted before
		// that now raises one, such as an edited file, is new.
		for _, f := range old {
			if f.BaselineStatus != store.FindingBaselined {
				seen[f.CheckID+"\x00"+f.Key+"\x00"+f.Title] = true
			}
		}

	}

	started := time.Now()
	res, err := s.opts.Scan(ctx, s.conf(ctx), target, scan.Options{SSHConfigs: s.opts.SSHConfigs, Store: st, Approve: approveListed(nil)})
	if err != nil {
		if ctx.Err() == nil {
			scan.RecordFailure(ctx, st, target, started, err)
		}
		return batchResult{failed: 1}
	}
	out := batchResult{ok: 1}
	if res.Mode == store.ModeDeep && res.ScanID != 0 {
		if rec, _, _, err := st.GetScan(ctx, res.ScanID); err == nil {
			s.startProfile(rec.HostID, res.ScanID)
		}
	}
	news := notify.Host{Name: target}
	for _, f := range res.Findings {
		if f.BaselineStatus != store.FindingBaselined && !seen[f.CheckID+"\x00"+f.Key+"\x00"+f.Title] {
			out.fresh++
			news.Findings = append(news.Findings, notify.Finding{Severity: string(f.Severity), CheckID: f.CheckID, Title: f.Title,
				Technique: f.Technique, Evidence: f.Evidence, ScanID: res.ScanID, Key: f.Key,
				FromPackage: f.Evidence[baseline.EvidencePackage], InstallGroup: f.Evidence[baseline.EvidenceGroup]})
		}
	}
	// Ask the AI only when something is new, so a standing alert is not
	// sent to the model on every run.
	if explain && out.fresh > 0 && !s.explainQueued(ctx, res.ScanID) {
		out.aiFailed = 1
	}
	if out.fresh > 0 {
		if explain && out.aiFailed == 0 {
			news.Summary = aiSummary(ctx, st, res.ScanID)
		}
		out.news = []notify.Host{news}
	}
	return out
}

func aiSummary(ctx context.Context, st *store.Store, scanID int64) string {
	raw, err := st.AIReport(ctx, scanID)
	if err != nil {
		return ""
	}
	var rep agent.Report
	if json.Unmarshal(raw, &rep) != nil {
		return ""
	}
	return rep.Summary
}

// alert sends what a scheduled run found and says how that went.
func (s *Server) alert(ctx context.Context, news []notify.Host) string {
	a := s.conf(ctx).Alerts
	if len(a.Destinations()) == 0 {
		return ""
	}
	hosts := notify.Select(a, news)
	if len(hosts) == 0 {
		return ""
	}
	if err := notify.Send(ctx, a, hosts); err != nil {
		return ", alert failed (" + strings.ReplaceAll(err.Error(), "\n", "; ") + ")"
	}
	return ", alert sent"
}

// handleTestAlert sends a made-up finding to every destination.
func (s *Server) handleTestAlert(r *http.Request) (int, any) {
	a := s.conf(r.Context()).Alerts
	if len(a.Destinations()) == 0 {
		return http.StatusBadRequest, apiError("no alert destination is set up; add one under Settings")
	}
	if err := notify.Send(r.Context(), a, notify.TestMessage()); err != nil {
		return http.StatusBadGateway, apiError("could not send: " + err.Error())
	}
	return http.StatusOK, map[string]any{"sent": a.Destinations()}
}

// explainQueued waits for the AI to be free and explains one scan.
func (s *Server) explainQueued(ctx context.Context, scanID int64) bool {
	for !s.aiBusy.CompareAndSwap(false, true) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	defer s.aiBusy.Store(false)
	p, err := s.provider(ctx)
	if err != nil {
		return false
	}
	_, err = scan.Explain(ctx, s.opts.Store, p, scanID, s.conf(ctx).AI.Redact)
	return err == nil
}

// ---- API ----

// readJSON decodes one small JSON object with no unknown fields.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxDecisionBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad request body: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON object")
	}
	return nil
}

func (s *Server) pathID(r *http.Request) (int64, int, any) {
	if s.opts.Store == nil {
		return 0, http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, http.StatusNotFound, apiError("not found")
	}
	return id, 0, nil
}

func storeError(err error) (int, any) {
	var limit *store.HostLimitError
	var changed store.ErrItemChanged
	switch {
	case errors.As(err, &changed):
		return http.StatusConflict, apiError(changed.Error())
	case errors.As(err, &limit):
		return http.StatusConflict, apiError(limit.Error())
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, apiError("not found")
	case errors.Is(err, store.ErrGroupExists):
		return http.StatusConflict, apiError("a group with that name already exists")
	}
	return http.StatusInternalServerError, apiError(err.Error())
}

func (s *Server) handleGroups(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusOK, map[string]any{"groups": []store.Group{}, "schedules": []store.Schedule{}}
	}
	gs, err := s.opts.Store.Groups(r.Context())
	if err != nil {
		return storeError(err)
	}
	sc, err := s.opts.Store.Schedules(r.Context())
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"groups": gs, "schedules": sc}
}

func (s *Server) handleCreateGroup(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > maxGroupName || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return http.StatusBadRequest, apiError(fmt.Sprintf("group name must be 1 to %d characters", maxGroupName))
	}
	id, err := s.opts.Store.CreateGroup(r.Context(), name)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"id": id}
}

func (s *Server) handleGroupMembers(r *http.Request) (int, any) {
	id, code, body := s.pathID(r)
	if body != nil {
		return code, body
	}
	var req struct {
		Members []string `json:"members"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	if len(req.Members) > maxGroupMembers {
		return http.StatusBadRequest, apiError("too many hosts in one group")
	}
	for _, t := range req.Members {
		if err := validTarget(t); err != nil {
			return http.StatusBadRequest, apiError(err.Error())
		}
	}
	if err := s.opts.Store.SetGroupMembers(r.Context(), id, req.Members); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{}
}

func (s *Server) handleDeleteGroup(r *http.Request) (int, any) {
	id, code, body := s.pathID(r)
	if body != nil {
		return code, body
	}
	if err := s.opts.Store.DeleteGroup(r.Context(), id); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{}
}

// handleScanGroup starts scans of a group's hosts in the background.
func (s *Server) handleScanGroup(r *http.Request) (int, any) {
	id, code, body := s.pathID(r)
	if body != nil {
		return code, body
	}
	g, err := s.opts.Store.Group(r.Context(), id)
	if err != nil {
		return storeError(err)
	}
	targets := scannable(g.Members)
	if len(targets) == 0 && len(g.Members) > 0 {
		return http.StatusBadRequest, apiError("every host in this group was imported from a file; import new files to update them")
	}
	s.sched.mu.Lock()
	ctx := s.sched.ctx
	s.sched.mu.Unlock()
	s.sched.wg.Add(1)
	go func() {
		defer s.sched.wg.Done()
		s.scanMany(ctx, targets, false, true)
	}()
	return http.StatusOK, map[string]any{"started": len(targets)}
}

func (s *Server) handleCreateSchedule(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Scope        string `json:"scope"`
		GroupID      int64  `json:"group_id"`
		Target       string `json:"target"`
		EveryMinutes int    `json:"every_minutes"`
		Explain      bool   `json:"explain"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	sc := store.Schedule{Scope: req.Scope, EveryMinutes: req.EveryMinutes, Explain: req.Explain, NextRun: time.Now()}
	switch req.Scope {
	case store.ScopeAll:
	case store.ScopeGroup:
		if _, err := s.opts.Store.Group(r.Context(), req.GroupID); err != nil {
			return storeError(err)
		}
		sc.GroupID = req.GroupID
	case store.ScopeHost:
		if err := validTarget(req.Target); err != nil {
			return http.StatusBadRequest, apiError(err.Error())
		}
		if transport.IsImported(req.Target) {
			return http.StatusBadRequest, apiError(scan.ErrImported.Error())
		}
		sc.Target = req.Target
	default:
		return http.StatusBadRequest, apiError("scope must be all, group or host")
	}
	if sc.EveryMinutes < minEveryMinutes || sc.EveryMinutes > maxEveryMinutes {
		return http.StatusBadRequest, apiError(fmt.Sprintf("every_minutes must be between %d and %d", minEveryMinutes, maxEveryMinutes))
	}
	id, err := s.opts.Store.CreateSchedule(r.Context(), sc)
	if err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{"id": id}
}

func (s *Server) handleDeleteSchedule(r *http.Request) (int, any) {
	id, code, body := s.pathID(r)
	if body != nil {
		return code, body
	}
	if err := s.opts.Store.DeleteSchedule(r.Context(), id); err != nil {
		return storeError(err)
	}
	return http.StatusOK, map[string]any{}
}
