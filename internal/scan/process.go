package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Scan modes.
const (
	ModeDeep   = store.ModeDeep
	ModeNormal = store.ModeNormal
)

// BaselineCounts is the number of baseline items per status.
type BaselineCounts = store.Counts

// Meta identifies the scan target; Process copies it into the Result.
type Meta struct {
	Target     string
	User       string
	Addr       string
	NewHostKey string
	StartedAt  time.Time
	// Took is how long collecting took; 0 means since StartedAt.
	Took time.Duration
	// ReviewAll makes a deep first scan leave every item for review
	// instead of accepting the low-risk ones itself. Later scans do the
	// same until a person has decided the waiting items.
	ReviewAll bool
}

// summary is what a scan keeps beside its row, for showing it again later.
type summary struct {
	ItemsAdded   int             `json:"items_added"`
	AutoAccepted int             `json:"auto_accepted,omitempty"`
	Removed      []baseline.Item `json:"removed"`
	NewHostKey   string          `json:"new_host_key,omitempty"`
	User         string          `json:"user,omitempty"`
	Addr         string          `json:"addr,omitempty"`
	// Covered lists the item kinds this and earlier scans have collected.
	Covered []string `json:"covered,omitempty"`
	// Root says whether the scan had root.
	Root bool `json:"root,omitempty"`
	// Steps lists the parts of a host the version that scanned it collects;
	// empty in scans saved before this was recorded.
	Steps []string `json:"steps,omitempty"`
	// HadRoot says whether an earlier scan had root.
	HadRoot bool `json:"had_root,omitempty"`
	// ReviewAll says a full review was asked for and is not finished.
	ReviewAll bool `json:"review_all,omitempty"`
	// Unfinished lists covered kinds no scan has yet read completely.
	Unfinished []string `json:"unfinished,omitempty"`
}

// Process turns collected facts into a Result. Without a store it only runs
// the checks. With one it compares the facts with the host's baseline,
// raises drift findings, updates the baseline and saves the scan, all in
// one transaction. Run calls it after collecting; tests call it with
// hand-built facts.
func Process(ctx context.Context, st *store.Store, m Meta, facts collect.Facts, errs []error) (*Result, error) {
	pf := checks.RunAll(facts)
	if st == nil {
		out := NewResult(facts, errs, pf)
		m.apply(out)
		out.DurationMS = m.took().Milliseconds()
		return out, nil
	}

	current := baseline.Derive(facts, pf)
	out := NewResult(facts, errs, nil)
	m.apply(out)
	out.DurationMS = m.took().Milliseconds()

	countsJSON, _ := json.Marshal(out.Counts)
	factsJSON, err := json.Marshal(facts)
	if err != nil {
		return nil, err
	}
	// Saving must survive a scan that used up its deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var all []checks.Finding
	var sf []store.Finding
	var removed []baseline.Item
	var added, auto int
	var mode string

	saving.Lock()
	defer saving.Unlock()
	if err := remember(ctx, st); err != nil {
		return nil, err
	}
	rootBefore := false
	var since time.Duration // the scan before this one; 0 when there is none
	if h, err := st.HostByTarget(ctx, m.Target); err == nil {
		rootBefore = hadRoot(ctx, st, h.ID)
		if id, err := st.LatestScanID(ctx, h.ID); err == nil {
			if times, err := st.ScanTimes(ctx, h.ID); err == nil {
				since = m.StartedAt.Sub(times[id])
			}
		}
	}
	installs := baseline.NewInstalls(facts.Owners, since)
	saved, err := st.ApplyScan(ctx, store.ScanInput{
		Target: m.Target, Hostname: facts.Host.Hostname, Addr: m.Addr, User: m.User,
		Kernel: facts.Host.Kernel, Release: facts.Host.Release,
		StartedAt: m.StartedAt, DurationMS: out.DurationMS,
		Counts: countsJSON, Errors: out.Errors, Facts: factsJSON,
	}, func(last json.RawMessage, base []store.Item) (store.Plan, error) {
		covered := coveredBefore(last, base)
		var prev summary
		_ = json.Unmarshal(last, &prev)
		reviewAll := m.ReviewAll || prev.ReviewAll && awaitingDecision(base)
		rootSeen := rootBefore || prev.Root || prev.HadRoot
		view := scanView{failed: failedCollectors(errs), unfinished: map[string]bool{}, lostRoot: rootSeen && !facts.Host.Root, installs: installs}
		if facts.Windows != nil {
			view.hives = map[string]bool{}
			for _, h := range facts.Windows.Hives {
				view.hives[h] = true
			}
		}
		for _, label := range prev.Unfinished {
			view.unfinished[label] = true
		}
		p := planScan(base, current, pf, !reviewAll, covered, view)
		now := coveredNow(covered, current, errs)
		all, sf, removed, added, auto, mode = p.findings, p.stored, p.removed, p.added, p.autoAccepted, p.mode
		sum, _ := json.Marshal(summary{ItemsAdded: added, AutoAccepted: auto, Removed: removed, NewHostKey: m.NewHostKey, User: m.User, Addr: m.Addr,
			Covered: now, Root: facts.Host.Root, HadRoot: rootSeen, Steps: stepNames(),
			ReviewAll: reviewAll, Unfinished: unfinishedNow(view, covered, now)})
		return store.Plan{Mode: p.mode, Findings: sf, Items: p.ops, Summary: sum}, nil
	})
	if err != nil {
		return nil, err
	}
	out.Findings = all
	out.ScanID = saved.ScanID
	out.Mode = mode
	out.Baseline = saved.Baseline
	out.ItemsAdded = added
	out.AutoAccepted = auto
	out.Removed = removed
	if out.Findings == nil {
		out.Findings = []checks.Finding{}
	}
	if out.Removed == nil {
		out.Removed = []baseline.Item{}
	}
	out.fillFixes()
	return out, nil
}

func (m Meta) apply(r *Result) {
	r.Target, r.User, r.Addr = m.Target, m.User, m.Addr
	r.StartedAt, r.NewHostKey = m.StartedAt, m.NewHostKey
}

func (m Meta) took() time.Duration {
	if m.Took != 0 {
		return m.Took
	}
	return time.Since(m.StartedAt)
}

type planned struct {
	mode     string
	findings []checks.Finding
	stored   []store.Finding
	ops      []store.ItemOp
	removed  []baseline.Item
	added    int
	// autoAccepted counts the added items a scan accepted on its own.
	autoAccepted int
}

// kinds whose disappearance is not worth reporting.
var quietKinds = map[string]bool{baseline.KindFinding: true, baseline.KindProcessExe: true,
	// Pods come and go, and the same one must not be new every time.
	baseline.KindContainer: true}

// homesOfNewAccounts returns the home folders of accounts new in this scan,
// except those with root rights and those another account already had.
func homesOfNewAccounts(base map[string]baseline.Item, added []baseline.Item) map[string]bool {
	homes := map[string]bool{}
	for _, it := range added {
		if h := it.Data["home"]; it.Kind == baseline.KindUser && h != "" && it.Data["uid"] != "0" {
			homes[path.Clean(h)] = true
		}
	}
	for _, it := range base {
		if it.Kind == baseline.KindUser {
			delete(homes, path.Clean(it.Data["home"]))
		}
	}
	delete(homes, "/root")
	return homes
}

func planScan(base []store.Item, current []baseline.Item, pf []checks.Finding, autoAccept bool, covered map[string]bool, view scanView) planned {
	p := planned{mode: ModeNormal}
	status, decided := map[string]string{}, map[string]bool{}
	baseMap := map[string]baseline.Item{}
	installed := map[string]json.RawMessage{}
	acceptedAs := map[string]map[string]string{} // changed items, as they were accepted
	accepted := 0
	for _, b := range base {
		it := baseline.Item{Kind: b.Kind, Key: b.Key, Label: b.Label}
		_ = json.Unmarshal(b.Data, &it.Data)
		baseMap[it.ID()] = it
		status[it.ID()] = b.Status
		decided[it.ID()] = !b.DecidedAt.IsZero()
		installed[it.ID()] = b.Install
		if len(b.Accepted) > 0 {
			var data map[string]string
			if json.Unmarshal(b.Accepted, &data) == nil {
				acceptedAs[it.ID()] = data
			}
		}
		if b.Status == store.StatusAccepted {
			accepted++
		}
	}
	deep := accepted == 0
	if deep {
		p.mode = ModeDeep
	}

	// Severity of each finding item, for the "high findings start suspicious" rule.
	sev := map[string]checks.Severity{}
	for _, f := range pf {
		id := baseline.Item{Kind: baseline.KindFinding, Key: baseline.FindingItemKey(f)}.ID()
		if f.Severity.Rank() > sev[id].Rank() {
			sev[id] = f.Severity
		}
	}
	initial := func(it baseline.Item) string {
		if s := sev[it.ID()]; it.Kind == baseline.KindFinding && s.Rank() >= checks.High.Rank() {
			return store.StatusSuspicious
		}
		return store.StatusPending
	}

	// What was accepted before this scan.
	acceptedBefore := map[string]bool{}
	for id, s := range status {
		acceptedBefore[id] = s == store.StatusAccepted
	}
	delta := baseline.Diff(baseMap, current)
	newHomes := map[string]bool{}
	if covered[baseline.KindUser] { // else no account can be called new
		newHomes = homesOfNewAccounts(baseMap, delta.Added)
	}
	// The files for new accounts are enough of an example for an account that
	// is reported itself. For the others a person must have accepted them.
	stockFor := func(it baseline.Item) func(string) (baseline.Item, bool) {
		return func(id string) (baseline.Item, bool) {
			return baseMap[id], acceptedBefore[id] && (decided[id] || newHomes[path.Dir(it.Data["path"])])
		}
	}
	var drift []checks.Finding
	var driftItems []baseline.Item
	brought := map[string]*baseline.Install{} // by item
	// addDrift reports false for an item no drift check covers, such as the
	// preload list, which a direct check reports.
	addDrift := func(it baseline.Item, old *baseline.Item, st string) bool {
		f, ok := baseline.DriftFinding(it, old)
		if !ok {
			return false
		}
		f.BaselineStatus = findingStatus(st)
		drift = append(drift, f)
		driftItems = append(driftItems, it)
		return true
	}

	// putBack reports an item that was changed and is again exactly what was
	// accepted. Its status stays: a change that somebody took back is no less
	// worth a look, so only a person can settle it.
	putBack := func(it baseline.Item) bool {
		was, ok := acceptedAs[it.ID()]
		return ok && len(was) > 0 && maps.Equal(was, it.Data)
	}

	// Accepted items that are gone may have been replaced.
	var gone []baseline.Item
	for _, it := range delta.Removed {
		if acceptedBefore[it.ID()] && !view.cannotTell(it) {
			gone = append(gone, it)
		}
	}
	movedPorts := baseline.MovedPorts(delta.Added, gone)
	named := namedIn(baseMap)
	for _, it := range delta.Added {
		if view.hiddenName(it, named) {
			continue
		}
		st := initial(it)
		// The first time a kind of item is collected, nothing in it can be
		// called new: treat it as on a first scan.
		first := deep || !covered[coverageLabel(it)]
		// The first scan accepts low-risk items itself so nobody has to
		// approve hundreds of ordinary things; detections and items running
		// from temporary or deleted files wait for review.
		if first && autoAccept && st == store.StatusPending && baseline.LowRisk(it) {
			st = store.StatusAccepted
			p.autoAccepted++
		}
		// A high or critical drift (a new cron job, account, SSH key...)
		// starts suspicious so no bulk accept can wave it into the baseline.
		// A risky item is raised even the first time Driftkey looks where
		// it is. On a new host only the clearly dangerous ones are.
		report := !first || !deep && baseline.RiskyFirstLook(it) || deep && baseline.RiskyFirstScan(it)
		if autoAccept && st == store.StatusPending && baseline.StockCopy(it, stockFor(it)) {
			st, report = store.StatusAccepted, false
			p.autoAccepted++
		}
		if report && autoAccept && st == store.StatusPending && movedPorts[it.ID()] {
			st, report = store.StatusAccepted, false
			p.autoAccepted++
		}
		if f, ok := baseline.DriftFinding(it, nil); ok && report && f.Severity.Rank() >= checks.High.Rank() {
			st = store.StatusSuspicious
		}
		status[it.ID()] = st
		p.ops = append(p.ops, store.ItemOp{Op: store.OpInsert, Kind: it.Kind, Key: it.Key, Label: it.Label, Data: mustJSON(it.Data), Status: st})
		p.added++
		if report && addDrift(it, nil, st) {
			switch {
			case deep:
				seenOnFirstScan(&drift[len(drift)-1])
			case first:
				seenOnFirstLook(&drift[len(drift)-1])
			case view.unfinished[coverageLabel(it)]:
				seenAfterPartial(&drift[len(drift)-1])
			case st == store.StatusPending:
				brought[it.ID()] = view.installs.Explain(it, drift[len(drift)-1])
			}
		}
	}
	// moved marks the items reported as changed below. A unit whose data
	// only gained fields is not one of them.
	moved := map[string]bool{}
	// raised holds the severity an accepted detection had before it got worse.
	raised := map[string]checks.Severity{}
	for _, ch := range delta.Changed {
		id := ch.New.ID()
		if view.cannotTell(ch.New) && onlyLost(ch.Old, ch.New) {
			continue
		}
		op := store.OpUpdate
		if ch.New.Kind == baseline.KindFinding && status[id] == store.StatusAccepted {
			was := checks.Severity(ch.Old.Data["severity"])
			if was.Rank() > sev[id].Rank() {
				continue // keep the severity it was accepted at
			}
			if was.Rank() > 0 && sev[id].Rank() > was.Rank() {
				op, status[id], raised[id] = store.OpRepend, initial(ch.New), was
			}
		}
		if !deep && contentMoved(ch.Old, ch.New) {
			if status[id] != store.StatusSuspicious {
				op = store.OpRepend
				status[id] = store.StatusPending
				if f, ok := baseline.DriftFinding(ch.New, &ch.Old); ok && !putBack(ch.New) && f.Severity.Rank() >= checks.High.Rank() {
					status[id] = store.StatusSuspicious
				}
			}
			moved[id] = true
			old := ch.Old
			if putBack(ch.New) {
				if addDrift(ch.New, nil, status[id]) {
					seenPutBack(&drift[len(drift)-1], ch.New)
				}
			} else if addDrift(ch.New, &old, status[id]) && status[id] == store.StatusPending {
				brought[id] = view.installs.Explain(ch.New, drift[len(drift)-1])
			}
		}
		p.ops = append(p.ops, store.ItemOp{Op: op, Kind: ch.New.Kind, Key: ch.New.Key, Label: ch.New.Label, Data: mustJSON(ch.New.Data), Status: status[id]})
	}
	if !deep {
		// Suspicious items that are still there keep being reported.
		for _, it := range current {
			id := it.ID()
			if status[id] == store.StatusSuspicious && it.Kind != baseline.KindFinding && !moved[id] && baseMap[id].Key != "" &&
				addDrift(it, nil, store.StatusSuspicious) {
				f := &drift[len(drift)-1]
				if putBack(it) {
					seenPutBack(f, it)
					continue
				}
				f.Title = stillPresentTitle(f.Title)
				f.Detail += " It is held as suspicious (high-risk changes are held automatically, or you marked it), so Driftkey reports it on every scan until it is removed or you mark it as normal, on the dashboard or with driftkey triage --suspicious."
			}
		}
		for _, it := range delta.Removed {
			if baseline.ImageLayer(it) && (!decided[it.ID()] || status[it.ID()] == store.StatusAccepted) {
				// No longer looked for, which is not news.
				if !view.cannotTell(it) {
					p.ops = append(p.ops, store.ItemOp{Op: store.OpDelete, Kind: it.Kind, Key: it.Key})
				}
				continue
			}
			if status[it.ID()] == store.StatusAccepted && !quietKinds[it.Kind] && !view.cannotTell(it) {
				p.removed = append(p.removed, it)
				p.ops = append(p.ops, store.ItemOp{Op: store.OpDelete, Kind: it.Kind, Key: it.Key})
			}
		}
	}
	// Undecided items that are gone from the host leave nothing to review.
	// Suspicious ones stay so an analyst still sees what was detected.
	for _, it := range delta.Removed {
		// What a pod runs or may do waits even while the pod is gone, or a job
		// that runs now and then would be new each time it is seen.
		if !deep && (baseline.ImageLayer(it) || baseline.ComesAndGoes(it)) {
			continue
		}
		if status[it.ID()] == store.StatusPending && !view.cannotTell(it) {
			p.ops = append(p.ops, store.ItemOp{Op: store.OpDelete, Kind: it.Kind, Key: it.Key})
		}
	}

	// What waited already stays with its package only while it is still what
	// the package holds.
	for _, it := range current {
		id := it.ID()
		if from := baseline.ParseInstall(installed[id]); from != nil && brought[id] == nil && !view.installs.Still(it, from) {
			p.ops = append(p.ops, store.ItemOp{Op: store.OpAlone, Kind: it.Kind, Key: it.Key})
		}
	}

	group := make([]*baseline.Install, 0, len(brought))
	for _, i := range brought {
		group = append(group, i)
	}
	baseline.GroupInstalls(group)
	for i := range drift {
		brought[driftItems[i].ID()].Note(&drift[i])
	}
	for i, op := range p.ops {
		if b := brought[baseline.Item{Kind: op.Kind, Key: op.Key}.ID()]; b != nil {
			p.ops[i].Install = mustJSON(b)
		}
	}

	type pair struct {
		f         checks.Finding
		kind, key string
	}
	var pairs []pair
	for _, f := range pf {
		pr := pair{f: f}
		pr.f.BaselineStatus = store.FindingNew
		if f.Key != "" {
			pr.kind, pr.key = baseline.KindFinding, baseline.FindingItemKey(f)
			id := baseline.Item{Kind: pr.kind, Key: pr.key}.ID()
			pr.f.BaselineStatus = findingStatus(status[id])
			if was, ok := raised[id]; ok {
				pr.f.Detail += " You accepted this when it was rated " + string(was) + ". It is rated higher now, so it needs another look."
			}
		}
		pairs = append(pairs, pr)
	}
	for i, f := range drift {
		pairs = append(pairs, pair{f, driftItems[i].Kind, driftItems[i].Key})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		a, b := pairs[i].f, pairs[j].f
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return ra > rb
		}
		if a.CheckID != b.CheckID {
			return a.CheckID < b.CheckID
		}
		return a.Key < b.Key
	})
	for _, pr := range pairs {
		f := pr.f
		p.findings = append(p.findings, f)
		p.stored = append(p.stored, store.Finding{
			CheckID: f.CheckID, Technique: f.Technique, Severity: string(f.Severity), Title: f.Title, Detail: f.Detail,
			Evidence: f.Evidence, Key: f.Key, BaselineStatus: f.BaselineStatus, ItemKind: pr.kind, ItemKey: pr.key,
		})
	}
	return p
}

// unitMoved reports whether a unit now runs something else: its program
// changed, or the symlink points elsewhere. A link recorded for the first
// time (baselines taken before links were collected) is not a change.
// contentMoved reports a change that matters: a unit that runs something
// else, a watched file whose content changed, a set-user-id file with new
// rights or an SSH key with other options.
func contentMoved(old, cur baseline.Item) bool {
	if baseline.OnWindows(cur) {
		return baseline.WindowsMoved(old, cur)
	}
	switch cur.Kind {
	case baseline.KindUnit:
		return unitMoved(old, cur)
	case baseline.KindFile:
		return old.Data["sha256"] != cur.Data["sha256"]
	}
	return baseline.Changed(old, cur)
}

func unitMoved(old, cur baseline.Item) bool {
	if old.Data["exec_hash"] != cur.Data["exec_hash"] {
		return true
	}
	if ol, had := old.Data["link"]; had && ol != cur.Data["link"] {
		return true
	}
	now, has := cur.Data["commands_hash"]
	if !has {
		return false
	}
	// Baselines taken before all Exec lines were collected have no value to
	// compare: only a risky command that is now visible is raised, once.
	if before, had := old.Data["commands_hash"]; had {
		return before != now
	}
	return baseline.RiskyUnit(cur, &old)
}

// seenOnFirstLook rewords the drift finding of a risky item found somewhere
// Driftkey had not looked before.
func seenOnFirstLook(f *checks.Finding) {
	f.Title = "Found on the first look here: " + strings.TrimPrefix(f.Title, "New ")
	f.Detail += " Driftkey did not look here in earlier scans, so it cannot say when this appeared."
}

// seenOnFirstScan does the same for the first scan of a host.
func seenOnFirstScan(f *checks.Finding) {
	f.Title = "Found on the first scan: " + strings.TrimPrefix(f.Title, "New ")
	f.Detail += " This was the first scan of this host, so Driftkey cannot say when it appeared. An intruder may have been here before that."
}

// seenPutBack rewords the finding of an item that is again what was accepted.
// It stays at medium: an intruder can take a change back too.
func seenPutBack(f *checks.Finding, it baseline.Item) {
	f.Title = "Changed, and now back to what was accepted: " + it.Label
	f.Detail = "An earlier scan found this changed. Now everything Driftkey records about it is the same as when it was last accepted. " +
		"If you or a colleague put it back, mark it as expected. If nobody did, someone changed it for a while and covered it up: the earlier scan shows what it was."
	if f.Severity.Rank() > checks.Medium.Rank() {
		f.Severity = checks.Medium
	}
	f.Evidence["put_back"] = "yes"
}

// stillPresentTitle rewords a drift title for an item that was already
// flagged: "New local account x" becomes "Still present, not cleared
// yet: local account x".
func stillPresentTitle(t string) string {
	if r := strings.TrimPrefix(t, "New "); r != t && r != "" {
		t = r
		// Lower the first letter unless it starts an acronym ("SSH key").
		if len(r) < 2 || r[1] < 'A' || r[1] > 'Z' {
			t = strings.ToLower(r[:1]) + r[1:]
		}
	}
	return "Still present, not cleared yet: " + t
}

func findingStatus(itemStatus string) string {
	switch itemStatus {
	case store.StatusAccepted:
		return store.FindingBaselined
	case store.StatusSuspicious:
		return store.FindingSuspect
	}
	return store.FindingNew
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// RecordFailure stores a scan that failed before it produced facts, such as
// a refused connection, so the host's history shows it. It returns the new
// scan id, or 0 if nothing could be stored.
func RecordFailure(ctx context.Context, st *store.Store, target string, started time.Time, cause error) int64 {
	if st == nil || cause == nil {
		return 0
	}
	// A scan refused for want of room leaves no trace of a host that was
	// never taken on.
	if errors.As(cause, new(*store.HostLimitError)) {
		return 0
	}
	// Nothing was tried either.
	if errors.Is(cause, ErrImported) || errors.Is(cause, transport.ErrNotLinux) {
		return 0
	}
	id, err := st.RecordError(ctx, target, started, time.Since(started).Milliseconds(), cause.Error())
	if err != nil {
		return 0
	}
	return id
}

// Load rebuilds the Result of a stored scan: facts, findings and the
// baseline numbers it had. Facts removed by retention come back empty with
// FactsPruned set.
func Load(ctx context.Context, st *store.Store, id int64) (*Result, store.ScanRecord, error) {
	res, rec, _, err := load(ctx, st, id)
	return res, rec, err
}

// load is Load that also returns the scan's facts.
func load(ctx context.Context, st *store.Store, id int64) (*Result, store.ScanRecord, collect.Facts, error) {
	var facts collect.Facts
	rec, fs, raw, err := st.GetScan(ctx, id)
	if err != nil {
		return nil, rec, facts, err
	}
	if rec.Status != store.ScanOK {
		return nil, rec, facts, nil
	}
	if raw != nil {
		if err := json.Unmarshal(raw, &facts); err != nil {
			return nil, rec, facts, err
		}
	}
	findings := make([]checks.Finding, 0, len(fs))
	for _, f := range fs {
		findings = append(findings, checks.Finding{
			CheckID: f.CheckID, Technique: f.Technique, Severity: checks.Severity(f.Severity), Title: f.Title,
			Detail: f.Detail, Evidence: f.Evidence, Key: f.Key, BaselineStatus: f.BaselineStatus,
		})
	}
	res := NewResult(facts, nil, findings)
	res.Errors = rec.Errors
	if res.Errors == nil {
		res.Errors = []string{}
	}
	var sum summary
	_ = json.Unmarshal(rec.Summary, &sum)
	_ = json.Unmarshal(rec.Counts, &res.Counts)
	res.Target, res.User, res.Addr, res.NewHostKey = rec.Target, sum.User, sum.Addr, sum.NewHostKey
	res.StartedAt, res.DurationMS = rec.StartedAt, rec.DurationMS
	if res.Hostname == "" {
		res.Hostname = rec.Hostname
	}
	res.ScanID, res.Mode, res.ItemsAdded, res.AutoAccepted = rec.ID, rec.Mode, sum.ItemsAdded, sum.AutoAccepted
	res.Removed = sum.Removed
	if res.Removed == nil {
		res.Removed = []baseline.Item{}
	}
	res.FactsPruned = raw == nil
	if c, err := st.BaselineCounts(ctx, rec.HostID); err == nil {
		res.Baseline = c
	}
	return res, rec, facts, nil
}

// AcceptLatest accepts every item of the host's latest successful scan and
// every pending item, except items held as suspicious and high or critical
// detections, which need a decision of their own. It returns how many items
// changed.
func AcceptLatest(ctx context.Context, st *store.Store, target string) (int, error) {
	host, err := st.HostByTarget(ctx, target)
	if err != nil {
		return 0, fmt.Errorf("no scans of %q yet: run `driftkey scan %s` first", target, target)
	}
	id, err := st.LatestScanID(ctx, host.ID)
	if err != nil {
		return 0, fmt.Errorf("no successful scan of %q yet", target)
	}
	_, fs, raw, err := st.GetScan(ctx, id)
	if err != nil {
		return 0, err
	}
	if raw == nil {
		return 0, errors.New("the latest scan's details were removed by store.retention; scan again first")
	}
	var facts collect.Facts
	if err := json.Unmarshal(raw, &facts); err != nil {
		return 0, err
	}
	var pf []checks.Finding
	for _, f := range fs {
		if f.ItemKind == baseline.KindFinding {
			pf = append(pf, checks.Finding{CheckID: f.CheckID, Severity: checks.Severity(f.Severity), Title: f.Title, Key: f.Key})
		}
	}
	var ops []store.ItemOp
	for _, it := range baseline.Derive(facts, pf) {
		ops = append(ops, store.ItemOp{Op: store.OpInsert, Kind: it.Kind, Key: it.Key, Label: it.Label, Data: mustJSON(it.Data)})
	}
	return st.AcceptAll(ctx, host.ID, ops)
}
