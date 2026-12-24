package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// maxReviewGroups bounds one fleet review reply. The rest are counted, and
// come up once the first ones are decided.
const maxReviewGroups = 500

// reviewGroup is one item waiting for review, exactly the same on every
// host it lists, so one decision can cover them all.
type reviewGroup struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Key      string            `json:"key"`
	Label    string            `json:"label"`
	Data     map[string]string `json:"data"`
	Question string            `json:"question"`
	// Held is true when a deep scan held the item as suspicious on any host.
	Held    bool     `json:"held"`
	Targets []string `json:"targets"`
}

// reviewGroupID names an item by everything the user would judge it on, so
// a key that differs on one host is a group of its own and stands out.
func reviewGroupID(it store.Item) string {
	var data map[string]string
	_ = json.Unmarshal(it.Data, &data)
	// encoding/json writes map keys in order, so this is stable.
	b, _ := json.Marshal([]any{it.Kind, it.Key, data})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// fleetReview gathers the review items of every scanned host. It returns
// the groups, and the per-host items that belong to each, by group ID.
func (s *Server) fleetReview(ctx context.Context) ([]*reviewGroup, map[string]map[int64][]store.Item, int, error) {
	hosts, err := s.opts.Store.Hosts(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	groups := map[string]*reviewGroup{}
	members := map[string]map[int64][]store.Item{}
	waiting := 0
	for _, h := range hosts {
		if h.LastScanID == 0 || h.NeedsReview == 0 {
			continue
		}
		items, err := s.opts.Store.ReviewItems(ctx, h.ID)
		if err != nil {
			return nil, nil, 0, err
		}
		if len(items) > 0 {
			waiting++
		}
		for _, it := range items {
			id := reviewGroupID(it)
			g := groups[id]
			if g == nil {
				bi := baseline.Item{Kind: it.Kind, Key: it.Key, Label: it.Label}
				_ = json.Unmarshal(it.Data, &bi.Data)
				g = &reviewGroup{ID: id, Kind: it.Kind, Key: it.Key, Label: it.Label, Data: bi.Data, Question: baseline.Question(bi)}
				groups[id] = g
				members[id] = map[int64][]store.Item{}
			}
			if len(members[id][h.ID]) == 0 {
				g.Targets = append(g.Targets, h.Target)
			}
			members[id][h.ID] = append(members[id][h.ID], it)
			if it.Status == store.StatusSuspicious {
				g.Held = true
			}
		}
	}
	out := make([]*reviewGroup, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.Targets)
		out = append(out, g)
	}
	// Held items first, then what is on the most hosts, since one decision
	// there clears the most.
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Held != b.Held {
			return a.Held
		}
		if len(a.Targets) != len(b.Targets) {
			return len(a.Targets) > len(b.Targets)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Label < b.Label
	})
	return out, members, waiting, nil
}

// handleFleetReview lists what waits for review across all hosts, with
// identical items grouped.
func (s *Server) handleFleetReview(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	groups, members, waiting, err := s.fleetReview(r.Context())
	if err != nil {
		return storeError(err)
	}
	claims, err := scan.FleetClaims(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	// Drop what Incidents and Alerts handle; it is decided there.
	hosts, err := s.opts.Store.Hosts(r.Context())
	if err != nil {
		return storeError(err)
	}
	names := map[int64]string{}
	for _, h := range hosts {
		names[h.ID] = h.Target
	}
	elsewhere := 0
	hostsLeft := map[string]bool{}
	came := fleetInstalls(groups, members, names, claims)
	installed := 0
	for _, i := range came.list {
		installed += i.Changes
		hostsLeft[i.Target] = true
	}
	kept := groups[:0]
	for _, g := range groups {
		var targets []string
		for _, t := range g.Targets {
			if claims.Taken(t, g.Kind, g.Key) {
				elsewhere++
				continue
			}
			if came.in[[2]string{t, g.ID}] {
				continue
			}
			targets = append(targets, t)
			hostsLeft[t] = true
		}
		if g.Targets = targets; len(targets) > 0 {
			kept = append(kept, g)
		}
	}
	groups, waiting = kept, len(hostsLeft)
	items := installed
	for _, g := range groups {
		items += len(g.Targets)
	}
	total := len(groups)
	if len(groups) > maxReviewGroups {
		groups = groups[:maxReviewGroups]
	}
	return http.StatusOK, map[string]any{"groups": groups, "total_groups": total, "items": items, "hosts": waiting, "elsewhere": elsewhere, "installs": came.list}
}

// handleFleetDecision decides one review group on the named hosts:
// {group, status, targets}. A host is decided only if it still has that
// exact item waiting; the others come back as skipped.
func (s *Server) handleFleetDecision(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Group   string   `json:"group"`
		Status  string   `json:"status"`
		Targets []string `json:"targets"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	switch {
	case req.Group == "":
		return http.StatusBadRequest, apiError("missing group")
	case req.Status != store.StatusAccepted && req.Status != store.StatusSuspicious:
		return http.StatusBadRequest, apiError("status must be accepted or suspicious")
	case len(req.Targets) == 0 || len(req.Targets) > maxDecisionCount:
		return http.StatusBadRequest, apiError(fmt.Sprintf("send between 1 and %d targets", maxDecisionCount))
	}
	_, members, _, err := s.fleetReview(r.Context())
	if err != nil {
		return storeError(err)
	}
	byHost := members[req.Group]
	claims, err := scan.FleetClaims(r.Context(), s.opts.Store)
	if err != nil {
		return storeError(err)
	}
	updated, skipped := []string{}, []string{}
	seen := map[string]bool{}
	for _, target := range req.Targets {
		if seen[target] {
			continue
		}
		seen[target] = true
		h, err := s.opts.Store.HostByTarget(r.Context(), target)
		items := byHost[h.ID]
		if err != nil || len(items) == 0 || claims.Taken(target, items[0].Kind, items[0].Key) {
			skipped = append(skipped, target)
			continue
		}
		ds := make([]store.Decision, 0, len(items))
		for _, it := range items {
			ds = append(ds, store.Decision{Kind: it.Kind, Key: it.Key, Status: req.Status, Seen: it.Fingerprint()})
		}
		if err := s.opts.Store.Decide(r.Context(), h.ID, ds); err != nil {
			skipped = append(skipped, target)
			continue
		}
		updated = append(updated, target)
	}
	sort.Strings(updated)
	sort.Strings(skipped)
	return http.StatusOK, map[string]any{"updated": updated, "skipped": skipped}
}

// hostInstall is what one installation left to review on one host.
type hostInstall struct {
	Target string `json:"target"`
	baseline.InstallGroup
}

type installs struct {
	list []hostInstall
	in   map[[2]string]bool // by host and review group
}

// fleetInstalls finds the items that came with installed software. They are
// decided together on their host's page.
func fleetInstalls(groups []*reviewGroup, members map[string]map[int64][]store.Item, names map[int64]string, claims scan.Claims) installs {
	type row struct {
		group string
		from  *baseline.Install
	}
	rows := map[string][]row{}
	for _, g := range groups {
		for id, items := range members[g.ID] {
			target := names[id]
			for _, it := range items {
				if from := baseline.ParseInstall(it.Install); from != nil && it.Status == store.StatusPending && !claims.Taken(target, it.Kind, it.Key) {
					rows[target] = append(rows[target], row{g.ID, from})
				}
			}
		}
	}
	out := installs{list: []hostInstall{}, in: map[[2]string]bool{}}
	for target, rs := range rows {
		for _, g := range baseline.InstallGroups(len(rs), func(i int) (string, string) { return rs[i].from.Group, rs[i].from.Package }) {
			out.list = append(out.list, hostInstall{Target: target, InstallGroup: g})
			for _, i := range g.Members {
				out.in[[2]string{target, rs[i].group}] = true
			}
		}
	}
	sort.Slice(out.list, func(i, j int) bool {
		a, b := out.list[i], out.list[j]
		return a.Target < b.Target || a.Target == b.Target && a.Group < b.Group
	})
	return out
}
