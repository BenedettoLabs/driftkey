package scan

// An open incident keeps what is in it until a person closes it. Without
// this, cleaning a host up and scanning again would drop events, change the
// incident's ID and leave its story and checks behind.

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// saving orders scans that run at once: each remembers what the incidents
// hold before it changes what a host has.
var saving sync.Mutex

// remember keeps the signals of every current incident. The read and the
// write happen under the database's write lock, so an incident closed at
// the same moment, by this process or another, is not written back.
func remember(ctx context.Context, st *store.Store) error {
	return st.ReplaceRemembered(ctx, toRemember)
}

// toRemember lists the signals of every current incident. It only reads.
func toRemember(ctx context.Context, st *store.Store) ([]store.Remembered, error) {
	incs, _, err := Incidents(ctx, st)
	if err != nil {
		return nil, err
	}
	var keep []store.Remembered
	add := func(sig incident.Signal) error {
		sig.Gone = false
		data, err := json.Marshal(sig)
		keep = append(keep, store.Remembered{Target: sig.Target, Source: sig.Source, Kind: sig.Kind, Key: sig.Key, Signal: data})
		return err
	}
	all, _, err := Signals(ctx, st)
	if err != nil {
		return nil, err
	}
	// An event stands for its detection and its item; keep both.
	type place struct {
		id    string
		order int
	}
	inIncident := map[string]place{}
	for _, inc := range incs {
		for i, e := range inc.Members() {
			inIncident[e.Thing()] = place{inc.ID, i + 1}
		}
	}
	for _, sig := range all {
		if p, ok := inIncident[sig.Thing()]; ok {
			sig.Case, sig.Order = p.id, p.order
			if err := add(sig); err != nil {
				return nil, err
			}
		}
	}
	return keep, nil
}

// recall adds the remembered signals no scan reports now, and marks what is
// no longer on its host.
func recall(ctx context.Context, st *store.Store, live []incident.Signal, hosts []store.HostSummary) ([]incident.Signal, error) {
	kept, err := st.Remembered(ctx)
	if err != nil {
		return nil, err
	}
	have := map[[4]string]int{}
	for i, s := range live {
		have[[4]string{s.Target, s.Source, s.Kind, s.Key}] = i
	}
	byTarget := map[string]store.HostSummary{}
	for _, h := range hosts {
		byTarget[h.Target] = h
	}
	accepted := map[string]map[[2]string]bool{}
	remembered := map[int]bool{}
	for _, r := range kept {
		var sig incident.Signal
		if json.Unmarshal(r.Signal, &sig) != nil {
			continue
		}
		if i, ok := have[[4]string{r.Target, r.Source, r.Kind, r.Key}]; ok {
			live[i].Case, live[i].Order = sig.Case, sig.Order
			continue
		}
		ok, done := accepted[r.Target]
		if !done {
			items, err := st.Baseline(ctx, byTarget[r.Target].ID, store.StatusAccepted, "")
			if err != nil {
				return nil, err
			}
			ok = map[[2]string]bool{}
			for _, it := range items {
				ok[[2]string{it.Kind, it.Key}] = true
			}
			accepted[r.Target] = ok
		}
		// What a person has since accepted is normal, not part of anything.
		if ok[[2]string{sig.ItemKind, sig.ItemKey}] {
			continue
		}
		remembered[len(live)] = true
		live = append(live, sig)
	}
	// An item is gone when the latest scan of its host did not see it.
	seen := map[string]map[string]bool{}
	for i := range live {
		s := &live[i]
		if checks.Past(s.Kind) || s.Source == "finding" && !remembered[i] {
			continue
		}
		if s.ItemKind == "" {
			s.Gone = remembered[i]
			continue
		}
		ids, done := seen[s.Target]
		if !done {
			ids = SeenInLatest(ctx, st, byTarget[s.Target].ID)
			seen[s.Target] = ids
		}
		s.Gone = ids != nil && !ids[s.ItemKind+"\x00"+s.ItemKey]
	}
	return live, nil
}
