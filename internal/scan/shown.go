package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Shown is how the items of an incident were when a person was shown it. A
// decision that accepts them sends it back, so that it cannot cover anything
// a scan changed or added in the meantime.
type Shown struct {
	// Items holds the fingerprint of the item of each listed event, by StepID.
	Items map[string]string `json:"items"`
	// Rest stands for the events past the display limit, empty without any.
	Rest string `json:"rest,omitempty"`
}

// ErrNotShown means an event joined an incident after it was shown.
type ErrNotShown struct{ Title, Target string }

func (e ErrNotShown) Error() string {
	if e.Title == "" {
		return "some of the later events that are left out of this view changed in a scan after it was shown"
	}
	return fmt.Sprintf("%q on %s joined this incident after it was shown, so it needs a look first", e.Title, e.Target)
}

// ItemPrints returns the fingerprints of all undecided and suspicious items,
// by incident.Signal.Thing. Read it before the incidents: then a scan saved in
// between makes a decision fail instead of slipping through.
func ItemPrints(ctx context.Context, st *store.Store) (map[string]string, error) {
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, h := range hosts {
		for _, status := range []string{store.StatusPending, store.StatusSuspicious} {
			items, err := st.Baseline(ctx, h.ID, status, "")
			if err != nil {
				return nil, err
			}
			for _, it := range items {
				out[incident.Signal{Target: h.Target, ItemKind: it.Kind, ItemKey: it.Key}.Thing()] = it.Fingerprint()
			}
		}
	}
	return out, nil
}

// itemPrint is the fingerprint of an event's item. An item that is gone or
// already accepted must still be so when the decision is saved.
func itemPrint(e incident.Event, prints map[string]string) string {
	if p := prints[e.Thing()]; p != "" {
		return p
	}
	return store.SeenSettled
}

// ShownOf describes an incident as it is shown, from ItemPrints.
func ShownOf(inc incident.Incident, prints map[string]string) Shown {
	s := Shown{Items: map[string]string{}}
	for _, e := range inc.Events {
		s.Items[StepID(e)] = itemPrint(e, prints)
	}
	s.Rest = restPrint(s.unlisted(inc), prints)
	return s
}

// unlisted returns the members of an incident that s has no item of.
func (s Shown) unlisted(inc incident.Incident) []incident.Event {
	var out []incident.Event
	for _, e := range inc.Members() {
		if _, ok := s.Items[StepID(e)]; !ok {
			out = append(out, e)
		}
	}
	return out
}

func restPrint(events []incident.Event, prints map[string]string) string {
	if len(events) == 0 {
		return ""
	}
	lines := make([]string, len(events))
	for i, e := range events {
		lines[i] = StepID(e) + " " + itemPrint(e, prints)
	}
	sort.Strings(lines)
	b, _ := json.Marshal(lines)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// covers returns the fingerprint every member of the incident must still
// have, by StepID, or ErrNotShown if the person was not shown all of it.
func (s Shown) covers(inc incident.Incident, prints map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(s.Items))
	for k, v := range s.Items {
		out[k] = v
	}
	rest := s.unlisted(inc)
	if len(rest) > 0 && restPrint(rest, prints) != s.Rest {
		if s.Rest == "" {
			return nil, ErrNotShown{Title: rest[0].Title, Target: rest[0].Target}
		}
		return nil, ErrNotShown{}
	}
	for _, e := range rest {
		out[StepID(e)] = itemPrint(e, prints)
	}
	return out, nil
}
