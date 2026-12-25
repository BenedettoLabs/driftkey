package scan

// Closing an incident. Only a person does it. A false alarm accepts its
// items into the baseline. Resolved means the threat is gone: the latest
// scan of each host must no longer see any of it. Either way the report is
// kept, and if something comes back it is new again and raises a new
// incident.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// ErrStillThere means an incident cannot be resolved yet.
var ErrStillThere = errors.New("Not resolved yet")

// ClosedRecord is what is kept of a closed incident.
type ClosedRecord struct {
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Hosts    []string `json:"hosts"`
	Events   int      `json:"events"`
	Report   string   `json:"report"`
}

// Normal accepts things of an incident into the baselines of their hosts, all
// of them or none. seen is the fingerprint each item was shown with, by StepID;
// if one has changed since, the error is a store.ErrItemChanged.
func Normal(ctx context.Context, st *store.Store, events []incident.Event, seen map[string]string) error {
	var accept []store.ItemRef
	var drop []store.SignalRef
	for _, e := range events {
		if e.ItemKind == "" || e.ItemKey == "" {
			return errors.New("this event cannot be marked normal")
		}
		h, err := st.HostByTarget(ctx, e.Target)
		if err != nil {
			return err
		}
		accept = append(accept, store.ItemRef{HostID: h.ID, Kind: e.ItemKind, Key: e.ItemKey, Seen: seen[StepID(e)]})
		drop = append(drop, signalRefs(e)...)
	}
	return st.AcceptSignals(ctx, accept, drop)
}

func signalRefs(e incident.Event) []store.SignalRef {
	return []store.SignalRef{{Target: e.Target, Source: e.Source, Kind: e.Kind, Key: e.Key},
		{Target: e.Target, Source: "change", Kind: e.ItemKind, Key: e.ItemKey}}
}

// CloseIncident records a person's decision that an incident is over.
// Status is store.CaseResolved or store.CaseFalseAlarm. Every member of the
// incident is covered, those past the display limit too. Either all of it
// is saved or nothing is.
func CloseIncident(ctx context.Context, st *store.Store, inc incident.Incident, status, note, version string, redact bool) error {
	return closeIncident(ctx, st, inc, nil, status, note, version, redact)
}

// CloseFalseAlarm closes an incident a person was shown as a false alarm. If
// any of it has changed since, or joined it, nothing is saved and the error is
// a store.ErrItemChanged or ErrNotShown. prints is from ItemPrints, read
// before the incident.
func CloseFalseAlarm(ctx context.Context, st *store.Store, inc incident.Incident, shown Shown, prints map[string]string, note, version string, redact bool) error {
	seen, err := shown.covers(inc, prints)
	if err != nil {
		return err
	}
	return closeIncident(ctx, st, inc, seen, store.CaseFalseAlarm, note, version, redact)
}

func closeIncident(ctx context.Context, st *store.Store, inc incident.Incident, seen map[string]string, status, note, version string, redact bool) error {
	if status != store.CaseResolved && status != store.CaseFalseAlarm {
		return errors.New("an incident is closed as resolved or as a false alarm")
	}
	if err := store.CheckNote(note); err != nil {
		return err
	}
	// No scan of this process saves while the incident is checked and closed.
	saving.Lock()
	defer saving.Unlock()

	c := store.Closing{IncidentID: inc.ID, Status: status, Note: note, Scans: map[int64]int64{}}
	members := inc.Members()
	hosts := map[string]int64{}
	for _, e := range members {
		if _, ok := hosts[e.Target]; ok {
			continue
		}
		h, err := st.HostByTarget(ctx, e.Target)
		if err != nil {
			return err
		}
		hosts[e.Target] = h.ID
		if status == store.CaseResolved {
			// Noted before looking, so a scan saved by another process
			// after this stops the close.
			id, err := st.LatestScanID(ctx, h.ID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			c.Scans[h.ID] = id
		}
	}
	if status == store.CaseResolved {
		if err := gone(ctx, st, inc); err != nil {
			return err
		}
	}
	md, err := incidentReport(ctx, st, inc, version, redact, status, note, time.Now())
	if err != nil {
		return err
	}
	c.Data, err = json.Marshal(ClosedRecord{Title: inc.Title, Severity: inc.Severity, Hosts: inc.Hosts,
		Events: len(members), Report: md})
	if err != nil {
		return err
	}
	for _, e := range members {
		c.Steps = append(c.Steps, StepID(e))
		c.Forget = append(c.Forget, signalRefs(e)...)
		if e.ItemKind == "" || e.ItemKey == "" {
			continue
		}
		it := store.ItemRef{HostID: hosts[e.Target], Kind: e.ItemKind, Key: e.ItemKey, Seen: seen[StepID(e)]}
		// What is over but still in the log must not come back as new.
		if status == store.CaseFalseAlarm || checks.Past(e.Kind) {
			c.Accept = append(c.Accept, it)
		} else {
			c.Drop = append(c.Drop, it)
		}
	}
	err = st.CloseCase(ctx, c)
	if errors.Is(err, store.ErrNewScan) {
		return fmt.Errorf("%w: a new scan finished just now; reload and try again", ErrStillThere)
	}
	return err
}

// gone checks that no host's latest scan still sees any of an incident.
func gone(ctx context.Context, st *store.Store, inc incident.Incident) error {
	seen := map[string]map[string]bool{}
	var left []string
	for _, e := range inc.Members() {
		ids, ok := seen[e.Target]
		if !ok {
			h, err := st.HostByTarget(ctx, e.Target)
			if err != nil {
				return err
			}
			ids = SeenInLatest(ctx, st, h.ID)
			if ids == nil {
				return fmt.Errorf("%w: Driftkey cannot tell what is on %s now. Its latest scan could not read everything, or had less access than before; fix that, scan again, then resolve", ErrStillThere, e.Target)
			}
			seen[e.Target] = ids
		}
		if checks.Past(e.Kind) {
			continue // it happened; the log goes on saying so
		}
		if e.ItemKind != "" && ids[e.ItemKind+"\x00"+e.ItemKey] {
			left = append(left, e.Title+" on "+e.Target)
		}
	}
	if len(left) == 0 {
		return nil
	}
	more := ""
	if len(left) > 3 {
		more = fmt.Sprintf(" and %d more", len(left)-3)
		left = left[:3]
	}
	return fmt.Errorf("%w: the latest scan still sees %s%s. Remove it and scan again, or mark it normal if it belongs there",
		ErrStillThere, strings.Join(left, "; "), more)
}

// Closed is a closed incident.
type Closed struct {
	ID     int64     `json:"id"`
	Status string    `json:"status"`
	Note   string    `json:"note"`
	At     time.Time `json:"at"`
	By     string    `json:"by,omitempty"` // who closed it
	ClosedRecord
}

// ClosedIncidents returns closed incidents, newest first.
func ClosedIncidents(ctx context.Context, st *store.Store) ([]Closed, error) {
	cases, err := st.ClosedCases(ctx)
	if err != nil {
		return nil, err
	}
	out := []Closed{}
	for _, c := range cases {
		x := Closed{ID: c.ID, Status: c.Status, Note: c.Note, At: c.At, By: c.By}
		if err := json.Unmarshal(c.Data, &x.ClosedRecord); err != nil {
			continue
		}
		out = append(out, x)
	}
	return out, nil
}
