package scan

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// changeNoun names an item kind in an event title.
var changeNoun = map[string]string{
	baseline.KindListener: "listening port", baseline.KindUser: "account", baseline.KindCron: "scheduled job",
	baseline.KindUnit: "service", baseline.KindSSHKey: "SSH key", baseline.KindProcessExe: "program",
	baseline.KindFile: "watched file", baseline.KindModule: "kernel module", baseline.KindSUID: "root-power program",
}

// Signals gathers every alert and every unreviewed or suspicious change on
// every host, for linking into incidents, and counts the scanned hosts.
func Signals(ctx context.Context, st *store.Store) ([]incident.Signal, int, error) {
	alerts, err := st.Alerts(ctx)
	if err != nil {
		return nil, 0, err
	}
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return nil, 0, err
	}
	// Each host's scan times, and its first scan: what that one found was
	// there before Driftkey looked.
	times := map[string]map[int64]time.Time{}
	first := map[string]time.Time{}
	for _, h := range hosts {
		if h.LastScanID == 0 {
			continue
		}
		ts, err := st.ScanTimes(ctx, h.ID)
		if err != nil {
			return nil, 0, err
		}
		times[h.Target] = ts
		for _, t := range ts {
			if f, ok := first[h.Target]; !ok || t.Before(f) {
				first[h.Target] = t
			}
		}
	}
	var out []incident.Signal
	for _, a := range alerts {
		out = append(out, incident.Signal{
			Target: a.Target, Hostname: a.Hostname, Source: "finding", Kind: a.CheckID, Key: a.Key,
			Title: a.Title, Severity: a.Severity, Technique: a.Technique, Seen: a.FirstSeen, Evidence: a.Evidence,
			Baseline: !a.FirstSeen.After(first[a.Target]),
		})
	}
	fleet := 0
	for _, h := range hosts {
		if h.LastScanID == 0 {
			continue
		}
		fleet++
		if len(out) >= incident.MaxSignals {
			continue
		}
		review, err := st.ReviewItems(ctx, h.ID)
		if err != nil {
			return nil, 0, err
		}
		marked, err := st.Baseline(ctx, h.ID, store.StatusSuspicious, "")
		if err != nil {
			return nil, 0, err
		}
		if len(review)+len(marked) == 0 {
			continue
		}
		ts := times[h.Target]
		seen := map[[2]string]bool{}
		for _, it := range append(review, marked...) {
			k := [2]string{it.Kind, it.Key}
			noun, ok := changeNoun[it.Kind]
			if seen[k] || !ok {
				continue
			}
			seen[k] = true
			var data map[string]string
			_ = json.Unmarshal(it.Data, &data)
			held := it.Status == store.StatusSuspicious
			title := "New " + noun + ": " + it.Label
			if held {
				title = "Suspicious " + noun + ": " + it.Label
			}
			out = append(out, incident.Signal{
				Target: h.Target, Hostname: h.Hostname, Source: "change", Kind: it.Kind, Key: it.Key, Title: title,
				Severity: incident.ChangeSeverity(it.Kind, data, held), Seen: ts[it.FirstSeenScan], Evidence: data,
				Baseline: !ts[it.FirstSeenScan].After(first[h.Target]),
			})
		}
	}
	return out, fleet, nil
}

// Incidents links the fleet's signals into incidents. It also returns the
// clues too common in the fleet to link by.
func Incidents(ctx context.Context, st *store.Store) ([]incident.Incident, []incident.Link, error) {
	sigs, fleet, err := Signals(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	incs, common := incident.Build(sigs, fleet)
	return incs, common, nil
}

// TellIncident asks the AI for the story of an incident, and saves it.
func TellIncident(ctx context.Context, st *store.Store, p ai.Provider, inc incident.Incident, redact bool) (*agent.Story, error) {
	roles := map[string]string{}
	for _, t := range inc.Hosts {
		h, err := st.HostByTarget(ctx, t)
		if err != nil {
			continue
		}
		if r := roleFor(ctx, st, h.ID); r != "" {
			roles[t] = r
		}
	}
	story, err := agent.TellIncident(ctx, p, agent.StoryInput{Incident: inc, Roles: roles, Redact: redact})
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(story)
	if err != nil {
		return nil, err
	}
	if err := st.SaveIncidentStory(ctx, inc.ID, data); err != nil {
		return nil, err
	}
	return story, nil
}

// LoadStory returns the saved story of an incident, or nil.
func LoadStory(ctx context.Context, st *store.Store, id string) (*agent.Story, error) {
	data, err := st.IncidentStory(ctx, id)
	if err != nil || data == nil {
		return nil, err
	}
	var s agent.Story
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, errors.New("the saved story could not be read")
	}
	return &s, nil
}
