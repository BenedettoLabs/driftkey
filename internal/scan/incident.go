package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/report"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// changeNoun names an item kind in an event title.
var changeNoun = map[string]string{
	baseline.KindListener: "listening port", baseline.KindUser: "account", baseline.KindCron: "scheduled job",
	baseline.KindUnit: "service", baseline.KindSSHKey: "SSH key", baseline.KindProcessExe: "program",
	baseline.KindFile: "watched file", baseline.KindModule: "kernel module", baseline.KindSUID: "root-power program",
	baseline.KindContainer: "container with power over the host",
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
			ItemKind: a.ItemKind, ItemKey: a.ItemKey,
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
				ItemKind: it.Kind, ItemKey: it.Key,
				Severity: incident.ChangeSeverity(it.Kind, data, held), Seen: ts[it.FirstSeenScan], Evidence: data,
				Baseline: !ts[it.FirstSeenScan].After(first[h.Target]),
			})
		}
	}
	out, err = recall(ctx, st, out, hosts)
	if err != nil {
		return nil, 0, err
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
	logins, err := IncidentLogins(ctx, st, inc)
	if err != nil {
		return nil, err
	}
	gaps, err := GapsOn(ctx, st, inc.Hosts, time.Now())
	if err != nil {
		return nil, err
	}
	story, err := agent.TellIncident(ctx, p, agent.StoryInput{Incident: inc, Roles: hostRoles(ctx, st, inc.Hosts), Logins: logins, NotChecked: gaps, Redact: redact})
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

// hostRoles says what each host is for, where known.
func hostRoles(ctx context.Context, st *store.Store, targets []string) map[string]string {
	roles := map[string]string{}
	if st == nil {
		return roles
	}
	for _, t := range targets {
		h, err := st.HostByTarget(ctx, t)
		if err != nil {
			continue
		}
		if r := roleFor(ctx, st, h.ID); r != "" {
			roles[t] = r
		}
	}
	return roles
}

// IncidentReport writes a draft report of an incident, with its saved AI
// story if there is one.
func IncidentReport(ctx context.Context, st *store.Store, inc incident.Incident, version string, redact bool) (string, error) {
	notes, err := st.CaseNotes(ctx)
	if err != nil {
		return "", err
	}
	return incidentReport(ctx, st, inc, version, redact, store.CaseOpen, notes[inc.ID], time.Now())
}

// CaseInput gathers what a report of an incident, or of one host's case, is
// made from, as of at.
func CaseInput(ctx context.Context, st *store.Store, inc incident.Incident, version string, redact bool, at time.Time, host bool) (report.IncidentInput, error) {
	if host {
		return caseInput(ctx, st, inc, HostScope(inc.Hosts[0]), version, redact, "", "", at, true)
	}
	notes, err := st.CaseNotes(ctx)
	if err != nil {
		return report.IncidentInput{}, err
	}
	return caseInput(ctx, st, inc, IncidentScope(inc.ID), version, redact, store.CaseOpen, notes[inc.ID], at, false)
}

// maxReportOutput is how much of one check's output goes in a report.
const maxReportOutput = 1500

func incidentReport(ctx context.Context, st *store.Store, inc incident.Incident, version string, redact bool, status, note string, at time.Time) (string, error) {
	in, err := caseInput(ctx, st, inc, IncidentScope(inc.ID), version, redact, status, note, at, false)
	if err != nil {
		return "", err
	}
	return report.IncidentMarkdown(in), nil
}

// caseInput gathers the report of an incident or of one host's case; scope
// names the investigations whose checks belong in it.
func caseInput(ctx context.Context, st *store.Store, inc incident.Incident, scope, version string, redact bool, status, note string, at time.Time, host bool) (report.IncidentInput, error) {
	var none report.IncidentInput
	story, err := LoadStory(ctx, st, inc.ID)
	if err != nil {
		return none, err
	}
	in := report.IncidentInput{
		Incident: inc, Story: story, Roles: hostRoles(ctx, st, inc.Hosts),
		Generated: at, Version: version, Redact: redact, Status: status, Note: note, HostCase: host,
	}
	if in.Logins, err = IncidentLogins(ctx, st, inc); err != nil {
		return none, err
	}
	if in.NotChecked, err = GapsOn(ctx, st, inc.Hosts, at); err != nil {
		return none, err
	}
	inv, err := LoadInvestigation(ctx, st, "", scope)
	if err != nil {
		return none, err
	}
	if inv != nil {
		for _, r := range inv.Rounds {
			if len(r.Results) == 0 {
				continue
			}
			round := report.CheckRound{}
			meaning := map[int]string{}
			if a := r.Analysis; a != nil {
				round.Verdict, round.Summary, round.By, round.NextSteps = a.Verdict, a.Summary, a.Model, a.NextSteps
				for _, n := range a.Notes {
					meaning[n.Result] = n.Meaning
				}
			}
			for i, x := range r.Results {
				out := x.Output
				if x.Error != "" {
					out = "error: " + x.Error
				}
				// Masked before it is cut, so a cut cannot leave half a secret.
				if redact {
					out = ai.Redact(out)
				}
				if len(out) > maxReportOutput {
					out = out[:maxReportOutput] + "\n[cut]"
				}
				round.Checks = append(round.Checks, report.Check{Host: x.Host, Title: x.Title, Command: x.Command,
					Output: out, ExitCode: x.ExitCode, RanAt: x.RanAt, Meaning: meaning[i]})
			}
			in.Rounds = append(in.Rounds, round)
		}
	}
	plan, err := ResponsePlan(ctx, st, inc)
	if err != nil {
		return none, err
	}
	for _, a := range plan {
		if a.Done {
			in.Done = append(in.Done, a.Title+" on "+a.Target)
		}
	}
	return in, nil
}

// FindIncident returns the current incident whose ID starts with prefix.
func FindIncident(ctx context.Context, st *store.Store, prefix string) (incident.Incident, error) {
	incs, _, err := Incidents(ctx, st)
	if err != nil {
		return incident.Incident{}, err
	}
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	var match []incident.Incident
	for _, inc := range incs {
		if prefix != "" && strings.HasPrefix(inc.ID, prefix) {
			match = append(match, inc)
		}
	}
	switch len(match) {
	case 0:
		return incident.Incident{}, ErrNoIncident
	case 1:
		return match[0], nil
	}
	return incident.Incident{}, fmt.Errorf("%d incidents have an ID starting with %q; give more of it", len(match), prefix)
}

// ErrNoIncident means no current incident has the ID: it may have changed
// since it was listed.
var ErrNoIncident = errors.New("no current incident has that ID; it may have changed since it was listed")
