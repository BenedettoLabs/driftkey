package export

// The HTML report of a case, on its own or inside the zip.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/report"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// HTMLFilename is the suggested name of the HTML report.
func (c Case) HTMLFilename(full bool) string {
	return "report-" + strings.TrimSuffix(strings.TrimPrefix(c.Filename(full), "case-"), ".zip") + ".html"
}

// HTML writes the case as one self-contained page. Secrets are masked as in
// the zip.
func HTML(ctx context.Context, st *store.Store, c Case, o Options) ([]byte, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	o.Now = o.Now.UTC().Truncate(time.Second)
	p := &pack{ctx: ctx, st: st, o: o, host: c.Host}
	switch {
	case c.Open != nil:
		in, err := scan.CaseInput(ctx, st, *c.Open, o.Version, !o.Full, o.Now, c.Host != "")
		if err != nil {
			return nil, err
		}
		return p.html(in)
	case c.Closed != nil:
		var rec scan.ClosedRecord
		if err := json.Unmarshal(c.Closed.Data, &rec); err != nil {
			return nil, errors.New("the closed record could not be read")
		}
		return p.closedHTML(*c.Closed, rec)
	}
	return nil, errors.New("no case to report")
}

func (p *pack) closedHTML(c store.Case, rec scan.ClosedRecord) ([]byte, error) {
	return report.ClosedHTML(report.ClosedInput{
		Title: rec.Title, Severity: rec.Severity, Status: c.Status, Note: c.Note, By: c.By, Hosts: rec.Hosts, Events: rec.Events,
		Closed: c.At, Generated: p.o.Now, Report: rec.Report, Version: p.o.Version, Redact: !p.o.Full,
	})
}

// html writes the page of an open case from its report's input.
func (p *pack) html(in report.IncidentInput) ([]byte, error) {
	inc := in.Incident
	x := report.HTMLInput{IncidentInput: in}

	// The guides quote evidence in commands, so it is masked before they
	// are written.
	masked := inc
	if !p.o.Full {
		masked.Events = slices.Clone(inc.Events)
		for i, e := range masked.Events {
			ev := maps.Clone(e.Evidence)
			for k, v := range ev {
				ev[k] = ai.Redact(v)
			}
			masked.Events[i].Evidence = ev
		}
	}
	plan, err := scan.ResponsePlan(p.ctx, p.st, masked)
	if err != nil {
		return nil, err
	}
	// The process numbers of each thing: guides that differ only in them
	// are shown once.
	numbers := map[string][]string{}
	for _, e := range inc.Events {
		for _, k := range []string{"pid", "ppid", "tracer_pid"} {
			if v := e.Evidence[k]; v != "" {
				id := scan.StepID(e)
				numbers[id] = append(numbers[id], v)
			}
		}
	}
	for _, a := range plan {
		x.Todo = append(x.Todo, report.Todo{Target: a.Target, Title: a.Title, Done: a.Done, Gone: a.Gone, Guide: a.Guide, Numbers: numbers[a.Step]})
	}

	latest, err := p.latest(inc)
	if err != nil {
		return nil, err
	}
	rows, hidden := Indicators(inc, latest, !p.o.Full)
	for _, r := range rows {
		x.Indicators = append(x.Indicators, report.Indicator{Type: r.Type, Value: r.Value, Host: r.Host, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen})
	}

	if x.NotChecked, err = p.notChecked(in); err != nil {
		return nil, err
	}
	if hidden > 0 {
		x.NotChecked = append(x.NotChecked, fmt.Sprintf("The list of indicators leaves out %d values that hold a secret.", hidden))
	}
	return report.HTML(x)
}

// notChecked says what the scans behind a case could not see.
func (p *pack) notChecked(in report.IncidentInput) ([]string, error) {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	for _, target := range in.Incident.Hosts {
		h, err := p.st.HostByTarget(p.ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			add("%s: the host is no longer in Driftkey, so what its scans missed is not known.", target)
			continue
		}
		if err != nil {
			return nil, err
		}
		scans, err := p.st.HostScans(p.ctx, h.ID, 20)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(scans, func(s store.ScanRecord) bool { return s.Status != store.ScanError })
		if len(scans) > 0 && i != 0 {
			add("%s: the latest attempt to scan it (%s) failed: %s", target, scans[0].StartedAt.UTC().Format("2006-01-02 15:04 UTC"), scans[0].Error)
		}
		if i < 0 {
			add("%s: no recent scan of it succeeded.", target)
			continue
		}
		var sum struct {
			Root bool `json:"root"`
		}
		if json.Unmarshal(scans[i].Summary, &sum) != nil || !sum.Root {
			add("%s: the latest scan had no root access, so it missed most of what other accounts run and many files.", target)
		}
		for _, e := range scans[i].Errors {
			add("%s: in the latest scan this step failed or was skipped: %s", target, e)
		}
	}
	for _, h := range in.Logins {
		if h.Note != "" && h.LogFrom.IsZero() {
			add("%s: SSH logins are not known: %s.", h.Target, h.Note)
		}
	}
	scope := scan.IncidentScope(in.Incident.ID)
	if p.host != "" {
		scope = scan.HostScope(p.host)
	}
	inv, err := scan.LoadInvestigation(p.ctx, p.st, "", scope)
	if err != nil {
		return nil, err
	}
	waiting, failed := 0, 0
	if inv != nil {
		for _, r := range inv.Rounds {
			if len(r.Results) == 0 {
				waiting += len(r.Proposed)
			}
			for _, x := range r.Results {
				if x.Error != "" {
					failed++
				}
			}
		}
	}
	if waiting > 0 {
		add("%d follow-up checks were proposed and have not been run.", waiting)
	}
	if failed > 0 {
		add("%d follow-up checks could not be run properly; their errors are under “Follow-up checks”.", failed)
	}
	if len(in.Rounds) == 0 {
		add("No follow-up checks have been run for this case.")
	}
	if in.Incident.Omitted > 0 {
		add("%d events are past the display limit and are not described here.", in.Incident.Omitted)
	}
	return out, nil
}
