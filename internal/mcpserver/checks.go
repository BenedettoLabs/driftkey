package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Follow-up checks: an assistant may only propose them. They wait in the
// dashboard, like the built-in AI's proposals, until a person approves
// them there; this server never runs anything on a host.

type caseInput struct {
	askFields
	Incident string `json:"incident,omitempty" jsonschema:"an incident's ID (at least its first 4 characters); give this or host"`
	Host     string `json:"host,omitempty" jsonschema:"a host's name as Driftkey lists it, for that host's own alerts; give this or incident"`
}

type checkProposal struct {
	Check string `json:"check" jsonschema:"the check's id from available_checks"`
	Host  string `json:"host,omitempty" jsonschema:"the host to run it on; defaults to the case's host"`
	Arg   string `json:"arg,omitempty" jsonschema:"the check's argument, one of the values available_checks lists for that host"`
	Why   string `json:"why" jsonschema:"one sentence for the person: what this check would show"`
}

type proposeInput struct {
	caseInput
	Checks []checkProposal `json:"checks" jsonschema:"the checks to propose, most useful first"`
}

// resolve turns a case into the arguments scan expects.
func (h *handlers) resolve(ctx context.Context, in caseInput) (incidentID, host string, err error) {
	in.Incident, in.Host = strings.TrimSpace(in.Incident), strings.TrimSpace(in.Host)
	if (in.Incident == "") == (in.Host == "") {
		return "", "", errors.New("name an incident or a host, not both")
	}
	if in.Host != "" {
		return "", in.Host, nil
	}
	inc, err := h.findIncident(ctx, in.Incident)
	return inc.ID, "", err
}

func (h *handlers) availableChecks(ctx context.Context, in caseInput) (outcome, error) {
	id, host, err := h.resolve(ctx, in)
	if err != nil {
		return outcome{}, err
	}
	inv, err := scan.CheckOptions(ctx, h.o.Store, id, host)
	if err != nil {
		return outcome{}, err
	}
	data := map[string]any{
		"case":              inv.Title,
		"hosts":             inv.Incident.Hosts,
		"checks":            transport.FollowUps,
		"arguments_by_host": inv.Allowed,
		"note": "A check that takes an argument accepts only the values listed for that host (they come from what Driftkey saw in this case). " +
			"Propose checks with propose_checks; a person approves them in the dashboard before anything runs.",
	}
	return outcome{data: data, summary: fmt.Sprintf("Looked at the checks available for %s", inv.Title)}, nil
}

func (h *handlers) proposeChecks(ctx context.Context, in proposeInput) (outcome, error) {
	id, host, err := h.resolve(ctx, in.caseInput)
	if err != nil {
		return outcome{}, err
	}
	if len(in.Checks) == 0 {
		return outcome{}, errors.New("propose at least one check; available_checks lists them")
	}
	if len(in.Checks) > 2*scan.MaxChecksAtOnce {
		return outcome{}, fmt.Errorf("propose at most %d checks", scan.MaxChecksAtOnce)
	}
	props := make([]agent.CheckProposal, 0, len(in.Checks))
	for _, c := range in.Checks {
		if c.Host == "" {
			c.Host = host
		}
		props = append(props, agent.CheckProposal{Check: strings.TrimSpace(c.Check), Host: strings.TrimSpace(c.Host), Arg: c.Arg, Why: clip(strings.TrimSpace(c.Why), 300)})
	}
	by := "AI assistant"
	if c := clientFrom(ctx); c != "" {
		by = "AI assistant (" + clip(c, 60) + ")"
	}
	inv, added, rej, err := scan.ProposeForAssistant(ctx, h.o.Store, id, host, props, by)
	if err != nil {
		if len(rej) > 0 {
			var why []string
			for _, r := range rej {
				why = append(why, fmt.Sprintf("%s %s on %s: %s", r.Check, r.Arg, r.Host, r.Reason))
			}
			return outcome{}, fmt.Errorf("%v (%s); available_checks lists what can be proposed", err, strings.Join(why, "; "))
		}
		return outcome{}, err
	}
	where := "the incident's page"
	if host != "" {
		where = "the host page for " + host
	}
	n := len(added)
	data := map[string]any{
		"waiting_for_approval": len(inv.Rounds[len(inv.Rounds)-1].Proposed),
		"added":                added,
		"rejected":             rej,
		"where":                "Driftkey dashboard, " + where,
		"note":                 "Nothing has run. Tell the person the checks are waiting for their approval in the dashboard; the results will appear there.",
	}
	return outcome{
		data:    data,
		summary: fmt.Sprintf("Proposed %s for %s, waiting for approval", plural(n, "check"), inv.Title),
		review:  inv.Scope,
	}, nil
}

type clientKey struct{}

func clientFrom(ctx context.Context) string {
	s, _ := ctx.Value(clientKey{}).(string)
	return s
}

// buildWatch reports whether the program file changed since the server
// started: the person updated Driftkey, but their assistant's app still
// runs the old build until it is restarted.
func buildWatch() func() bool {
	exe, err := os.Executable()
	if err != nil {
		return func() bool { return false }
	}
	start, err := os.Stat(exe)
	if err != nil {
		return func() bool { return false }
	}
	var last time.Time
	var changed bool
	return func() bool {
		if changed || time.Since(last) < 5*time.Second {
			return changed
		}
		last = time.Now()
		fi, err := os.Stat(exe)
		changed = err == nil && (!fi.ModTime().Equal(start.ModTime()) || fi.Size() != start.Size())
		return changed
	}
}

const outdatedNote = "Note for the person: Driftkey was updated after this app started it, so the app is still running the older version. Quit the app completely and reopen it to load the new one."
