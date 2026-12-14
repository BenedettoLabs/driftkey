package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

type incidentsOpts struct {
	json  bool
	story string
}

func newIncidentsCmd(g *globalOpts) *cobra.Command {
	o := &incidentsOpts{}
	cmd := &cobra.Command{
		Use:   "incidents",
		Short: "Link alerts and new changes across hosts into incidents",
		Long: "List alerts and unreviewed changes that share a clue (the same SSH key, file hash,\n" +
			"remote address, program or account) or turned up on the same host at about the same\n" +
			"time. Driftkey links them by itself. With --story <id>, the configured AI tells the\n" +
			"story of one incident: what most likely happened, how it spread, what to check first.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			return runIncidents(cmd.Context(), st, cfg, cmd.OutOrStdout(), *o)
		},
	}
	cmd.Flags().BoolVar(&o.json, "json", false, "print the incidents as JSON")
	cmd.Flags().StringVar(&o.story, "story", "", "ask the AI for the story of the incident with this ID (or the start of it)")
	return cmd
}

func runIncidents(ctx context.Context, st *store.Store, cfg *config.Config, out io.Writer, o incidentsOpts) error {
	incs, common, err := scan.Incidents(ctx, st)
	if err != nil {
		return err
	}
	if o.story != "" {
		var match []incident.Incident
		for _, inc := range incs {
			if strings.HasPrefix(inc.ID, strings.ToLower(o.story)) {
				match = append(match, inc)
			}
		}
		switch len(match) {
		case 0:
			return fmt.Errorf("no incident has an ID starting with %q; run driftkey incidents to list them", o.story)
		case 1:
		default:
			return fmt.Errorf("%d incidents have an ID starting with %q; give more of it", len(match), o.story)
		}
		p, err := newProvider(cfg.AI)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Asking %s for the story of %q. This can take a minute...\n\n", p.Name(), match[0].Title)
		story, err := scan.TellIncident(ctx, st, p, match[0], cfg.AI.Redact)
		if err != nil {
			return err
		}
		if o.json {
			return json.NewEncoder(out).Encode(story)
		}
		printIncident(out, match[0], story)
		return nil
	}
	if o.json {
		if incs == nil {
			incs = []incident.Incident{}
		}
		return json.NewEncoder(out).Encode(map[string]any{"incidents": incs, "widespread": common})
	}
	if len(incs) == 0 {
		fmt.Fprintln(out, "No incidents: no alerts or new changes share a clue across your hosts.")
	}
	for i, inc := range incs {
		if i > 0 {
			fmt.Fprintln(out)
		}
		story, _ := scan.LoadStory(ctx, st, inc.ID)
		printIncident(out, inc, story)
	}
	if len(common) > 0 {
		fmt.Fprintln(out, "\nNot used to link incidents (new on most of your hosts, usually a planned rollout):")
		for _, l := range common {
			fmt.Fprintf(out, "  %s %s on %d hosts\n", l.Type, oneLine(l.Value), l.Hosts)
		}
	}
	if len(incs) > 0 {
		fmt.Fprintln(out, "\nFor the AI's story of one: driftkey incidents --story <id>")
	}
	return nil
}

func printIncident(out io.Writer, inc incident.Incident, story *agent.Story) {
	n := len(inc.Events) + inc.Omitted
	fmt.Fprintf(out, "[%s] %s\n", strings.ToUpper(inc.Severity), oneLine(inc.Title))
	fmt.Fprintf(out, "  id %s · %d hosts · %d events · first seen %s\n", inc.ID[:12], len(inc.Hosts), n, inc.Start.Local().Format(time.DateTime))
	var links []string
	for _, l := range inc.Links {
		links = append(links, fmt.Sprintf("%s %s (%d hosts)", l.Type, oneLine(l.Value), l.Hosts))
	}
	if len(links) > 0 {
		fmt.Fprintf(out, "  linked by: %s\n", strings.Join(links, "; "))
	}
	hosts := inc.Hosts
	more := ""
	if len(hosts) > 12 {
		more = fmt.Sprintf(" and %d more", len(hosts)-12)
		hosts = hosts[:12]
	}
	fmt.Fprintf(out, "  hosts: %s%s\n", strings.Join(hosts, ", "), more)
	if story != nil {
		fmt.Fprintf(out, "\n  What happened (%s, %s confidence):\n    %s\n", oneLine(story.Model), story.Confidence, oneLine(story.Summary))
		if story.Warning != "" {
			fmt.Fprintf(out, "    Warning: %s\n", oneLine(story.Warning))
		}
		if story.EntryPoint != "" {
			fmt.Fprintf(out, "    How it started: %s\n", oneLine(story.EntryPoint))
		}
		if story.Spread != "" {
			fmt.Fprintf(out, "    How it spread: %s\n", oneLine(story.Spread))
		}
		for i, s := range story.NextSteps {
			fmt.Fprintf(out, "    %d. %s\n", i+1, oneLine(s))
		}
	}
	fmt.Fprintln(out, "\n  Timeline (when a scan first saw each event):")
	type row struct {
		e     incident.Event
		hosts []string
	}
	var rows []*row
	by := map[[4]string]*row{}
	for _, e := range inc.Events {
		k := [4]string{e.Source, e.Kind, e.Key, e.Title}
		r := by[k]
		if r == nil {
			r = &row{e: e}
			by[k] = r
			rows = append(rows, r)
		}
		if len(r.hosts) == 0 || r.hosts[len(r.hosts)-1] != e.Target {
			r.hosts = append(r.hosts, e.Target)
		}
	}
	for _, r := range rows {
		where := r.e.Target
		if len(r.hosts) > 1 {
			where = fmt.Sprintf("%d hosts", len(r.hosts))
		}
		fmt.Fprintf(out, "    %s  %-8s %-14s %s\n", r.e.Seen.Local().Format(time.DateTime), strings.ToUpper(r.e.Severity), oneLine(where), oneLine(r.e.Title))
	}
}

// oneLine keeps target text on one line with no terminal control codes.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
