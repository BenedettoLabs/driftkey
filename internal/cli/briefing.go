package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func newBriefingCmd(g *globalOpts) *cobra.Command {
	var since string
	var asJSON, noAI, read bool
	cmd := &cobra.Command{
		Use:   "briefing",
		Short: "Show what needs your attention, most urgent first",
		Long: "List what is new on every host since the last briefing you marked as read, or in the\n" +
			"last 24 hours before the first one: incidents, serious alerts, hosts that cannot be\n" +
			"scanned, new gaps in what scans see, and items to review. Driftkey works out the list\n" +
			"and its order; the AI, if one is set up, only sums it up.\n\n" +
			"The dashboard's start page shows the same briefing. --mark-read makes the next one, there\n" +
			"and here, start after this one.",
		Example: "  driftkey briefing\n  driftkey briefing --since 7d --no-ai\n  driftkey briefing --mark-read",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ahead time.Duration
			if since != "" {
				d, err := store.ParseRetention(since)
				if err != nil || d <= 0 {
					return errors.New("--since takes a time such as 12h, 7d or 4w")
				}
				ahead = d
			}
			ctx := cmd.Context()
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(ctx, cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			b, err := scan.BuildBriefing(ctx, st, ahead)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(b.Items) > 0 && b.Text == "" && !noAI && scan.ModelAllowed(ctx, st) {
				p, err := newProvider(cfg.AI)
				switch {
				case errors.Is(err, ai.ErrNotConfigured):
				case err != nil:
					fmt.Fprintf(cmd.ErrOrStderr(), "No summary: %s\n", oneLine(err.Error()))
				default:
					fmt.Fprintf(cmd.ErrOrStderr(), "Asking %s...\n", oneLine(p.Name()))
					if err := scan.SummarizeBriefing(ctx, st, p, b, cfg.AI.Redact); err != nil {
						fmt.Fprintf(cmd.ErrOrStderr(), "No summary: %s\n", oneLine(err.Error()))
					}
				}
			}
			if asJSON {
				err = json.NewEncoder(out).Encode(b)
			} else {
				err = printBriefing(out, b)
			}
			if err != nil || !read {
				return err
			}
			return scan.MarkBriefingRead(ctx, st, b.Mark)
		},
	}
	cmd.Flags().StringVar(&since, "since", "", "look back this far (12h, 7d) instead of to the last briefing")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the briefing as JSON")
	cmd.Flags().BoolVar(&noAI, "no-ai", false, "do not ask the AI for a summary")
	cmd.Flags().BoolVar(&read, "mark-read", false, "start the next briefing after this one")
	return cmd
}

func printBriefing(w io.Writer, b *scan.Briefing) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Since %s\n%s\n", b.SinceText(), oneLine(b.Headline))
	if b.Text != "" {
		fmt.Fprintf(&out, "\n%s\n(From %s)\n", oneLine(b.Text), oneLine(b.Model))
	}
	if b.Warning != "" {
		fmt.Fprintf(&out, "Warning: %s\n", oneLine(b.Warning))
	}
	for i, x := range b.Items {
		sev := ""
		if x.Severity != "" {
			sev = "[" + x.Severity + "] "
		}
		hosts, more := x.Hosts, x.MoreHosts
		if len(hosts) > 5 {
			hosts, more = hosts[:5], more+len(hosts)-5
		}
		names := oneLine(strings.Join(hosts, ", "))
		if more > 0 {
			names += fmt.Sprintf(" and %d more", more)
		}
		fmt.Fprintf(&out, "\n%d. %s%s\n   %s\n   On %s\n", i+1, sev, oneLine(x.Title), oneLine(x.What), names)
		if x.Incident != "" {
			fmt.Fprintf(&out, "   See: driftkey incidents --report %s\n", x.Incident[:min(len(x.Incident), 8)])
		}
	}
	if b.More > 0 {
		fmt.Fprintf(&out, "\n... and %d less urgent.\n", b.More)
	}
	c := b.Counts
	fmt.Fprintf(&out, "\nNow, new or not: open incidents %d, open alerts %d, items to review %d, hosts failing to scan %d.\n", c.Incidents, c.Alerts, c.Review, c.Failing)
	printGaps(&out, b.NotChecked)
	_, err := io.WriteString(w, out.String())
	return err
}
