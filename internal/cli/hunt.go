package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func newHuntCmd(g *globalOpts) *cobra.Command {
	var file string
	var asJSON, noAI, failOnMatch bool
	cmd := &cobra.Command{
		Use:   "hunt --file report.txt",
		Short: "Look for a threat report on every scanned host",
		Long: "Read a threat report or advisory and look for it in what Driftkey already recorded.\n" +
			"Driftkey finds the addresses, hashes, SSH keys and paths in the text by itself. The AI,\n" +
			"if one is set up, also turns the behaviour it describes into searches, and each one is\n" +
			"shown. Nothing runs on a host and no address in the report is contacted.\n\n" +
			"\"Not seen in stored scans\" does not mean a host is clean.\n" +
			"With --fail-on-match the exit code is 3 if anything was seen.",
		Example: "  driftkey hunt --file report.txt\n  pbpaste | driftkey hunt --file - --no-ai",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if file == "" {
				return errors.New("name the report: driftkey hunt --file report.txt (or - for standard input)")
			}
			report, err := readIndicators(file, cmd.InOrStdin())
			if err != nil {
				return err
			}
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			var p ai.Provider
			if !noAI && scan.ModelAllowed(cmd.Context(), st) {
				if p, err = newProvider(cfg.AI); err != nil {
					if !errors.Is(err, ai.ErrNotConfigured) {
						return err
					}
					p = nil
				}
			}
			out := cmd.OutOrStdout()
			if p != nil && !asJSON {
				fmt.Fprintf(out, "Asking %s...\n", oneLine(p.Name()))
			}
			h, err := scan.RunHunt(cmd.Context(), st, p, scan.HuntRequest{Report: report, Redact: cfg.AI.Redact})
			if err != nil {
				return err
			}
			_ = scan.RecordHunt(cmd.Context(), st, h, report, scan.AskLog{Who: mcpserver.LocalUser(), Client: "driftkey CLI", Session: "cli"})
			if asJSON {
				if err := json.NewEncoder(out).Encode(h); err != nil {
					return err
				}
			} else {
				printHunt(out, h)
			}
			if failOnMatch && h.Seen() {
				return exitCode(3)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "the report as text, or - for standard input")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	cmd.Flags().BoolVar(&noAI, "no-ai", false, "only look for the indicators in the text")
	cmd.Flags().BoolVar(&failOnMatch, "fail-on-match", false, "exit with code 3 if anything was seen")
	return cmd
}

var huntStatus = map[string]string{scan.HuntSeen: "Seen", scan.HuntNotSeen: "Not seen in stored scans", scan.HuntUnclear: "Inconclusive", scan.HuntCannot: "Cannot be checked by Driftkey"}

func printHunt(out io.Writer, h *scan.Hunt) {
	fmt.Fprintf(out, "%s\n", oneLine(h.Headline))
	for _, w := range h.Warnings {
		fmt.Fprintf(out, "Warning: %s\n", oneLine(w))
	}
	if h.Text != "" {
		fmt.Fprintf(out, "\n%s\n", oneLine(h.Text))
	}
	if h.AIError != "" {
		fmt.Fprintf(out, "(The AI could not help: %s)\n", oneLine(h.AIError))
	}
	if len(h.Behaviours) > 0 {
		fmt.Fprintln(out, "\nBehaviour in the report")
	}
	for _, b := range h.Behaviours {
		fmt.Fprintf(out, "  %s: %s\n", huntStatus[b.Status], oneLine(b.What))
		if b.Search != "" {
			fmt.Fprintf(out, "    Searched: %s\n", oneLine(b.Search))
		}
		if b.Why != "" && b.Search != "" {
			fmt.Fprintf(out, "    Why: %s\n", oneLine(b.Why))
		}
		if b.Reason != "" {
			fmt.Fprintf(out, "    %s\n", oneLine(b.Reason))
		}
		if b.Query != nil && b.Query.Without && len(b.Hosts) > 0 {
			fmt.Fprintf(out, "    No match on: %s\n", oneLine(strings.Join(b.Hosts, ", ")))
			continue
		}
		for _, r := range b.Rows {
			fmt.Fprintf(out, "    %-24s %s\n", oneLine(r.Host), oneLine(r.Text))
		}
		if more := b.Total - len(b.Rows); more > 0 {
			fmt.Fprintf(out, "    ... and %d more\n", more)
		}
	}
	if len(h.Sweep.Indicators)+len(h.Sweep.Unusable) > 0 {
		fmt.Fprintln(out, "\nIndicators in the report")
	}
	printIndicators(out, h.Sweep)
	if h.More > 0 {
		fmt.Fprintf(out, "Not searched: %d more indicators, past the limit of one hunt\n", h.More)
	}
	fmt.Fprintln(out)
	for _, line := range h.Coverage {
		fmt.Fprintln(out, oneLine(line))
	}
	printGaps(out, h.NotChecked)
}

func printGaps(out io.Writer, gaps []agent.Gap) {
	for _, g := range gaps {
		more, hosts := g.MoreHosts, g.Hosts
		if len(hosts) > 5 {
			hosts, more = hosts[:5], more+len(hosts)-5
		}
		names := oneLine(strings.Join(hosts, ", "))
		if more > 0 {
			names += fmt.Sprintf(" and %d more", more)
		}
		fmt.Fprintf(out, "Not checked on %s: %s\n", names, g.What)
	}
}
