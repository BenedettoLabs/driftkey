package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

type investigateOpts struct {
	incident   string
	approveAll bool
	noAI       bool
	sshConfigs []string
}

func newInvestigateCmd(g *globalOpts) *cobra.Command {
	o := &investigateOpts{}
	cmd := &cobra.Command{
		Use:   "investigate [host]",
		Short: "Look closer at a host's alerts or an incident with read-only follow-up checks",
		Long: "Suggest read-only follow-up checks for a host's alerts (or, with --incident, for an\n" +
			"incident), such as who started a process, whether a package owns a program, or who\n" +
			"logged in with a key. The AI picks them from Driftkey's fixed catalog, only for things\n" +
			"a scan saw on that host; without AI, fixed rules pick them. You approve each round\n" +
			"before anything runs; the AI then reads the results and may suggest more.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (len(args) == 1) == (o.incident != "") {
				return errors.New("name a host, or an incident with --incident <id>")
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
			host := ""
			if len(args) == 1 {
				host = args[0]
			}
			var p ai.Provider
			if !o.noAI {
				if p, err = newProvider(cfg.AI); err != nil && !errors.Is(err, ai.ErrNotConfigured) {
					return err
				}
			}
			run := scan.SSHRunner(cfg, st, o.sshConfigs)
			return runInvestigate(cmd.Context(), st, cfg, p, run, host, *o, cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&o.incident, "incident", "", "investigate the incident with this ID (or the start of it)")
	cmd.Flags().BoolVar(&o.approveAll, "approve-all", false, "run every suggested check without asking")
	cmd.Flags().BoolVar(&o.noAI, "no-ai", false, "use fixed rules instead of the AI")
	cmd.Flags().StringArrayVar(&o.sshConfigs, "ssh-config", nil, "extra OpenSSH client config file (repeatable, globs allowed)")
	return cmd
}

func runInvestigate(ctx context.Context, st *store.Store, cfg *config.Config, p ai.Provider, run scan.Runner, host string, o investigateOpts, in io.Reader, out io.Writer) error {
	inv, err := scan.NewInvestigation(ctx, st, o.incident, host)
	if err != nil {
		return err
	}
	who := "Driftkey's rules"
	if p != nil {
		who = p.Name()
	}
	fmt.Fprintf(out, "Investigating %s (%d events). Asking %s for follow-up checks...\n", oneLine(inv.Title), len(inv.Incident.Events), oneLine(who))
	if err := inv.Propose(ctx, st, p, cfg.AI.Redact); err != nil {
		return err
	}
	answers := bufio.NewReader(in)
	for inv.Status == scan.InvProposed {
		if err := inv.Save(ctx, st); err != nil {
			return err
		}
		r := inv.Rounds[len(inv.Rounds)-1]
		fmt.Fprintf(out, "\nRound %d: suggested checks (read-only):\n", len(inv.Rounds))
		for i, c := range r.Proposed {
			arg := ""
			if c.Arg != "" {
				arg = ": " + oneLine(c.Arg)
			}
			fmt.Fprintf(out, "  %d. %s on %s%s\n     %s\n", i+1, c.Title, oneLine(c.Host), arg, oneLine(c.Why))
		}
		if r.Dropped > 0 {
			fmt.Fprintf(out, "  (%d suggestions left out: they named something not seen on the host, or a check that does not exist or already ran)\n", r.Dropped)
		}
		approve := make([]int, len(r.Proposed))
		for i := range approve {
			approve[i] = i
		}
		if !o.approveAll {
			fmt.Fprint(out, "Run which? [a]ll, [n]one, or numbers like 1,3: ")
			line, err := answers.ReadString('\n')
			if err != nil && line == "" {
				return errors.New("no answer: nothing was run")
			}
			approve, err = parsePicks(strings.TrimSpace(line), len(r.Proposed))
			if err != nil {
				return err
			}
			if len(approve) == 0 {
				fmt.Fprintln(out, "Nothing run. The investigation is saved; start a new one any time.")
				inv.Status = scan.InvDone
				return inv.Save(ctx, st)
			}
		}
		if err := inv.Run(ctx, run, approve); err != nil {
			return err
		}
		cur := inv.Rounds[len(inv.Rounds)-1]
		for _, x := range cur.Results {
			fmt.Fprintf(out, "\n== %s on %s %s\n", x.Title, oneLine(x.Host), oneLine(x.Arg))
			if x.Error != "" {
				fmt.Fprintf(out, "   could not run: %s\n", oneLine(x.Error))
				continue
			}
			lines := strings.Split(x.Output, "\n")
			for i, l := range lines {
				if i == 40 {
					fmt.Fprintf(out, "   ... %d more lines (in the saved investigation)\n", len(lines)-40)
					break
				}
				fmt.Fprintf(out, "   %s\n", oneLine(l))
			}
		}
		if p != nil {
			fmt.Fprintf(out, "\nAsking %s what the results show...\n", p.Name())
		}
		if err := inv.Analyze(ctx, st, p, cfg.AI.Redact); err != nil {
			inv.Status, inv.Error = scan.InvFailed, err.Error()
			_ = inv.Save(ctx, st)
			return err
		}
		if a := inv.Rounds[len(inv.Rounds)-1-boolInt(inv.Status == scan.InvProposed)].Analysis; a != nil {
			printAnalysis(out, a, cur)
		}
	}
	if inv.Error != "" {
		fmt.Fprintln(out, oneLine(inv.Error))
	}
	fmt.Fprintf(out, "\nSaved as investigation %s.\n", inv.ID)
	return inv.Save(ctx, st)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func printAnalysis(out io.Writer, a *agent.FollowAnalysis, r scan.Round) {
	fmt.Fprintf(out, "\nVerdict (%s): %s\n  %s\n", oneLine(a.Model), strings.ReplaceAll(a.Verdict, "_", " "), oneLine(a.Summary))
	if a.Warning != "" {
		fmt.Fprintf(out, "  Warning: %s\n", oneLine(a.Warning))
	}
	for _, n := range a.Notes {
		if n.Result < len(r.Results) {
			fmt.Fprintf(out, "  - %s on %s: %s\n", r.Results[n.Result].Title, oneLine(r.Results[n.Result].Host), oneLine(n.Meaning))
		}
	}
	for i, s := range a.NextSteps {
		fmt.Fprintf(out, "  %d. %s\n", i+1, oneLine(s))
	}
}

// parsePicks reads "a", "n" or a list of 1-based numbers.
func parsePicks(s string, n int) ([]int, error) {
	switch strings.ToLower(s) {
	case "a", "all", "y", "yes":
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out, nil
	case "", "n", "none", "no", "q":
		return nil, nil
	}
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		i, err := strconv.Atoi(f)
		if err != nil || i < 1 || i > n {
			return nil, fmt.Errorf("%q is not one of the checks 1 to %d", f, n)
		}
		if !seen[i-1] {
			seen[i-1] = true
			out = append(out, i-1)
		}
	}
	return out, nil
}
