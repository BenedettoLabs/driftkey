package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// newProvider builds the configured AI provider. It is a variable so tests
// can swap in a fake.
var newProvider = func(c config.AI) (ai.Provider, error) { return ai.New(c) }

func newExplainCmd(g *globalOpts) *cobra.Command {
	var scanID int64
	cmd := &cobra.Command{
		Use:   "explain <host>",
		Short: "Ask the AI to explain a host's latest scan and suggest triage answers",
		Long: "Send the active findings of <host>'s latest scan (or --scan <id>) and the items that wait\n" +
			"for review to the AI model in your config. Secrets are masked first when ai.redact is on.\n" +
			"The AI only advises: findings always come from Driftkey's own checks, and nothing is\n" +
			"accepted or changed for you.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			p, err := newProvider(cfg.AI)
			if err != nil {
				return err
			}
			id := scanID
			if id == 0 {
				host, err := st.HostByTarget(cmd.Context(), args[0])
				if err != nil {
					return fmt.Errorf("no scans of %q yet: run `driftkey scan %s` first", args[0], args[0])
				}
				if id, err = st.LatestScanID(cmd.Context(), host.ID); err != nil {
					return fmt.Errorf("no successful scan of %q yet", args[0])
				}
			}
			fmt.Fprintf(os.Stderr, "Asking %s about scan %d...\n", p.Name(), id)
			rep, err := scan.Explain(cmd.Context(), st, p, id, cfg.AI.Redact)
			if errors.Is(err, agent.ErrNothing) {
				fmt.Fprintln(cmd.OutOrStdout(), "Nothing to explain: no active findings and nothing waiting for review.")
				return nil
			}
			if err != nil {
				return err
			}
			writeAI(cmd.OutOrStdout(), rep, args[0], scanGaps(cmd.Context(), st, id))
			return nil
		},
	}
	cmd.Flags().Int64Var(&scanID, "scan", 0, "scan id (default: the host's latest successful scan)")
	return cmd
}

// explainAfterScan runs the AI on a fresh scan when one is configured. AI
// problems never fail the scan: they are reported on stderr.
func explainAfterScan(ctx context.Context, cfg *config.Config, st *store.Store, res *scan.Result) *agent.Report {
	if cfg.AI.Provider == "" {
		if len(res.Findings) > 0 || res.Baseline.Pending+res.Baseline.Suspicious > 0 {
			fmt.Fprintln(os.Stderr, "Tip: set up an AI model in the config (ai.provider) to get findings explained and triage suggestions.")
		}
		return nil
	}
	p, err := newProvider(cfg.AI)
	if err != nil {
		fmt.Fprintln(os.Stderr, "AI analysis skipped:", err)
		return nil
	}
	fmt.Fprintf(os.Stderr, "Asking %s to explain the results...\n", p.Name())
	rep, err := scan.Explain(ctx, st, p, res.ScanID, cfg.AI.Redact)
	if err != nil {
		if !errors.Is(err, agent.ErrNothing) {
			fmt.Fprintln(os.Stderr, "AI analysis failed:", err)
		}
		return nil
	}
	return rep
}

// profileAfterScan describes a host on its first scan. It is shown on stderr
// so it does not disturb the report, and is kept for later explanations.
func profileAfterScan(ctx context.Context, cfg *config.Config, st *store.Store, res *scan.Result) {
	if cfg.AI.Provider == "" {
		return
	}
	p, err := newProvider(cfg.AI)
	if err != nil {
		return // explainAfterScan reports it
	}
	fmt.Fprintf(os.Stderr, "Asking %s what this host is for...\n", p.Name())
	prof, err := scan.Profile(ctx, st, p, res.ScanID, cfg.AI.Redact)
	if err != nil {
		fmt.Fprintln(os.Stderr, "AI host profile failed:", err)
		return
	}
	fmt.Fprintf(os.Stderr, "This looks like: %s (AI, %s confidence)\n", terminalSafe(prof.Purpose), prof.Confidence)
}

var verdictLabels = map[string]string{
	agent.VerdictMalicious:  "likely malicious",
	agent.VerdictSuspicious: "suspicious",
	agent.VerdictBenign:     "likely harmless",
	agent.VerdictUnclear:    "unclear",
}

// scanGaps is what a stored scan could not see, for printing under the AI's
// answer about it.
func scanGaps(ctx context.Context, st *store.Store, id int64) []string {
	rec, _, _, err := st.GetScan(ctx, id)
	if err != nil {
		return nil
	}
	gaps, err := scan.ScanGaps(ctx, st, rec, time.Now())
	if err != nil {
		return nil
	}
	return gaps
}

// writeAI prints an AI report.
func writeAI(w io.Writer, rep *agent.Report, target string, notChecked []string) {
	var b strings.Builder
	fmt.Fprintf(&b, "\n== AI triage (%s) ==\n", rep.Model)
	b.WriteString("The AI only advises. Findings come from Driftkey's checks; check its reasoning before acting.\n")
	if rep.Summary != "" {
		fmt.Fprintf(&b, "\n%s\n", wrap(rep.Summary, "  "))
	}
	if len(notChecked) > 0 {
		fmt.Fprintf(&b, "\n  Not checked: %s.\n", strings.Join(notChecked, "; "))
	}
	for _, f := range rep.Findings {
		check, _, _ := strings.Cut(f.Key, ":")
		// Reports saved by an older version have no titles.
		if f.Title != "" {
			fmt.Fprintf(&b, "\n  [%s] %s\n    %s: %s\n", check, terminalSafe(f.Title), verdictLabels[f.Verdict], wrap(f.Explanation, "    "))
		} else {
			fmt.Fprintf(&b, "\n  [%s] %s: %s\n", check, verdictLabels[f.Verdict], wrap(f.Explanation, "    "))
		}
		for _, s := range f.NextSteps {
			fmt.Fprintf(&b, "    - %s\n", s)
		}
	}
	if len(rep.Review) > 0 {
		n := map[string]int{}
		for _, r := range rep.Review {
			n[r.Recommendation]++
		}
		fmt.Fprintf(&b, "\n  Review suggestions: %d look normal, %d suspicious, %d to confirm. They are shown in: driftkey triage %s\n",
			n[agent.RecNormal], n[agent.RecSuspicious], n[agent.RecUnsure], target)
	}
	if rep.Omitted > 0 {
		fmt.Fprintf(&b, "\n  (%s left out to keep the request small)\n", strconv.Itoa(rep.Omitted)+" item(s)")
	}
	_, _ = io.WriteString(w, b.String())
}

// wrap keeps model text on its own indented lines.
func wrap(s, indent string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n"+indent)
}
