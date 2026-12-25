package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

type askOpts struct {
	query  string
	asJSON bool
	limit  int
}

func newAskCmd(g *globalOpts) *cobra.Command {
	o := &askOpts{}
	cmd := &cobra.Command{
		Use:   `ask "question"`,
		Short: "Ask a question about every scanned host",
		Long: "Answer a question about the fleet from what Driftkey already recorded, such as\n" +
			"\"which hosts listen on port 4444?\", \"what accounts were added this week?\" or\n" +
			"\"which servers do not run auditd?\". The AI turns the question into a search,\n" +
			"Driftkey runs it over its own records (nothing runs on a host), shows how it read\n" +
			"the question, and the AI answers from the results.\n\n" +
			"Without AI, pass the search itself as JSON with --query, for example\n" +
			"  driftkey ask --query '{\"kind\":\"listener\",\"match\":[{\"field\":\"port\",\"op\":\"equals\",\"value\":\"4444\"}]}'",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			question := ""
			if len(args) == 1 {
				question = args[0]
			}
			var q *fleet.Query
			if o.query != "" {
				q = &fleet.Query{}
				dec := json.NewDecoder(strings.NewReader(o.query))
				dec.DisallowUnknownFields()
				if err := dec.Decode(q); err != nil {
					return fmt.Errorf("--query is not a valid search: %w", err)
				}
				if _, err := dec.Token(); err != io.EOF {
					return errors.New("--query is not a valid search: there is text after the search")
				}
			}
			if question == "" && q == nil {
				return errors.New(`ask a question, like: driftkey ask "which hosts listen on port 4444?"`)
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
			if question != "" {
				if p, err = newProvider(cfg.AI); err != nil {
					if !errors.Is(err, ai.ErrNotConfigured) {
						return err
					}
					p = nil
				}
			}
			return runAsk(cmd.Context(), st, p, question, q, cfg.AI.Redact, *o, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&o.query, "query", "", "run this structured search (JSON) instead of asking the AI to write one")
	cmd.Flags().BoolVar(&o.asJSON, "json", false, "print the answer as JSON")
	cmd.Flags().IntVar(&o.limit, "limit", 30, "most result lines to print")
	return cmd
}

func runAsk(ctx context.Context, st *store.Store, p ai.Provider, question string, q *fleet.Query, redact bool, o askOpts, out io.Writer) error {
	if p != nil && !o.asJSON {
		fmt.Fprintf(out, "Asking %s...\n", oneLine(p.Name()))
	}
	ans, err := scan.Ask(ctx, st, p, question, q, redact)
	if question != "" && !errors.Is(err, scan.ErrNeedAI) {
		title := question
		if len(title) > 120 {
			title = title[:120]
		}
		a := ans
		if a == nil {
			a = &scan.Answer{Question: question}
		}
		_ = scan.RecordAsk(ctx, st, a, err, scan.AskLog{Who: mcpserver.LocalUser(), Client: "driftkey CLI", Session: "cli", Thread: title})
	}
	if err != nil {
		return err
	}
	if o.asJSON {
		return json.NewEncoder(out).Encode(ans)
	}
	if ans.Understood != "" {
		fmt.Fprintf(out, "Understood as: %s\n", oneLine(ans.Understood))
	}
	if ans.Cannot != "" {
		fmt.Fprintf(out, "%s\n", oneLine(ans.Cannot))
		return nil
	}
	r := ans.Result
	fmt.Fprintf(out, "Searched: %s\n\n", ans.Search)
	for _, g := range ans.NotChecked {
		more := g.MoreHosts
		hosts := g.Hosts
		if len(hosts) > 5 {
			hosts, more = hosts[:5], more+len(hosts)-5
		}
		names := oneLine(strings.Join(hosts, ", "))
		if more > 0 {
			names += fmt.Sprintf(" and %d more", more)
		}
		fmt.Fprintf(out, "Not checked on %s: %s\n", names, g.What)
	}
	if ans.Warning != "" {
		fmt.Fprintf(out, "Warning: %s\n", ans.Warning)
	}
	if ans.Text != "" {
		fmt.Fprintf(out, "%s\n\n", oneLine(ans.Text))
	} else if ans.AnswerError != "" {
		fmt.Fprintf(out, "(The AI could not explain the results: %s)\n\n", oneLine(ans.AnswerError))
	}
	if r.Query.Without {
		fmt.Fprintf(out, "%d of %d hosts have no match:\n", len(r.Hosts), r.Searched)
		for i, h := range r.Hosts {
			if i == o.limit {
				fmt.Fprintf(out, "  ... and %d more\n", len(r.Hosts)-i)
				break
			}
			fmt.Fprintf(out, "  %s\n", oneLine(h))
		}
		return nil
	}
	fmt.Fprintf(out, "%d found on %d of %d hosts.\n", r.Total, len(r.Hosts), r.Searched)
	for i, x := range r.Rows {
		if i == o.limit {
			fmt.Fprintf(out, "  ... and %d more (use --json for all)\n", r.Total-i)
			break
		}
		extra := ""
		if x.Severity != "" {
			extra = " [" + x.Severity + "]"
		} else if x.Status != "" && x.Status != "accepted" {
			extra = " [" + x.Status + "]"
		}
		fmt.Fprintf(out, "  %-24s %s%s\n", oneLine(x.Host), oneLine(x.Text), extra)
	}
	return nil
}
