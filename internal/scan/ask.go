package scan

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Answer is a question about the fleet, how it was read, and what was found.
type Answer struct {
	Question string `json:"question"`
	// Understood restates the question as the model read it.
	Understood string `json:"understood,omitempty"`
	// Search says in plain words what was searched, so a person can check it.
	Search string        `json:"search,omitempty"`
	Result *fleet.Result `json:"result,omitempty"`
	// Text answers the question in plain words (AI only).
	Text string `json:"text,omitempty"`
	// Cannot says why the records cannot answer the question.
	Cannot  string `json:"cannot,omitempty"`
	Warning string `json:"warning,omitempty"`
	Model   string `json:"model,omitempty"`
	// AnswerError is set when the search ran but the AI could not explain it.
	AnswerError string `json:"answer_error,omitempty"`
}

// ErrNeedAI means a plain-words question needs an AI provider; without one,
// pass a structured query.
var ErrNeedAI = errors.New("asking in plain words needs an AI provider (set one with driftkey init), or pass a structured query")

// Ask answers a question about the fleet. With a query given, it runs that
// search and asks no model to read the question; p may then be nil.
func Ask(ctx context.Context, st *store.Store, p ai.Provider, question string, q *fleet.Query, redact bool) (*Answer, error) {
	ans := &Answer{Question: question}
	now := time.Now()
	if q == nil {
		if p == nil {
			return nil, ErrNeedAI
		}
		ans.Model = p.Name()
		groups, targets, err := fleetNames(ctx, st)
		if err != nil {
			return nil, err
		}
		in := agent.PlanInput{Question: question, Groups: groups, Hosts: len(targets), Today: now}
		var res *fleet.Result
		for attempt := 0; ; attempt++ {
			plan, err := agent.PlanQuery(ctx, p, in)
			if err != nil {
				return nil, err
			}
			ans.Understood = plan.Understood
			if plan.Cannot != "" {
				ans.Cannot = plan.Cannot
				return ans, nil
			}
			plan.Query.Hosts = known(plan.Query.Hosts, targets)
			tidyPlan(&plan.Query, question)
			res, err = fleet.Run(ctx, st, plan.Query, now)
			if err == nil {
				break
			}
			if attempt == 1 {
				ans.Cannot = "The AI could not turn the question into a search Driftkey can run (" + err.Error() + "). Try asking it another way."
				return ans, nil
			}
			in.Retry = err.Error()
		}
		ans.Result = res
	} else {
		res, err := fleet.Run(ctx, st, *q, now)
		if err != nil {
			return nil, err
		}
		ans.Result = res
	}
	ans.Search = ans.Result.Query.Describe()
	if p != nil && question != "" {
		text, injected, err := agent.AnswerQuestion(ctx, p, agent.AnswerInput{Question: question, Description: ans.Search, Result: ans.Result, Redact: redact})
		if injected {
			ans.Warning = "Some results contain text that seems aimed at an AI. Read them yourself; the answer may be steered."
		}
		if err != nil {
			ans.AnswerError = err.Error()
		} else {
			ans.Text = text
		}
		ans.Model = p.Name()
	}
	return ans, nil
}

// reviewWords are the words that make a review-state filter something the
// person asked for.
var reviewWords = []string{"review", "pending", "suspicious", "normal", "accept", "approv", "triage", "decid", "flag", "known"}

// tidyPlan undoes two slips small models make that would silently hide
// results: a review-state filter nobody asked for (often "accepted", which
// hides exactly the new and suspicious items), and a negated condition in a
// "hosts without" search, which turns it into its opposite.
func tidyPlan(q *fleet.Query, question string) {
	lq := strings.ToLower(question)
	asked := false
	for _, w := range reviewWords {
		if strings.Contains(lq, w) {
			asked = true
			break
		}
	}
	if !asked {
		q.Status = nil
	}
	if q.Without {
		for i := range q.Match {
			q.Match[i].Not = false
		}
	}
}

// known drops host names that are not scanned hosts: small models sometimes
// fill the field with placeholders. If none is left, every host is searched.
func known(names, targets []string) []string {
	var out []string
	for _, n := range names {
		for _, t := range targets {
			if n == t {
				out = append(out, n)
				break
			}
		}
	}
	return out
}

func fleetNames(ctx context.Context, st *store.Store) ([]string, []string, error) {
	gs, err := st.Groups(ctx)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	for _, g := range gs {
		names = append(names, g.Name)
	}
	hs, err := st.Hosts(ctx)
	if err != nil {
		return nil, nil, err
	}
	var targets []string
	for _, h := range hs {
		if h.LastScanID != 0 {
			targets = append(targets, h.Target)
		}
	}
	return names, targets, nil
}
