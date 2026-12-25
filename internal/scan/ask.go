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
	// NotChecked is what the scans of the searched hosts could not see.
	NotChecked []agent.Gap `json:"not_checked,omitempty"`
	// AnswerError is set when the search ran but the AI could not explain it.
	AnswerError string `json:"answer_error,omitempty"`
}

// ErrNeedAI means a plain-words question needs an AI provider; without one,
// pass a structured query.
var ErrNeedAI = errors.New("asking in plain words needs an AI provider (set one with driftkey init), or pass a structured query")

// AskRequest is a question about the fleet.
type AskRequest struct {
	Question string
	// Query, if set, is run as given instead of asking a model to write one.
	Query  *fleet.Query
	Redact bool
	// Earlier holds the conversation's earlier questions and answers.
	Earlier []agent.Exchange
}

// Ask answers a question about the fleet. With a query given, it runs that
// search and asks no model to read the question; p may then be nil.
func Ask(ctx context.Context, st *store.Store, p ai.Provider, question string, q *fleet.Query, redact bool) (*Answer, error) {
	return AskWith(ctx, st, p, AskRequest{Question: question, Query: q, Redact: redact})
}

// AskWith is Ask with the whole request, including earlier exchanges.
func AskWith(ctx context.Context, st *store.Store, p ai.Provider, req AskRequest) (*Answer, error) {
	question, q, redact := req.Question, req.Query, req.Redact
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
		in := agent.PlanInput{Question: question, Groups: groups, Hosts: len(targets), Today: now, Earlier: req.Earlier}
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
	var err error
	if ans.NotChecked, err = QueryGaps(ctx, st, ans.Result.Query, now); err != nil {
		return nil, err
	}
	if p != nil && question != "" {
		text, injected, err := agent.AnswerQuestion(ctx, p, agent.AnswerInput{Question: question, Description: ans.Search, Result: ans.Result, Redact: redact, Earlier: req.Earlier, NotChecked: ans.NotChecked})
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

// AskLog says where a built-in question came from, for the activity log.
type AskLog struct {
	Who    string
	Client string
	// Session groups the asks of one surface ("dashboard", "cli").
	Session string
	// Thread is the topic title: the first question of a conversation.
	Thread string
}

// RecordAsk saves a built-in question to the activity log, shaped like an
// assistant's MCP calls (a search, then save_answer) so both kinds show up
// the same way on the Assistant page. askErr is the error Ask returned.
func RecordAsk(ctx context.Context, st *store.Store, ans *Answer, askErr error, l AskLog) error {
	ctx = context.WithoutCancel(ctx)
	question := ""
	if ans != nil {
		question = ans.Question
	}
	base := store.Activity{Who: l.Who, Client: l.Client, Session: l.Session, Thread: l.Thread, Question: question}
	log := func(a store.Activity) error {
		_, err := st.LogActivity(ctx, a)
		if errors.Is(err, store.ErrActivityTooLarge) {
			a.Result = nil
			_, err = st.LogActivity(ctx, a)
		}
		return err
	}
	if askErr != nil || ans == nil {
		a := base
		a.Tool = "ask"
		if askErr != nil {
			a.Error = clipText(askErr.Error(), 500)
		}
		return log(a)
	}
	if ans.Result != nil {
		r := ans.Result
		a := base
		a.Tool = "search_fleet"
		a.Input, _ = json.Marshal(map[string]any{"question": question, "thread": l.Thread, "query": r.Query})
		if r.Query.Without {
			a.Summary = fmt.Sprintf("%s: %d of %d hosts", ans.Search, len(r.Hosts), r.Searched)
		} else {
			a.Summary = fmt.Sprintf("%s: %d found on %d of %d hosts", ans.Search, r.Total, len(r.Hosts), r.Searched)
		}
		a.Result, _ = json.Marshal(Answer{Question: question, Search: ans.Search, Result: r, NotChecked: ans.NotChecked})
		if err := log(a); err != nil {
			return err
		}
	}
	text := ans.Text
	if ans.Cannot != "" {
		text = ans.Cannot
	}
	a := base
	a.Tool = "save_answer"
	if text == "" {
		a.Tool = "ask"
		a.Error = "The AI could not explain the results: " + clipText(ans.AnswerError, 400)
		return log(a)
	}
	a.Input, _ = json.Marshal(map[string]string{"answer": text, "question": question})
	a.Summary = clipText(text, 300)
	return log(a)
}

func clipText(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}
