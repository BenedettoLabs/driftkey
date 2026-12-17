package ui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// handleAskSchema tells the Ask page what a structured search can use.
func (s *Server) handleAskSchema(r *http.Request) (int, any) {
	_, aiErr := s.provider(r.Context())
	return http.StatusOK, map[string]any{"ai": aiErr == nil, "fields": fleet.Fields, "kinds": fleet.KindNames, "ops": fleet.Ops}
}

// handleAsk answers a question about the fleet from Driftkey's records. It
// reads only the store: nothing runs on a host.
func (s *Server) handleAsk(r *http.Request) (int, any) {
	if s.opts.Store == nil {
		return http.StatusServiceUnavailable, apiError("the store is disabled")
	}
	var req struct {
		Question string       `json:"question"`
		Query    *fleet.Query `json:"query"`
		// Topic is the key of a dashboard topic this question follows up.
		Topic string `json:"topic"`
	}
	if err := readJSON(r, &req); err != nil {
		return http.StatusBadRequest, apiError(err.Error())
	}
	req.Question = strings.TrimSpace(req.Question)
	if len(req.Question) > agent.MaxQuestion {
		return http.StatusBadRequest, apiError("ask a shorter question")
	}
	if req.Question == "" && req.Query == nil {
		return http.StatusBadRequest, apiError("ask a question")
	}
	if req.Question != "" && s.opts.ModelNeedsRespond && !mayRespond(r.Context()) {
		if req.Query == nil {
			return http.StatusForbidden, apiError("your account may search, but not ask the AI model")
		}
		req.Question = ""
	}
	var p ai.Provider
	if req.Question != "" {
		var err error
		if p, err = s.provider(r.Context()); err != nil {
			if req.Query == nil {
				return http.StatusBadRequest, apiError(scan.ErrNeedAI.Error())
			}
			p = nil
		}
	}
	title := req.Question
	if len(title) > 120 {
		title = title[:120]
	}
	var earlier []agent.Exchange
	if req.Topic != "" {
		t, err := s.dashboardTopic(r, req.Topic)
		if err != nil {
			return storeError(err)
		}
		if t == nil {
			return http.StatusNotFound, apiError("that topic is no longer in the recent activity; ask a new question")
		}
		title = t.Title
		for _, k := range t.Asks {
			if k.Question != "" && k.Answer != "" {
				earlier = append(earlier, agent.Exchange{Question: k.Question, Answer: k.Answer})
			}
		}
	}
	var ans *scan.Answer
	err := s.withAI(r.Context(), p, func() error {
		var err error
		ans, err = scan.AskWith(r.Context(), s.opts.Store, p, scan.AskRequest{Question: req.Question, Query: req.Query,
			Redact: s.conf(r.Context()).AI.Redact, Earlier: earlier})
		return err
	})
	if req.Question != "" && !errors.Is(err, scan.ErrNeedAI) {
		_ = scan.RecordAsk(r.Context(), s.opts.Store, askOrEmpty(ans, req.Question), err,
			scan.AskLog{Who: store.Actor(r.Context()), Client: DashboardClient, Session: "dashboard", Thread: title})
	}
	// A search built by hand is kept too, so it shows with recent questions.
	if req.Question == "" && err == nil {
		_ = scan.RecordAsk(r.Context(), s.opts.Store, builtSearch(ans), nil,
			scan.AskLog{Who: store.Actor(r.Context()), Client: DashboardClient, Session: "dashboard", Thread: "Searches without AI"})
	}
	switch {
	case errors.Is(err, scan.ErrNeedAI):
		return http.StatusBadRequest, apiError(err.Error())
	case err != nil && req.Query != nil:
		return http.StatusBadRequest, apiError(err.Error())
	case err != nil:
		return http.StatusBadGateway, apiError(err.Error())
	}
	return http.StatusOK, map[string]any{"answer": ans, "topic": title}
}

// builtSearch words a hand-built search and its count as a question and
// answer for the activity log. ans is not changed.
func builtSearch(ans *scan.Answer) *scan.Answer {
	out, r := *ans, ans.Result
	out.Question = ans.Search
	if r.Query.Without {
		out.Text = fmt.Sprintf("%d of %d hosts have no match.", len(r.Hosts), r.Searched)
	} else {
		out.Text = fmt.Sprintf("%d found on %d of %d hosts.", r.Total, len(r.Hosts), r.Searched)
	}
	return &out
}

// DashboardClient names questions asked on the dashboard in the activity log.
const DashboardClient = "Driftkey dashboard"

func askOrEmpty(a *scan.Answer, q string) *scan.Answer {
	if a == nil {
		return &scan.Answer{Question: q}
	}
	return a
}

// dashboardTopic finds a topic started on the dashboard by its key.
func (s *Server) dashboardTopic(r *http.Request, key string) (*mcpserver.Thread, error) {
	list, err := s.opts.Store.ActivitySince(r.Context(), 0, 500)
	if err != nil {
		return nil, err
	}
	for _, t := range mcpserver.Threads(list) {
		if t.Key == key && t.Client == DashboardClient {
			return t, nil
		}
	}
	return nil, nil
}
