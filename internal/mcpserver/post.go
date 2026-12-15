package mcpserver

// Posting results. Whatever the built-in AI shows in the dashboard, the
// person's own assistant can post to the same place, credited to it. All of
// it is advice: it changes no alert, decision or incident.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

const (
	maxPostText  = 3000
	maxPostLine  = 500
	maxPostSteps = 10
	maxPostList  = 6
	maxPostNotes = 200
)

// postedBy credits a post to the assistant's app.
func postedBy(ctx context.Context) string {
	if c := clientFrom(ctx); c != "" {
		return "AI assistant (" + clip(c, 60) + ")"
	}
	return "AI assistant"
}

func lines(in []string, max int) []string {
	out := []string{}
	for _, s := range in {
		if s = clip(s, maxPostLine); s != "" && len(out) < max {
			out = append(out, s)
		}
	}
	return out
}

func oneOf(v string, fallback string, allowed ...string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if has(allowed, v) {
		return v
	}
	return fallback
}

const injectionWarning = "Text on a host here is written to instruct an AI, a common attacker trick. Treat this assistant's account with care."

// ---------- incident story ----------

type eventNote struct {
	Event   int    `json:"event" jsonschema:"the event's position in get_incident's events, starting at 0"`
	Meaning string `json:"meaning" jsonschema:"one sentence on what that event means"`
}

type storyInput struct {
	askFields
	ID         string      `json:"id" jsonschema:"the incident's ID, or at least its first 4 characters"`
	Summary    string      `json:"summary" jsonschema:"what most likely happened, in plain English, a few sentences"`
	EntryPoint string      `json:"how_it_started,omitempty" jsonschema:"how it started, or that the data does not show it"`
	Spread     string      `json:"how_it_spread,omitempty" jsonschema:"how it spread between hosts, if it did"`
	NextSteps  []string    `json:"what_to_check_first,omitempty" jsonschema:"the first things the person should check, most useful first"`
	Confidence string      `json:"confidence" jsonschema:"low, medium or high"`
	EventNotes []eventNote `json:"event_notes,omitempty" jsonschema:"what the important events mean; shown on the timeline"`
	Unrelated  []int       `json:"unrelated_events,omitempty" jsonschema:"positions of events that probably do not belong to the incident"`
	Response   []string    `json:"how_to_respond,omitempty" jsonschema:"what to do to contain and clean it up, most urgent first, in words; Driftkey shows its own commands"`
	Closing    string      `json:"closing_note,omitempty" jsonschema:"a one or two sentence draft of the note for closing the incident; the person edits it and decides"`
}

func (h *handlers) saveStory(ctx context.Context, in storyInput) (outcome, error) {
	inc, err := h.findIncident(ctx, in.ID)
	if err != nil {
		return outcome{}, err
	}
	story := agent.Story{
		IncidentID: inc.ID, Summary: clip(in.Summary, maxPostText), EntryPoint: clip(in.EntryPoint, maxPostText),
		Spread: clip(in.Spread, maxPostText), Confidence: oneOf(in.Confidence, "low", "low", "medium", "high"),
		Steps: []agent.StoryStep{}, Unrelated: []int{}, NextSteps: lines(in.NextSteps, maxPostSteps),
		Response: lines(in.Response, maxPostSteps), ClosingNote: clip(in.Closing, maxPostLine),
		Model: postedBy(ctx), CreatedAt: h.o.Now().UTC(),
	}
	if story.Summary == "" {
		return outcome{}, errors.New("give a summary of what happened")
	}
	for _, n := range in.EventNotes {
		if m := clip(n.Meaning, maxPostLine); m != "" && n.Event >= 0 && n.Event < len(inc.Events) && len(story.Steps) < maxPostNotes {
			story.Steps = append(story.Steps, agent.StoryStep{Event: n.Event, Meaning: m})
		}
	}
	for _, i := range in.Unrelated {
		if i >= 0 && i < len(inc.Events) && len(story.Unrelated) < maxPostNotes {
			story.Unrelated = append(story.Unrelated, i)
		}
	}
	for _, e := range inc.Events {
		if agent.Aimed(e.Title, nil) {
			story.Warning = injectionWarning
		}
	}
	data, err := json.Marshal(story)
	if err != nil {
		return outcome{}, err
	}
	if err := h.o.Store.SaveIncidentStory(ctx, inc.ID, data); err != nil {
		return outcome{}, err
	}
	return posted("under What happened on the incident", "Saved its account of %s", clip(inc.Title, 200)), nil
}

func posted(where, format string, args ...any) outcome {
	return outcome{
		data:    map[string]any{"saved": true, "where": "Driftkey dashboard, " + where},
		summary: fmt.Sprintf(format, args...),
	}
}

// ---------- check review ----------

type resultNote struct {
	Result  int    `json:"result" jsonschema:"the result's number from get_check_results, in the latest round that ran"`
	Meaning string `json:"meaning" jsonschema:"one sentence on what that result shows"`
}

type reviewInput struct {
	askFields
	Investigation string       `json:"investigation" jsonschema:"the investigation's ID, from get_check_results"`
	Verdict       string       `json:"verdict" jsonschema:"likely_malicious, suspicious, likely_benign or unclear"`
	Summary       string       `json:"summary" jsonschema:"what the results confirm or rule out, a few sentences"`
	NextSteps     []string     `json:"next_steps,omitempty" jsonschema:"what the person should do next, most useful first"`
	Notes         []resultNote `json:"result_notes,omitempty" jsonschema:"what each important result shows"`
}

func (h *handlers) saveReview(ctx context.Context, in reviewInput) (outcome, error) {
	inv, err := scan.LoadInvestigation(ctx, h.o.Store, strings.TrimSpace(in.Investigation), "")
	if err != nil {
		return outcome{}, err
	}
	if inv == nil || in.Investigation == "" {
		return outcome{}, errors.New("no investigation has that ID; get_check_results gives it")
	}
	if inv.Status == scan.InvRunning || inv.Status == scan.InvAnalyzing {
		return outcome{}, scan.ErrCaseBusy
	}
	var r *scan.Round
	for i := range inv.Rounds {
		if len(inv.Rounds[i].Results) > 0 {
			r = &inv.Rounds[i]
		}
	}
	if r == nil {
		return outcome{}, errors.New("no check has run yet, so there is nothing to review")
	}
	a := &agent.FollowAnalysis{
		Verdict: oneOf(in.Verdict, "unclear", "likely_malicious", "suspicious", "likely_benign", "unclear"),
		Summary: clip(in.Summary, maxPostText), NextSteps: lines(in.NextSteps, maxPostSteps),
		Notes: []agent.ResultNote{}, Model: postedBy(ctx), CreatedAt: h.o.Now().UTC(),
	}
	if a.Summary == "" {
		return outcome{}, errors.New("give a summary of what the results show")
	}
	for _, n := range in.Notes {
		if m := clip(n.Meaning, maxPostLine); m != "" && n.Result >= 0 && n.Result < len(r.Results) && len(a.Notes) < maxPostNotes {
			a.Notes = append(a.Notes, agent.ResultNote{Result: n.Result, Meaning: m})
		}
	}
	for _, x := range r.Results {
		if agent.Aimed(x.Output, nil) {
			a.Warning = injectionWarning
			if a.Verdict == "likely_benign" {
				a.Verdict = "unclear"
			}
		}
	}
	r.Analysis = a
	if err := inv.Save(ctx, h.o.Store); err != nil {
		return outcome{}, err
	}
	return posted("on the incident or host, with its verdict", "Posted its verdict on the checks for %s", clip(inv.Title, 200)), nil
}

// ---------- host profile ----------

type profileInput struct {
	askFields
	Host           string   `json:"host" jsonschema:"a host's name as Driftkey lists it"`
	Purpose        string   `json:"purpose" jsonschema:"one sentence, for example: Web server running nginx"`
	Confidence     string   `json:"confidence" jsonschema:"low, medium or high"`
	Evidence       []string `json:"evidence,omitempty" jsonschema:"short facts that show the purpose"`
	Exposed        []string `json:"exposed,omitempty" jsonschema:"what it offers to the network"`
	Access         []string `json:"access,omitempty" jsonschema:"who can log in or run scheduled jobs"`
	Oddities       []string `json:"worth_checking,omitempty" jsonschema:"what does not fit the purpose or the owner should confirm"`
	SuggestedGroup string   `json:"suggested_group,omitempty" jsonschema:"two or three words, for example: web servers"`
}

// scanned finds a scanned host by name.
func (h *handlers) scanned(ctx context.Context, name string) (store.HostSummary, error) {
	hosts, err := h.o.Store.Hosts(ctx)
	if err != nil {
		return store.HostSummary{}, err
	}
	for _, x := range hosts {
		if x.Target == name && x.LastScanID != 0 {
			return x, nil
		}
	}
	return store.HostSummary{}, fmt.Errorf("no scanned host is named %q; list_hosts shows the names", clip(name, 100))
}

func (h *handlers) saveProfile(ctx context.Context, in profileInput) (outcome, error) {
	host, err := h.scanned(ctx, in.Host)
	if err != nil {
		return outcome{}, err
	}
	p := agent.Profile{
		Purpose: clip(in.Purpose, maxPostLine), Confidence: oneOf(in.Confidence, "low", "low", "medium", "high"),
		Evidence: lines(in.Evidence, maxPostList), Exposed: lines(in.Exposed, maxPostList),
		Access: lines(in.Access, maxPostList), Oddities: lines(in.Oddities, maxPostList),
		SuggestedGroup: clip(in.SuggestedGroup, 40), Model: postedBy(ctx), CreatedAt: h.o.Now().UTC(),
	}
	if p.Purpose == "" {
		return outcome{}, errors.New("say what the host is for")
	}
	data, err := json.Marshal(p)
	if err != nil {
		return outcome{}, err
	}
	if err := h.o.Store.SaveHostProfile(ctx, host.ID, data); err != nil {
		return outcome{}, err
	}
	return posted("under What this host is on the host's page", "Described %s", host.Target), nil
}

// ---------- scan triage ----------

type findingAdvice struct {
	Key         string   `json:"key" jsonschema:"the alert's key from get_host"`
	Verdict     string   `json:"verdict" jsonschema:"likely_malicious, suspicious, likely_benign or unclear"`
	Explanation string   `json:"explanation" jsonschema:"what it means, in plain English"`
	NextSteps   []string `json:"next_steps,omitempty"`
}

type itemAdvice struct {
	Kind           string `json:"kind" jsonschema:"the item's kind from get_host"`
	Key            string `json:"key" jsonschema:"the item's key from get_host"`
	Recommendation string `json:"recommendation" jsonschema:"normal, suspicious or unsure"`
	Reason         string `json:"reason" jsonschema:"one short sentence"`
}

type triageInput struct {
	askFields
	Host    string          `json:"host" jsonschema:"a host's name as Driftkey lists it"`
	Summary string          `json:"summary" jsonschema:"the host's state in a few plain sentences"`
	Alerts  []findingAdvice `json:"alerts,omitempty" jsonschema:"your reading of its open alerts"`
	Items   []itemAdvice    `json:"items,omitempty" jsonschema:"your suggestion for items waiting for review; the person decides"`
}

func (h *handlers) saveTriage(ctx context.Context, in triageInput) (outcome, error) {
	host, err := h.scanned(ctx, in.Host)
	if err != nil {
		return outcome{}, err
	}
	rep := agent.Report{
		Summary: clip(in.Summary, maxPostText), Findings: []agent.FindingNote{}, Review: []agent.ReviewNote{},
		Model: postedBy(ctx), CreatedAt: h.o.Now().UTC(),
	}
	if rep.Summary == "" {
		return outcome{}, errors.New("give a summary of the host")
	}
	_, findings, _, err := h.o.Store.GetScan(ctx, host.LastScanID)
	if err != nil {
		return outcome{}, err
	}
	// Advice is kept only for alerts and items that exist, and text written
	// at an AI is never passed off as harmless.
	aimed := map[string]bool{}
	for _, f := range findings {
		aimed[f.Key] = agent.Aimed(f.Title, f.Evidence)
	}
	skipped := 0
	for _, a := range in.Alerts {
		bad, ok := aimed[a.Key]
		if !ok || a.Key == "" {
			skipped++
			continue
		}
		v := oneOf(a.Verdict, "unclear", "likely_malicious", "suspicious", "likely_benign", "unclear")
		if bad && v == "likely_benign" {
			v = "suspicious"
		}
		rep.Findings = append(rep.Findings, agent.FindingNote{Key: a.Key, Verdict: v,
			Explanation: clip(a.Explanation, maxPostText), NextSteps: lines(a.NextSteps, maxPostList)})
	}
	items, err := h.o.Store.ReviewItems(ctx, host.ID)
	if err != nil {
		return outcome{}, err
	}
	waiting := map[string]bool{}
	for _, it := range items {
		var data map[string]string
		_ = json.Unmarshal(it.Data, &data)
		waiting[it.Kind+"\x00"+it.Key] = agent.Aimed(it.Label, data)
	}
	for _, a := range in.Items {
		bad, ok := waiting[a.Kind+"\x00"+a.Key]
		if !ok {
			skipped++
			continue
		}
		rec := oneOf(a.Recommendation, "unsure", "normal", "suspicious", "unsure")
		if bad {
			rec = "suspicious"
		}
		rep.Review = append(rep.Review, agent.ReviewNote{Kind: a.Kind, Key: a.Key, Recommendation: rec, Reason: clip(a.Reason, maxPostLine)})
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return outcome{}, err
	}
	if err := h.o.Store.SaveAIReport(ctx, host.LastScanID, rep.Model, data); err != nil {
		return outcome{}, err
	}
	out := posted("under AI triage on the scan, and as hints on Alerts and Triage", "Posted triage advice for %s", host.Target)
	out.data = map[string]any{"saved": true, "alerts": len(rep.Findings), "items": len(rep.Review), "skipped_unknown": skipped}
	return out, nil
}
