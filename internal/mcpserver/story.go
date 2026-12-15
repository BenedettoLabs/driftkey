package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/agent"
)

// An assistant may post its account of an incident, which the dashboard shows
// under "What happened", credited to it. It is advice like the built-in AI's
// story: it changes no alert, item or incident.

const (
	maxStoryText  = 3000
	maxStorySteps = 10
)

type storyInput struct {
	askFields
	ID         string   `json:"id" jsonschema:"the incident's ID, or at least its first 4 characters"`
	Summary    string   `json:"summary" jsonschema:"what most likely happened, in plain English, a few sentences"`
	EntryPoint string   `json:"how_it_started,omitempty" jsonschema:"how it started, or that the data does not show it"`
	Spread     string   `json:"how_it_spread,omitempty" jsonschema:"how it spread between hosts, if it did"`
	NextSteps  []string `json:"what_to_check_first,omitempty" jsonschema:"the first things the person should check, most useful first"`
	Confidence string   `json:"confidence" jsonschema:"low, medium or high"`
}

func (h *handlers) saveStory(ctx context.Context, in storyInput) (outcome, error) {
	inc, err := h.findIncident(ctx, in.ID)
	if err != nil {
		return outcome{}, err
	}
	by := "AI assistant"
	if c := clientFrom(ctx); c != "" {
		by = "AI assistant (" + clip(c, 60) + ")"
	}
	story := agent.Story{
		IncidentID: inc.ID, Summary: clip(in.Summary, maxStoryText), EntryPoint: clip(in.EntryPoint, maxStoryText),
		Spread: clip(in.Spread, maxStoryText), Confidence: strings.ToLower(strings.TrimSpace(in.Confidence)),
		Steps: []agent.StoryStep{}, Unrelated: []int{}, NextSteps: []string{}, Model: by, CreatedAt: h.o.Now().UTC(),
	}
	if story.Summary == "" {
		return outcome{}, errors.New("give a summary of what happened")
	}
	switch story.Confidence {
	case "low", "medium", "high":
	default:
		story.Confidence = "low"
	}
	for _, s := range in.NextSteps {
		if s = clip(s, 500); s != "" && len(story.NextSteps) < maxStorySteps {
			story.NextSteps = append(story.NextSteps, s)
		}
	}
	data, err := json.Marshal(story)
	if err != nil {
		return outcome{}, err
	}
	if err := h.o.Store.SaveIncidentStory(ctx, inc.ID, data); err != nil {
		return outcome{}, err
	}
	return outcome{
		data:    map[string]any{"saved": true, "where": "Driftkey dashboard, under What happened on the incident"},
		summary: fmt.Sprintf("Saved its account of %s", clip(inc.Title, 200)),
	}, nil
}
