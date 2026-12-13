package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// openAI talks to any OpenAI-compatible /chat/completions endpoint.
type openAI struct {
	base, model, key string
	client           *http.Client
}

func (p *openAI) Name() string { return "openai/" + p.model }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (p *openAI) Complete(ctx context.Context, req Request) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body := map[string]any{
		"model": p.model,
		"messages": []chatMessage{
			{Role: "system", Content: req.System},
			{Role: "user", Content: req.User},
		},
	}
	if req.MaxTokens > 0 {
		body["max_tokens"] = req.MaxTokens
	}
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+"/chat/completions", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	hr.Header.Set("Content-Type", "application/json")
	if p.key != "" {
		hr.Header.Set("Authorization", "Bearer "+p.key)
	}
	c := p.client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(hr)
	if err != nil {
		return "", fmt.Errorf("openai: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", fmt.Errorf("openai: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("openai: HTTP %d: %s", resp.StatusCode, firstLine(strings.TrimSpace(string(raw))))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("openai: bad response: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("openai: response has no choices")
	}
	ch := out.Choices[0]
	if ch.Message.Refusal != "" || ch.FinishReason == "content_filter" {
		return "", ErrRefused
	}
	return ch.Message.Content, nil
}
