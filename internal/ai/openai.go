package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// openAI talks to any OpenAI-compatible /chat/completions endpoint.
type openAI struct {
	base, model, key string
	client           *http.Client
	native           bool // base URL is Ollama's: use its native API
}

func (p *openAI) Name() string { return "openai/" + p.model }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// OllamaContext is the context window asked of Ollama. Its default (4096
// tokens) cuts off the answer for a scan with a handful of findings.
const OllamaContext = 16384

// isOllama reports a base URL on Ollama's port. Its OpenAI-compatible
// endpoint ignores the context size, so Driftkey uses its native API there.
func (p *openAI) isOllama() bool { return p.native }

// ContextLimit is the context window in tokens, when Driftkey knows it.
func (p *openAI) ContextLimit() int {
	if p.native {
		return OllamaContext
	}
	return 0
}

func (p *openAI) Complete(ctx context.Context, req Request) (string, error) {
	if p.isOllama() {
		ctx, cancel := context.WithTimeout(ctx, localTimeout)
		defer cancel()
		return p.ollama(ctx, req)
	}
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
	// Repeatable answers: the same scan should get the same advice.
	body["temperature"] = 0
	body["seed"] = 7
	raw, err := p.post(ctx, p.base+"/chat/completions", body)
	if err != nil {
		return "", err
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
	if ch.FinishReason == "length" {
		return ch.Message.Content, ErrTruncated
	}
	return ch.Message.Content, nil
}

// ollama calls Ollama's native /api/chat with a larger context window.
func (p *openAI) ollama(ctx context.Context, req Request) (string, error) {
	base := strings.TrimSuffix(p.base, "/v1")
	options := map[string]any{"temperature": 0, "seed": 7, "num_ctx": OllamaContext}
	if req.MaxTokens > 0 {
		// Without a limit, a small model that starts to repeat itself writes
		// until the call times out. A model that thinks first spends part of
		// the limit on that.
		options["num_predict"] = max(req.MaxTokens, 4096)
	}
	body := map[string]any{
		"model": p.model,
		"messages": []chatMessage{
			{Role: "system", Content: req.System},
			{Role: "user", Content: req.User},
		},
		"stream":  false,
		"options": options,
	}
	if req.JSON {
		body["format"] = "json"
	}
	raw, err := p.post(ctx, base+"/api/chat", body)
	if err != nil {
		return "", err
	}
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason string `json:"done_reason"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("ollama: bad response: %w", err)
	}
	if out.DoneReason == "length" {
		return out.Message.Content, ErrTruncated
	}
	return out.Message.Content, nil
}

// post sends a JSON body and returns the 2xx response body.
func (p *openAI) post(ctx context.Context, url string, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, err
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
		if ctx.Err() == nil && isUnreachable(err) {
			hint := ""
			if p.isOllama() {
				hint = " Is Ollama running? Start it with: ollama serve"
			}
			return nil, fmt.Errorf("could not reach the AI at %s.%s", p.base, hint)
		}
		return nil, fmt.Errorf("openai: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("openai: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("openai: HTTP %d: %s", resp.StatusCode, firstLine(strings.TrimSpace(string(raw))))
	}
	return raw, nil
}

// isUnreachable reports a refused connection or an unknown host.
func isUnreachable(err error) bool {
	var op *net.OpError
	var dns *net.DNSError
	return errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &dns) || (errors.As(err, &op) && op.Op == "dial")
}
