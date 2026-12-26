package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/ai"
)

// local asks Ollama as Driftkey does, but with a context window of the
// caller's choice. The window decides how much memory the model takes, and
// Driftkey's own does not fit every computer next to other work. With a
// smaller one Driftkey sends fewer records, so the scores are, if anything,
// lower than they would be.
type local struct {
	base, model string
	window      int
}

func (l *local) Name() string { return fmt.Sprintf("openai/%s (context %d)", l.model, l.window) }

func (l *local) ContextLimit() int { return l.window }

func (l *local) Complete(ctx context.Context, r ai.Request) (string, error) {
	body := map[string]any{"model": l.model, "stream": false,
		// A fresh start for each question: after a long prompt the next one
		// can hang, and between questions the memory is free for others.
		"keep_alive": 0,
		"messages":   []map[string]string{{"role": "system", "content": r.System}, {"role": "user", "content": r.User}},
		"options":    map[string]any{"temperature": 0, "seed": 7, "num_ctx": l.window, "num_predict": r.MaxTokens}}
	if r.JSON {
		body["format"] = "json"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(l.base, "/v1")+"/api/chat", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason string `json:"done_reason"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	if out.Error != "" || resp.StatusCode != http.StatusOK {
		return "", errors.New("ollama: " + out.Error)
	}
	if out.DoneReason == "length" {
		return out.Message.Content, ai.ErrTruncated
	}
	return out.Message.Content, nil
}
