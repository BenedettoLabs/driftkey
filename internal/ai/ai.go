// Package ai talks to the language model the user configured. It knows
// nothing about hosts or findings: callers pass a system prompt and a user
// message, and get text back. Two adapters cover nearly every model:
// Anthropic's Messages API and any OpenAI-compatible chat endpoint
// (OpenAI, Ollama, LM Studio, vLLM, OpenRouter...).
package ai

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/config"
)

// Request is one model call.
type Request struct {
	System    string
	User      string
	MaxTokens int
	// JSON asks for a reply that is one JSON object. Only Ollama enforces it;
	// a small local model can otherwise stop before the closing brace.
	JSON bool
}

// Provider is any chat model.
type Provider interface {
	Complete(ctx context.Context, req Request) (string, error)
	// Name is "<provider>/<model>", for reports.
	Name() string
}

// ErrNotConfigured means the config has no ai.provider.
var ErrNotConfigured = errors.New("no AI provider configured: run `driftkey init` or set ai.provider in the config file")

// ErrTruncated means the answer hit the length limit and was cut off. What
// there is of it may come with the error.
var ErrTruncated = errors.New("the AI's answer was cut off before it finished")

// ErrRefused means the model declined to answer.
var ErrRefused = errors.New("the model declined to answer")

// Default models per provider when ai.model is empty.
const (
	DefaultAnthropicModel = "claude-opus-5-5"
	DefaultOpenAIModel    = "gpt-4o-mini"
	DefaultOpenAIBaseURL  = "https://api.openai.com/v1"
)

// timeout bounds one model call.
const timeout = 3 * time.Minute

// localTimeout bounds one call to a model on the person's own computer, which
// can need several minutes for a host with many changes.
const localTimeout = 9 * time.Minute

// New builds the provider the config names.
func New(c config.AI) (Provider, error) {
	key := ""
	if c.APIKeyEnv != "" {
		key = strings.TrimSpace(os.Getenv(c.APIKeyEnv))
		if key == "" {
			return nil, fmt.Errorf("ai.api_key_env names %s, but that environment variable is empty", c.APIKeyEnv)
		}
	}
	switch c.Provider {
	case "":
		return nil, ErrNotConfigured
	case "anthropic":
		model := orDefault(c.Model, DefaultAnthropicModel)
		return newAnthropic(c.BaseURL, model, key), nil
	case "openai":
		model := orDefault(c.Model, DefaultOpenAIModel)
		base := strings.TrimRight(orDefault(c.BaseURL, DefaultOpenAIBaseURL), "/")
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			return nil, fmt.Errorf("ai.base_url must start with http:// or https://, got %q", base)
		}
		return &openAI{base: base, model: model, key: key, native: strings.Contains(base, ":11434")}, nil
	}
	return nil, fmt.Errorf("unknown ai.provider %q (use anthropic or openai)", c.Provider)
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return strings.TrimSpace(v)
}
