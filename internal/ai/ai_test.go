package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/config"
)

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"mysql -uroot -pS3cretPass db":                     "mysql -uroot -p[REDACTED] db",
		"curl -H 'Authorization: Bearer abcdefghijklmnop'": "curl -H 'Authorization: Bearer [REDACTED]'",
		"DB_PASSWORD=hunter22 ./run":                       "DB_PASSWORD=[REDACTED] ./run",
		"app --api-key sk-abcdefghijklmnopqrstuvwx":        "app --api-key [REDACTED KEY]",
		"git clone https://bob:pa55w0rd@example.com/r":     "git clone https://bob:[REDACTED]@example.com/r",
		"export AWS=AKIAABCDEFGHIJKLMNOP":                  "export AWS=[REDACTED AWS KEY]",
		"token: ghp_abcdefghijklmnopqrstuvwxyz0123456789":  "token: [REDACTED TOKEN]",
		"cat /home/deploy/.ssh/authorized_keys":            "cat /home/deploy/.ssh/authorized_keys",
		"/usr/sbin/sshd -D -p 22":                          "/usr/sbin/sshd -D -p 22",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
	pk := "x -----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY----- y"
	if got := Redact(pk); got != "x [REDACTED PRIVATE KEY] y" {
		t.Errorf("private key: %q", got)
	}
}

func TestNew(t *testing.T) {
	if _, err := New(config.AI{}); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("empty provider: %v", err)
	}
	if _, err := New(config.AI{Provider: "openai", APIKeyEnv: "DRIFTKEY_TEST_UNSET_KEY"}); err == nil {
		t.Error("empty key env accepted")
	}
	if _, err := New(config.AI{Provider: "openai", BaseURL: "file:///etc"}); err == nil {
		t.Error("bad base URL accepted")
	}
	p, err := New(config.AI{Provider: "anthropic"})
	if err != nil || p.Name() != "anthropic/"+DefaultAnthropicModel {
		t.Errorf("anthropic default: %v %v", p, err)
	}
}

func TestUnreachable(t *testing.T) {
	p, _ := New(config.AI{Provider: "openai", BaseURL: "http://127.0.0.1:1/v1"})
	_, err := p.Complete(context.Background(), Request{User: "x"})
	if err == nil || !strings.Contains(err.Error(), "could not reach the AI at http://127.0.0.1:1/v1") {
		t.Errorf("err = %v", err)
	}
}

func TestOpenAI(t *testing.T) {
	var got struct {
		Model       string        `json:"model"`
		Messages    []chatMessage `json:"messages"`
		Temperature *float64      `json:"temperature"`
		Seed        *int          `json:"seed"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "bad request", 400)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got.Messages[1].Content == "refuse" {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","refusal":"no"},"finish_reason":"stop"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"hello"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()
	t.Setenv("DK_TEST_KEY", "k")
	p, err := New(config.AI{Provider: "openai", BaseURL: srv.URL + "/v1/", Model: "llama3.1", APIKeyEnv: "DK_TEST_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.Complete(context.Background(), Request{System: "sys", User: "hi"})
	if err != nil || out != "hello" {
		t.Fatalf("Complete = %q, %v", out, err)
	}
	if got.Model != "llama3.1" || got.Messages[0].Role != "system" || got.Messages[0].Content != "sys" {
		t.Errorf("request = %+v", got)
	}
	if got.Temperature == nil || *got.Temperature != 0 || got.Seed == nil {
		t.Error("request not pinned to temperature 0 with a seed")
	}
	if _, err := p.Complete(context.Background(), Request{User: "refuse"}); !errors.Is(err, ErrRefused) {
		t.Errorf("refusal: %v", err)
	}
	bad, _ := New(config.AI{Provider: "openai", BaseURL: srv.URL + "/nope"})
	if _, err := bad.Complete(context.Background(), Request{User: "x"}); err == nil || !strings.Contains(err.Error(), "HTTP 4") {
		t.Errorf("HTTP error: %v", err)
	}
}

func TestOllamaNative(t *testing.T) {
	var got struct {
		Model   string         `json:"model"`
		Stream  bool           `json:"stream"`
		Options map[string]any `json:"options"`
		Format  string         `json:"format"`
	}
	reason := "stop"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.Error(w, "not found", 404)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"hi"},"done":true,"done_reason":"` + reason + `"}`))
	}))
	defer srv.Close()
	p := &openAI{base: srv.URL + "/v1", model: "llama3.1:8b", native: true}
	out, err := p.Complete(context.Background(), Request{System: "s", User: "u", MaxTokens: 700})
	if err != nil || out != "hi" {
		t.Fatalf("Complete = %q, %v", out, err)
	}
	if got.Options["num_predict"] != float64(4096) {
		t.Errorf("no limit on the answer: %v", got.Options)
	}
	if got.Model != "llama3.1:8b" || got.Stream || got.Options["num_ctx"] != float64(OllamaContext) || got.Options["temperature"] != float64(0) {
		t.Errorf("request = %+v", got)
	}
	if got.Format != "" {
		t.Errorf("plain request asked for format %q", got.Format)
	}
	if _, err := p.Complete(context.Background(), Request{User: "u", JSON: true}); err != nil || got.Format != "json" {
		t.Errorf("JSON request: format %q, %v", got.Format, err)
	}
	if p.ContextLimit() != OllamaContext {
		t.Error("no context limit")
	}
	reason = "length"
	if out, err := p.Complete(context.Background(), Request{User: "u"}); out != "hi" || !errors.Is(err, ErrTruncated) {
		t.Errorf("cut-off answer: %q %v", out, err)
	}
	q, _ := New(config.AI{Provider: "openai", BaseURL: "http://localhost:11434/v1"})
	if !q.(*openAI).native {
		t.Error("Ollama URL not detected")
	}
}
