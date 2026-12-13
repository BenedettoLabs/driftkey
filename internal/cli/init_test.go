package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
)

func TestInitKeepsOtherSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := "# my settings\nscan:\n  sudo: never # keep\nai:\n  provider: openai\n  model: old\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Choice 2 (Claude), default model.
	if err := runInit(context.Background(), path, strings.NewReader("2\n\n"), &out, initOpts{noTest: true}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "# my settings") || !strings.Contains(string(data), "# keep") {
		t.Errorf("comments lost:\n%s", data)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Scan.Sudo != "never" || cfg.AI.Provider != "anthropic" || cfg.AI.Model != ai.DefaultAnthropicModel || !cfg.AI.Redact {
		t.Errorf("config = %+v", cfg)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode())
	}
}

func TestInitNewFileAndTest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "config.yaml")
	old := newProvider
	t.Cleanup(func() { newProvider = old })
	newProvider = func(config.AI) (ai.Provider, error) { return fakeAI{reply: "OK"}, nil }
	var out bytes.Buffer
	if err := runInit(context.Background(), path, strings.NewReader("1\n\n\n"), &out, initOpts{}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AI.Provider != "openai" || cfg.AI.BaseURL != "http://localhost:11434/v1" || cfg.AI.APIKeyEnv != "" {
		t.Errorf("ollama config = %+v", cfg.AI)
	}
	if !strings.Contains(out.String(), "It works. The model replied: OK") {
		t.Errorf("out = %s", out.String())
	}
}
