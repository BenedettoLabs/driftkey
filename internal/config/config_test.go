package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadOverridesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "scan:\n  timeout: 30s\n  sudo: never\nai:\n  provider: openai\n  base_url: http://localhost:11434/v1\n  model: llama3.1\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Scan.Timeout != 30*time.Second || cfg.Scan.Sudo != "never" {
		t.Errorf("scan = %+v", cfg.Scan)
	}
	if cfg.AI.Provider != "openai" || !cfg.AI.Redact {
		t.Errorf("ai = %+v (redact should keep its default)", cfg.AI)
	}
	if len(cfg.SSH.ConfigFiles) != 1 {
		t.Errorf("ssh defaults lost: %+v", cfg.SSH)
	}
}

func TestLoadRejectsBadValues(t *testing.T) {
	for _, yaml := range []string{"scan:\n  sudo: maybe\n", "ai:\n  provider: gemini-native\n", "scan:\n  timeout: -1s\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("Load(%q) succeeded, want error", yaml)
		}
	}
}

func TestExpandHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	if got := ExpandHome("~/x/y"); got != filepath.Join(home, "x/y") {
		t.Errorf("ExpandHome = %q", got)
	}
	if got := ExpandHome("/abs/~/p"); got != "/abs/~/p" {
		t.Errorf("ExpandHome changed absolute path: %q", got)
	}
}
