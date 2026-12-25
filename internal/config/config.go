// Package config loads Driftkey's YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the user's Driftkey configuration.
type Config struct {
	SSH   SSH   `yaml:"ssh"`
	Scan  Scan  `yaml:"scan"`
	Store Store `yaml:"store"`
	AI    AI    `yaml:"ai"`
	// Alerts sends word of new findings from scheduled scans.
	Alerts Alerts `yaml:"alerts"`
	MCP    MCP    `yaml:"mcp"`
	// Warnings names the keys of the file that Driftkey does not know.
	Warnings []string `yaml:"-"`
}

// MCP configures `driftkey mcp`, the server AI assistants connect to.
type MCP struct {
	// SaveAnswers is "auto" (assistants are asked to save every answer
	// that uses Driftkey's data, so it shows on the Assistant page) or
	// "on_request" (only when the person asks them to).
	SaveAnswers string `yaml:"save_answers"`
}

// SSH controls how targets are reached.
type SSH struct {
	// ConfigFiles are OpenSSH client config files (globs allowed) used to resolve host aliases.
	ConfigFiles []string `yaml:"config_files"`
	// KnownHosts is Driftkey's own pinned host key file.
	KnownHosts string `yaml:"known_hosts"`
}

// Scan holds scan defaults.
type Scan struct {
	Timeout time.Duration `yaml:"timeout"`
	// Sudo is "auto" (use passwordless sudo if available), "always" or "never".
	Sudo string `yaml:"sudo"`
	// MemoryChecks turns the process memory checks (P6 to P8) on or off. They
	// read /proc for every process and cost well under a second per hundred.
	MemoryChecks bool `yaml:"memory_checks"`
	// SUIDSearch turns the search of the file systems for set-user-id
	// programs (A3) on or off. It is the slowest step on a big disk.
	SUIDSearch bool `yaml:"suid_search"`
	// PackageCheck turns the comparison of installed programs with their
	// packages (S8) on or off. It reads every program and library once.
	PackageCheck bool `yaml:"package_check"`
}

// Store configures the local database.
type Store struct {
	Path      string `yaml:"path"`
	Retention string `yaml:"retention"`
}

// AI configures the model provider (used from milestone 5).
type AI struct {
	Provider  string `yaml:"provider"` // anthropic | openai
	BaseURL   string `yaml:"base_url"`
	Model     string `yaml:"model"`
	APIKeyEnv string `yaml:"api_key_env"`
	Redact    bool   `yaml:"redact"`
}

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		SSH: SSH{
			ConfigFiles: []string{"~/.ssh/config"},
			KnownHosts:  "~/.local/share/driftkey/known_hosts",
		},
		Scan:  Scan{Timeout: 120 * time.Second, Sudo: "auto", MemoryChecks: true, SUIDSearch: true, PackageCheck: true},
		Store: Store{Path: "~/.local/share/driftkey/driftkey.db", Retention: "90d"},
		AI:    AI{Redact: true},
		MCP:   MCP{SaveAnswers: "auto"},
	}
}

// DefaultPath is ~/.config/driftkey/config.yaml.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "driftkey", "config.yaml"), nil
}

// Load reads a config file on top of the defaults.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(ExpandHome(path))
	if err != nil {
		return nil, err
	}
	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	cfg.Warnings = unknownKeys(data)
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// unknownField is how yaml.v3 reports a key that has no field.
var unknownField = regexp.MustCompile(`^line (\d+): field (.*) not found in type `)

// unknownKeys names the keys nothing reads, such as a misspelled one. They
// are not an error, so an older Driftkey still reads a newer file.
func unknownKeys(data []byte) []string {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var te *yaml.TypeError
	if !errors.As(dec.Decode(Default()), &te) {
		return nil
	}
	var out []string
	for _, e := range te.Errors {
		if m := unknownField.FindStringSubmatch(e); m != nil {
			out = append(out, fmt.Sprintf("unknown key %q on line %s is ignored", m[2], m[1]))
		}
	}
	return out
}

func (c *Config) validate() error {
	if err := c.Alerts.validate(); err != nil {
		return err
	}
	switch c.Scan.Sudo {
	case "auto", "always", "never":
	default:
		return fmt.Errorf("scan.sudo must be auto, always or never, got %q", c.Scan.Sudo)
	}
	if c.Scan.Timeout <= 0 {
		return fmt.Errorf("scan.timeout must be positive")
	}
	switch c.MCP.SaveAnswers {
	case "auto", "on_request":
	default:
		return fmt.Errorf("mcp.save_answers must be auto or on_request, got %q", c.MCP.SaveAnswers)
	}
	switch c.AI.Provider {
	case "", "anthropic", "openai":
	default:
		return fmt.Errorf("ai.provider must be anthropic or openai, got %q", c.AI.Provider)
	}
	return nil
}

// ExpandHome replaces a leading ~ with the user's home directory.
func ExpandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~"))
}
