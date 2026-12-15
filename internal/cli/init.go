package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/config"
)

type initOpts struct {
	provider, model, baseURL, keyEnv string
	noTest                           bool
}

// aiPresets are the choices `driftkey init` offers.
var aiPresets = []struct {
	label string
	ai    config.AI
	note  string
}{
	{"Ollama on this computer (free, private; install from ollama.com and run `ollama pull llama3.1:8b`)",
		config.AI{Provider: "openai", BaseURL: "http://localhost:11434/v1", Model: "llama3.1:8b", Redact: true}, ""},
	{"Claude (Anthropic API; best results)",
		config.AI{Provider: "anthropic", Model: ai.DefaultAnthropicModel, Redact: true},
		"Sign in with `ant auth login`, or set ANTHROPIC_API_KEY in your shell."},
	{"OpenAI (API key in OPENAI_API_KEY)",
		config.AI{Provider: "openai", BaseURL: ai.DefaultOpenAIBaseURL, Model: ai.DefaultOpenAIModel, APIKeyEnv: "OPENAI_API_KEY", Redact: true}, ""},
	{"Another OpenAI-compatible server (LM Studio, vLLM, OpenRouter...)",
		config.AI{Provider: "openai", Redact: true}, ""},
	{"No AI for now", config.AI{}, ""},
}

func newInitCmd(g *globalOpts) *cobra.Command {
	o := &initOpts{}
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Choose the AI model Driftkey uses and test it",
		Long: "Write the ai: section of the config file (other settings are kept) and send the model a\n" +
			"short test message. API keys are never written to the file: the config names the\n" +
			"environment variable that holds the key.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := g.configPath
			if path == "" {
				p, err := config.DefaultPath()
				if err != nil {
					return err
				}
				path = p
			}
			return runInit(cmd.Context(), path, cmd.InOrStdin(), cmd.OutOrStdout(), *o)
		},
	}
	cmd.Flags().StringVar(&o.provider, "provider", "", "anthropic or openai (skips the questions)")
	cmd.Flags().StringVar(&o.model, "model", "", "model name")
	cmd.Flags().StringVar(&o.baseURL, "base-url", "", "API base URL (OpenAI-compatible servers)")
	cmd.Flags().StringVar(&o.keyEnv, "api-key-env", "", "environment variable that holds the API key")
	cmd.Flags().BoolVar(&o.noTest, "no-test", false, "do not send a test message")
	return cmd
}

func runInit(ctx context.Context, path string, in io.Reader, out io.Writer, o initOpts) error {
	sc := bufio.NewScanner(in)
	ask := func(q, def string) string {
		if def != "" {
			fmt.Fprintf(out, "%s [%s]: ", q, def)
		} else {
			fmt.Fprintf(out, "%s: ", q)
		}
		if !sc.Scan() {
			return def
		}
		if v := strings.TrimSpace(sc.Text()); v != "" {
			return v
		}
		return def
	}

	var c config.AI
	if o.provider != "" {
		c = config.AI{Provider: o.provider, Model: o.model, BaseURL: o.baseURL, APIKeyEnv: o.keyEnv, Redact: true}
	} else {
		fmt.Fprintln(out, "Which AI should explain scan results and suggest triage answers?")
		for i, p := range aiPresets {
			fmt.Fprintf(out, "  %d) %s\n", i+1, p.label)
		}
		n := 0
		for n < 1 || n > len(aiPresets) {
			if _, err := fmt.Sscan(ask("Choice", "1"), &n); err != nil {
				n = 0
			}
		}
		p := aiPresets[n-1]
		c = p.ai
		if c.Provider != "" {
			if c.Provider == "openai" {
				c.BaseURL = ask("API base URL", c.BaseURL)
			}
			c.Model = ask("Model", c.Model)
			if c.Provider == "openai" && !strings.Contains(c.BaseURL, "localhost") && !strings.Contains(c.BaseURL, "127.0.0.1") {
				c.APIKeyEnv = ask("Environment variable holding the API key", c.APIKeyEnv)
			}
			if p.note != "" {
				fmt.Fprintln(out, p.note)
			}
		}
	}
	if c.Provider != "" && c.Provider != "anthropic" && c.Provider != "openai" {
		return fmt.Errorf("--provider must be anthropic or openai")
	}
	if err := writeAIConfig(path, c); err != nil {
		return err
	}
	fmt.Fprintf(out, "Saved the AI settings to %s\n", path)
	fmt.Fprintln(out, "A model chosen under Settings in the dashboard takes precedence; \"Use the config file\" there switches back.")
	if c.Provider == "" {
		fmt.Fprintln(out, "AI is off. Run `driftkey init` again to turn it on.")
		return nil
	}
	if o.noTest {
		return nil
	}
	p, err := newProvider(c)
	if err != nil {
		return fmt.Errorf("saved, but the settings do not work yet: %w", err)
	}
	fmt.Fprintf(out, "Sending a test message to %s...\n", p.Name())
	tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	reply, err := p.Complete(tctx, ai.Request{System: "You are a connectivity test.", User: "Reply with the single word OK.", MaxTokens: 1024})
	if err != nil {
		return fmt.Errorf("saved, but the test message failed: %w", err)
	}
	fmt.Fprintf(out, "It works. The model replied: %s\n", firstWords(reply, 12))
	return nil
}

func firstWords(s string, n int) string {
	f := strings.Fields(s)
	if len(f) > n {
		f = append(f[:n], "…")
	}
	return strings.Join(f, " ")
}

// writeAIConfig sets the ai: section of the YAML file at path, keeping
// everything else (comments included) as it is.
func writeAIConfig(path string, c config.AI) error {
	path = config.ExpandHome(path)
	var doc yaml.Node
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: the top level is not a mapping", path)
	}
	var val yaml.Node
	if err := val.Encode(c); err != nil {
		return err
	}
	replaced := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "ai" {
			root.Content[i+1] = &val
			replaced = true
		}
	}
	if !replaced {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "ai"}, &val)
	}
	outData, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	cfg := config.Default()
	if err := yaml.Unmarshal(outData, cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, outData, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
