// Package cli wires Driftkey's command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/config"
)

// Set at build time with -ldflags "-X github.com/BenedettoLabs/driftkey/internal/cli.version=...".
var (
	version = "dev"
	commit  = "none"
)

type globalOpts struct {
	configPath string
}

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	root := newRootCmd()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func newRootCmd() *cobra.Command {
	opts := &globalOpts{}
	root := &cobra.Command{
		Use:           "driftkey",
		Short:         "Agentless, on-demand host triage",
		Long:          "Driftkey connects to a host over SSH, runs read-only checks for attacker behavior,\ncompares the host to its baseline, and explains what changed.",
		Version:       fmt.Sprintf("%s (%s)", version, commit),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("driftkey {{.Version}}\n")
	root.PersistentFlags().StringVar(&opts.configPath, "config", "", "config file (default ~/.config/driftkey/config.yaml)")

	root.AddCommand(newScanCmd(opts), newUICmd(opts), newVersionCmd())
	return root
}

func (o *globalOpts) load() (*config.Config, error) {
	path := o.configPath
	if path == "" {
		p, err := config.DefaultPath()
		if err != nil {
			return nil, err
		}
		path = p
		cfg, err := config.Load(path)
		if errors.Is(err, os.ErrNotExist) {
			return config.Default(), nil
		}
		return cfg, err
	}
	return config.Load(path)
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the Driftkey version",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "driftkey %s (%s)\n", version, commit)
		},
	}
}
