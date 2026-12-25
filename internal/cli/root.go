// Package cli wires Driftkey's command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/config"
)

// Set at build time with -ldflags "-X github.com/BenedettoLabs/driftkey/internal/cli.version=...".
var (
	version = "dev"
	commit  = "none"
)

// A build made by `go install` has no -ldflags, but Go records the version.
func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
}

// versionString leaves the commit out when the build did not record one.
func versionString() string {
	if commit == "none" {
		return version
	}
	return fmt.Sprintf("%s (%s)", version, commit)
}

type globalOpts struct {
	configPath string
	storePath  string
}

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx = store.WithActor(ctx, mcpserver.LocalUser())

	root := newRootCmd()
	if err := root.ExecuteContext(ctx); err != nil {
		var ec exitCode
		if errors.As(err, &ec) {
			return int(ec)
		}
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
		Version:       versionString(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("driftkey {{.Version}}\n")
	root.PersistentFlags().StringVar(&opts.configPath, "config", "", "config file (default ~/.config/driftkey/config.yaml)")

	root.PersistentFlags().StringVar(&opts.storePath, "store", "", "database file (default from config store.path; env DRIFTKEY_STORE)")

	root.AddCommand(newScanCmd(opts), newCollectScriptCmd(), newImportCmd(opts), newUICmd(opts), newDemoCmd(), newTriageCmd(opts), newBaselineCmd(opts), newHostsCmd(opts), newExplainCmd(opts), newInitCmd(opts), newSetupCmd(), newWatchCmd(opts), newAlertsCmd(opts), newIncidentsCmd(opts), newBriefingCmd(opts), newInvestigateCmd(opts), newAskCmd(opts), newSweepCmd(opts), newHuntCmd(opts), newMCPCmd(opts), newVersionCmd())
	return root
}

// OpenStore loads the config and opens the database as the commands do, for a
// program that embeds Driftkey. Empty paths mean the usual ones.
func OpenStore(ctx context.Context, configPath, storePath string) (*config.Config, *store.Store, error) {
	cfg, err := (&globalOpts{configPath: configPath, storePath: storePath}).load()
	if err != nil {
		return nil, nil, err
	}
	st, err := openStoreKeeping(ctx, cfg)
	return cfg, st, err
}

// Version is the version the command line reports.
func Version() string { return versionString() }

// load reads the config and applies the --store flag and DRIFTKEY_STORE
// override to store.path.
func (o *globalOpts) load() (*config.Config, error) {
	cfg, err := o.loadFile()
	if err != nil {
		return nil, err
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(os.Stderr, "Warning: config file: %s\n", w)
	}
	switch {
	case o.storePath != "":
		cfg.Store.Path = o.storePath
	case os.Getenv("DRIFTKEY_STORE") != "":
		cfg.Store.Path = os.Getenv("DRIFTKEY_STORE")
	}
	return cfg, nil
}

func (o *globalOpts) loadFile() (*config.Config, error) {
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
			fmt.Fprintf(cmd.OutOrStdout(), "driftkey %s\n", versionString())
		},
	}
}
