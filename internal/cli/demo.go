package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/demo"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/ui"
)

func newDemoCmd() *cobra.Command {
	o := &uiOpts{}
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Look around a recorded break-in, without a server of your own",
		Long: "Open Driftkey's web interface with recorded scans of two test servers, from\n" +
			"before and after a staged break-in. It connects to nothing, uses neither your\n" +
			"config nor your database, and is gone when you stop it with Ctrl+C.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !ui.IsLoopback(o.addr) {
				return fmt.Errorf("--addr %q is not a loopback address", o.addr)
			}
			dir, err := os.MkdirTemp("", "driftkey-demo-") // 0700
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(dir) }()
			cfg := config.Default()
			cfg.SSH.ConfigFiles, cfg.SSH.KnownHosts = nil, filepath.Join(dir, "known_hosts")
			cfg.Store.Path = filepath.Join(dir, "demo.db")
			st, err := store.Open(cmd.Context(), cfg.Store.Path, "")
			if err != nil {
				return err
			}
			defer st.Close()
			if err := demo.Fill(cmd.Context(), st, time.Now()); err != nil {
				return fmt.Errorf("prepare the demo: %w", err)
			}
			return serveUI(cmd.Context(), ui.Options{Config: cfg, Store: st, Version: versionString(),
				Scan: demo.Scan, FollowUp: demo.FollowUp, Notice: demo.Note}, o)
		},
	}
	cmd.Flags().StringVar(&o.addr, "addr", "127.0.0.1:0", "loopback address to listen on (port 0 takes any free port)")
	cmd.Flags().BoolVar(&o.noOpen, "no-open", false, "print the link without opening a browser")
	return cmd
}
