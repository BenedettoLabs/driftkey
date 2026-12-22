package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/notify"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/ui"
)

func newWatchCmd(g *globalOpts) *cobra.Command {
	var sshConfigs []string
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Run scheduled scans and send alerts, without the web interface",
		Long: "Run the schedules made in the web interface and send alerts for new findings.\n" +
			"Run it as a background service to keep watching when no browser is open.\n" +
			"It can run alongside `driftkey ui`; each scheduled run happens once.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStoreKeeping(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			srv, err := ui.New(ui.Options{Config: cfg, Store: st, SSHConfigs: sshConfigs, Version: version})
			if err != nil {
				return err
			}
			defer srv.Close()
			to := strings.Join(scan.Effective(cmd.Context(), st, cfg).Alerts.Destinations(), ", ")
			if to == "" {
				to = "nowhere (add a destination under Settings in the dashboard)"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Watching. New findings are sent to: %s. Press Ctrl+C to stop.\n", to)
			srv.RunSchedules(cmd.Context())
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&sshConfigs, "ssh-config", nil, "extra OpenSSH client config file (repeatable, globs allowed)")
	return cmd
}

func newAlertsCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{Use: "alerts", Short: "Check alert destinations", Args: cobra.NoArgs, RunE: showHelp}
	cmd.AddCommand(&cobra.Command{
		Use:   "test",
		Short: "Send a test alert to every configured destination",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			to := cfg.Alerts.Destinations()
			if len(to) == 0 {
				return errors.New("no alert destination is set up, in the config file or under Settings")
			}
			if err := notify.Send(cmd.Context(), cfg.Alerts, notify.TestMessage()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Sent by %s.\n", strings.Join(to, ", "))
			return nil
		},
	})
	return cmd
}
