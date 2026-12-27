package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func newCollectScriptCmd() *cobra.Command {
	windows := false
	cmd := &cobra.Command{
		Use:   "collect-script",
		Short: "Print a script that collects a scan from a server Driftkey cannot reach",
		Long: "Print a script to run as root on a Linux server Driftkey cannot reach over SSH, or with\n" +
			"--windows as administrator on a Windows computer.\n" +
			"It runs the same read-only commands as a scan and writes one file, to bring back\n" +
			"and read with driftkey import. Read the script before you run it.",
		Example: "  driftkey collect-script > collect.sh\n  sudo sh collect.sh          (on the server)\n  driftkey import driftkey-web01-20270102-1a2b3c4d.gz\n\n  driftkey collect-script --windows > collect.ps1",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			script, compare := transport.CollectScript(versionString()), "sha256sum collect.sh"
			if windows {
				script, compare = transport.WindowsCollectScript(versionString()), "Get-FileHash collect.ps1"
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "SHA-256 of the script: %s\nCompare it with %s on the server before you run it.\n", transport.CollectScriptSum(script), compare)
			_, err := fmt.Fprint(cmd.OutOrStdout(), script)
			return err
		},
	}
	cmd.Flags().BoolVar(&windows, "windows", false, "print the PowerShell script for a Windows computer")
	return cmd
}

func newImportCmd(g *globalOpts) *cobra.Command {
	o := &scanOpts{}
	name := ""
	cmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Read a file made by the collection script",
		Long: "Read a file made by the script from driftkey collect-script, run the checks on it and\n" +
			"compare it with earlier files of the same host. The host is listed as file:<name>.\n" +
			"The exit codes are those of driftkey scan.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.checkOutput(); err != nil {
				return err
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			res, notes, err := scan.Import(cmd.Context(), f, scan.ImportOptions{Store: st, Name: name, ReviewAll: o.reviewAll})
			if errors.Is(err, scan.ErrNeedName) {
				return fmt.Errorf("%w with --name", err)
			}
			if err != nil {
				return err
			}
			for _, n := range notes {
				fmt.Fprintln(cmd.ErrOrStderr(), "Note:", n)
			}
			return o.show(cmd.Context(), cmd.OutOrStdout(), cfg, st, res)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "name for the host, instead of the one in the file")
	cmd.Flags().BoolVar(&o.noAI, "no-ai", false, "run checks only, without asking the AI model")
	cmd.Flags().StringVar(&o.format, "format", "text", "output format: text, json or jsonl (one line per finding)")
	cmd.Flags().StringVar(&o.failOn, "fail-on", "", "exit 2 only for findings at least this severe: low, medium, high or critical")
	cmd.Flags().BoolVar(&o.reviewAll, "review-all", false, "on a first import, leave every item for review instead of accepting low-risk ones automatically")
	return cmd
}
