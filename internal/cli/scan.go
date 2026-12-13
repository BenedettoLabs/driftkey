package cli

import (
	"context"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

type scanOpts struct {
	noAI       bool
	sshConfigs []string
}

func newScanCmd(g *globalOpts) *cobra.Command {
	o := &scanOpts{}
	cmd := &cobra.Command{
		Use:   "scan <host>",
		Short: "Scan a host over SSH",
		Long: "Scan a host over SSH. <host> is an alias from your ssh config, or user@host[:port].\n" +
			"Milestone 1 lists the host's processes; checks, baselines and AI triage follow.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), g, o, args[0])
		},
	}
	cmd.Flags().BoolVar(&o.noAI, "no-ai", false, "run checks only, without AI analysis")
	cmd.Flags().StringArrayVar(&o.sshConfigs, "ssh-config", nil, "extra OpenSSH client config file (repeatable, globs allowed)")
	return cmd
}

func runScan(ctx context.Context, g *globalOpts, o *scanOpts, dest string) error {
	cfg, err := g.load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Scan.Timeout)
	defer cancel()

	files := append(append([]string{}, o.sshConfigs...), cfg.SSH.ConfigFiles...)
	target, err := transport.ResolveTarget(dest, files)
	if err != nil {
		return err
	}

	start := time.Now()
	t, err := transport.DialSSH(ctx, target, transport.SSHOptions{
		KnownHosts: cfg.SSH.KnownHosts,
		Sudo:       cfg.Scan.Sudo,
		OnNewHostKey: func(host string, key ssh.PublicKey) {
			fmt.Fprintf(os.Stderr, "Pinned new host key for %s: %s\n", host, ssh.FingerprintSHA256(key))
		},
	})
	if err != nil {
		return err
	}
	defer t.Close()

	procs, err := collect.Processes(ctx, t)
	if err != nil {
		return err
	}

	info := t.OS()
	fmt.Printf("Host: %s (%s, %s@%s)\n", info.Hostname, info.Kernel, target.User, target.Addr())
	fmt.Printf("Processes: %d, collected in %s\n\n", len(procs), time.Since(start).Round(time.Millisecond))

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tPPID\tUSER\tCOMMAND")
	for _, p := range procs {
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\n", p.PID, p.PPID, p.User, truncate(p.Args, 100))
	}
	return tw.Flush()
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
