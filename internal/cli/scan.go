package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

type scanOpts struct {
	noAI       bool
	format     string
	sshConfigs []string
}

func newScanCmd(g *globalOpts) *cobra.Command {
	o := &scanOpts{}
	cmd := &cobra.Command{
		Use:   "scan <host>",
		Short: "Scan a host over SSH",
		Long: "Scan a host over SSH. <host> is an alias from your ssh config, or user@host[:port].\n" +
			"Driftkey collects facts with read-only commands, runs its checks and prints the findings.\n" +
			"It exits 0 even when findings exist; a non-zero exit means the scan itself failed.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), cmd.OutOrStdout(), g, o, args[0])
		},
	}
	cmd.Flags().BoolVar(&o.noAI, "no-ai", false, "run checks only, without AI analysis (no AI yet, so this changes nothing)")
	cmd.Flags().StringVar(&o.format, "format", "text", "output format: text or json")
	cmd.Flags().StringArrayVar(&o.sshConfigs, "ssh-config", nil, "extra OpenSSH client config file (repeatable, globs allowed)")
	return cmd
}

func runScan(ctx context.Context, out io.Writer, g *globalOpts, o *scanOpts, dest string) error {
	if o.format != "text" && o.format != "json" {
		return fmt.Errorf("unknown --format %q (use text or json)", o.format)
	}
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

	facts, errs := collect.All(ctx, t)
	r := newReport(target, facts, errs, checks.RunAll(facts), time.Since(start))
	if o.format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	return r.writeText(out)
}

// Counts summarizes how much was collected.
type Counts struct {
	Processes int `json:"processes"`
	Sockets   int `json:"sockets"`
	Users     int `json:"users"`
	Cron      int `json:"cron"`
	Units     int `json:"units"`
	Keys      int `json:"keys"`
}

// HostInfo identifies the scanned host.
type HostInfo struct {
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
	Release  string `json:"release"`
	Address  string `json:"address"`
	User     string `json:"user"`
}

// report is the result of one scan, as printed.
type report struct {
	Host        HostInfo         `json:"host"`
	CollectedAt time.Time        `json:"collected_at"`
	Counts      Counts           `json:"counts"`
	Errors      []string         `json:"errors"`
	Findings    []checks.Finding `json:"findings"`
	took        time.Duration
}

func newReport(target transport.Target, f collect.Facts, errs []error, findings []checks.Finding, took time.Duration) report {
	r := report{
		Host: HostInfo{Hostname: f.Host.Hostname, Kernel: f.Host.Kernel, Release: f.Host.Release,
			Address: target.Addr(), User: target.User},
		CollectedAt: f.CollectedAt,
		Counts: Counts{Processes: len(f.Processes), Sockets: len(f.Sockets), Users: len(f.Users),
			Cron: len(f.Cron), Units: len(f.Units), Keys: len(f.Keys)},
		Errors:   []string{},
		Findings: findings,
		took:     took,
	}
	for _, e := range errs {
		r.Errors = append(r.Errors, e.Error())
	}
	if r.Findings == nil {
		r.Findings = []checks.Finding{}
	}
	return r
}

func (r report) writeText(w io.Writer) error {
	var b strings.Builder
	h := r.Host
	kernel := strings.TrimSpace(h.Kernel + " " + h.Release)
	fmt.Fprintf(&b, "Host: %s (%s, %s@%s)\n", h.Hostname, kernel, h.User, h.Address)
	c := r.Counts
	fmt.Fprintf(&b, "Collected: %d processes, %d sockets, %d users, %d cron entries, %d systemd units, %d SSH keys in %s\n",
		c.Processes, c.Sockets, c.Users, c.Cron, c.Units, c.Keys, r.took.Round(time.Millisecond))
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "Warning: %s\n", e)
	}
	b.WriteString("\n")

	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintf(&b, "%d finding(s)\n", len(r.Findings))
	var last checks.Severity
	for _, f := range r.Findings {
		if f.Severity != last {
			fmt.Fprintf(&b, "\n== %s ==\n", strings.ToUpper(string(f.Severity)))
			last = f.Severity
		}
		fmt.Fprintf(&b, "\n[%s] %s (%s)\n", f.CheckID, f.Title, f.Technique)
		fmt.Fprintf(&b, "  %s\n", f.Detail)
		keys := make([]string, 0, len(f.Evidence))
		for k, v := range f.Evidence {
			if v != "" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "    %-14s %s\n", k+":", f.Evidence[k])
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
