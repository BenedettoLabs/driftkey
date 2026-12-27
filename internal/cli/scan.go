package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

type scanOpts struct {
	noAI       bool
	format     string
	sshConfigs []string
	reviewAll  bool
	acceptNew  bool
	noMemory   bool
	noSUID     bool
	noPackages bool
	group      string
	local      bool
	failOn     string
	// given says whether a flag was on the command line, also as --flag=false.
	given func(flag string) bool
	// run and asker replace the real scan and terminal in tests.
	run   scanFunc
	asker func() hostKeyAsker
}

type scanFunc = func(context.Context, *config.Config, string, scan.Options) (*scan.Result, error)

func newScanCmd(g *globalOpts) *cobra.Command {
	o := &scanOpts{run: scan.Run}
	o.asker = func() hostKeyAsker { return newHostKeyAsker(o.acceptNew) }
	return scanCommand(g, o)
}

func scanCommand(g *globalOpts, o *scanOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan <host>... [--group <name>] [--local]",
		Short: "Scan hosts over SSH, or this computer",
		Long: "Scan hosts over SSH. <host> is an alias from your ssh config, or user@host[:port].\n" +
			"With --local it scans the Linux computer Driftkey runs on, without SSH.\n" +
			"Driftkey collects facts with read-only commands, runs its checks and prints the findings.\n" +
			"It exits 0 with no findings, 2 with findings and 1 when the scan itself failed.\n" +
			"With several hosts or --group it exits 3 when any host could not be scanned.\n" +
			"With --fail-on, only findings at least that severe give exit 2.",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && o.group == "" && !o.local {
				return errors.New("name a host to scan, a group with --group, or this computer with --local")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			o.given = cmd.Flags().Changed
			if o.local {
				args = append(args, transport.LocalName)
			}
			return runScan(cmd.Context(), cmd.OutOrStdout(), g, o, args)
		},
	}
	cmd.Flags().BoolVar(&o.noAI, "no-ai", false, "run checks only, without asking the AI model")
	cmd.Flags().StringVar(&o.format, "format", "text", "output format: text, json or jsonl (one line per finding)")
	cmd.Flags().StringVar(&o.group, "group", "", "scan the hosts of a saved group")
	cmd.Flags().BoolVar(&o.local, "local", false, "scan the computer Driftkey runs on (Linux only); run as root to see everything")
	cmd.Flags().StringVar(&o.failOn, "fail-on", "", "exit 2 only for findings at least this severe: low, medium, high or critical")
	cmd.Flags().StringArrayVar(&o.sshConfigs, "ssh-config", nil, "extra OpenSSH client config file (repeatable, globs allowed)")
	cmd.Flags().BoolVar(&o.reviewAll, "review-all", false, "on a first scan, leave every item for review instead of accepting low-risk ones automatically; later scans do the same until you have decided them")
	cmd.Flags().BoolVar(&o.acceptNew, "accept-new-host-keys", false, "trust a host seen for the first time without asking (for scripts); a changed key is still refused")
	cmd.Flags().BoolVar(&o.noMemory, "no-memory", false, "skip the process memory checks (debugger, odd libraries, preload)")
	cmd.Flags().BoolVar(&o.noSUID, "no-suid", false, "skip the search for set-user-id programs (the slowest step on a big disk)")
	cmd.Flags().BoolVar(&o.noPackages, "no-packages", false, "skip comparing installed programs with their packages")
	return cmd
}

// checkOutput checks the flags that say how to report.
func (o *scanOpts) checkOutput() error {
	if o.format != "text" && o.format != "json" && o.format != "jsonl" {
		return fmt.Errorf("unknown --format %q (use text, json or jsonl)", o.format)
	}
	switch o.failOn {
	case "", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("unknown --fail-on %q (use low, medium, high or critical)", o.failOn)
	}
	return nil
}

func runScan(ctx context.Context, out io.Writer, g *globalOpts, o *scanOpts, hosts []string) error {
	if err := o.checkOutput(); err != nil {
		return err
	}
	cfg, err := g.load()
	if err != nil {
		return err
	}
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	// After openStore, so a flag wins over what the Settings page saved, either
	// way: --no-suid=false runs a step that is turned off there.
	for _, s := range []struct {
		flag string
		skip bool
		step *bool
	}{{"no-memory", o.noMemory, &cfg.Scan.MemoryChecks}, {"no-suid", o.noSUID, &cfg.Scan.SUIDSearch}, {"no-packages", o.noPackages, &cfg.Scan.PackageCheck}} {
		if o.given(s.flag) {
			*s.step = !s.skip
		}
	}
	targets, err := scanTargets(ctx, st, hosts, o.group)
	if err != nil {
		return err
	}
	if len(targets) > 1 || o.group != "" {
		return scanBatch(ctx, out, cfg, st, o, targets)
	}
	dest := targets[0]
	started := time.Now()
	res, err := o.scanHost(ctx, cfg, st, o.asker(), dest)
	if err != nil {
		if o.format == "jsonl" {
			return errors.Join(writeFailure(out, dest, started, err), err)
		}
		return err
	}
	return o.show(ctx, out, cfg, st, res)
}

// show prints one host's result, with the AI's explanation when it is on.
func (o *scanOpts) show(ctx context.Context, out io.Writer, cfg *config.Config, st *store.Store, res *scan.Result) error {
	if o.format == "jsonl" {
		if err := writeEvents(ctx, out, st, res); err != nil {
			return err
		}
		if failing(newReport(res).Findings, o.failOn) {
			return exitCode(exitFindings)
		}
		return nil
	}

	r := newReport(res)
	// Someone who chose their own assistant gets no automatic model calls.
	if !o.noAI && res.ScanID != 0 && scan.ModelAllowed(ctx, st) {
		if res.Mode == store.ModeDeep {
			profileAfterScan(ctx, cfg, st, res)
		}
		if r.AI = explainAfterScan(ctx, cfg, st, res); r.AI != nil {
			r.NotChecked = scanGaps(ctx, st, res.ScanID)
		}
	}
	var err error
	if o.format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		err = enc.Encode(r)
	} else {
		err = r.writeText(out)
	}
	if err == nil && failing(r.Findings, o.failOn) {
		// Scripts and cron jobs can tell a clean host from one with findings.
		return exitCode(exitFindings)
	}
	return err
}

// scanHost scans one host and records a failure in its history.
func (o *scanOpts) scanHost(ctx context.Context, cfg *config.Config, st *store.Store, asker hostKeyAsker, dest string) (*scan.Result, error) {
	started := time.Now()
	res, err := asker.run(ctx, cfg, dest, scan.Options{
		Store:      st,
		SSHConfigs: o.sshConfigs,
		ReviewAll:  o.reviewAll,
		OnNewHostKey: func(host string, key ssh.PublicKey) {
			fmt.Fprintf(os.Stderr, "Pinned new host key for %s: %s\n", host, ssh.FingerprintSHA256(key))
		},
	}, o.run)
	if err != nil {
		scan.RecordFailure(ctx, st, dest, started, err)
	}
	return res, err
}

// exitCode ends the program with that status and no error message.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// HostInfo identifies the scanned host.
type HostInfo struct {
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
	Release  string `json:"release"`
	Address  string `json:"address"`
	User     string `json:"user"`
}

// report is the result of one scan, as printed. Findings holds the active
// findings; ones the analyst already accepted are in KnownFindings.
type report struct {
	Host          HostInfo            `json:"host"`
	CollectedAt   time.Time           `json:"collected_at"`
	Counts        scan.Counts         `json:"counts"`
	Errors        []string            `json:"errors"`
	Findings      []checks.Finding    `json:"findings"`
	KnownFindings []checks.Finding    `json:"known_findings"`
	Mode          string              `json:"mode"`
	ScanID        int64               `json:"scan_id"`
	Baseline      scan.BaselineCounts `json:"baseline"`
	ItemsAdded    int                 `json:"items_added"`
	AutoAccepted  int                 `json:"auto_accepted"`
	Limited       bool                `json:"limited,omitempty"` // the scan had no root
	Removed       []baseline.Item     `json:"removed"`
	AI            *agent.Report       `json:"ai,omitempty"`
	// NotChecked goes with AI: what the scan it read could not see.
	NotChecked []string `json:"not_checked,omitempty"`
	target     string
	took       time.Duration
}

func newReport(res *scan.Result) report {
	r := report{
		Host: HostInfo{Hostname: res.Hostname, Kernel: res.Kernel, Release: res.Release,
			Address: res.Addr, User: res.User},
		CollectedAt:   res.CollectedAt,
		Counts:        res.Counts,
		Errors:        res.Errors,
		Findings:      []checks.Finding{},
		KnownFindings: []checks.Finding{},
		Mode:          res.Mode,
		ScanID:        res.ScanID,
		Baseline:      res.Baseline,
		ItemsAdded:    res.ItemsAdded,
		AutoAccepted:  res.AutoAccepted,
		Limited:       res.Limited,
		Removed:       res.Removed,
		target:        res.Target,
		took:          time.Duration(res.DurationMS) * time.Millisecond,
	}
	if r.Removed == nil {
		r.Removed = []baseline.Item{}
	}
	for _, f := range res.Findings {
		if f.BaselineStatus == store.FindingBaselined {
			r.KnownFindings = append(r.KnownFindings, f)
		} else {
			r.Findings = append(r.Findings, f)
		}
	}
	return r
}

func (r report) writeText(w io.Writer) error {
	var b strings.Builder
	h := r.Host
	kernel := strings.TrimSpace(h.Kernel + " " + h.Release)
	from := h.User + "@" + h.Address
	if transport.IsImported(r.target) {
		from = "collected " + r.CollectedAt.Format("2006-01-02 15:04 UTC") + ", imported as " + r.target
	}
	fmt.Fprintf(&b, "Host: %s (%s, %s)\n", h.Hostname, kernel, from)
	c := r.Counts
	jobs, units := "cron entries", "systemd units"
	if h.Kernel == transport.WindowsKernel {
		jobs, units = "scheduled tasks", "services"
	}
	fmt.Fprintf(&b, "Collected: %d processes, %d sockets, %d users, %d %s, %d %s, %d SSH keys in %s\n",
		c.Processes, c.Sockets, c.Users, c.Cron, jobs, c.Units, units, c.Keys, r.took.Round(time.Millisecond))
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "Warning: %s\n", e)
	}
	if r.Limited {
		fmt.Fprintf(&b, "Warning: %s\n", scan.LimitedText(r.target, h.Kernel == transport.WindowsKernel))
	}
	if r.target == transport.LocalName {
		fmt.Fprintf(&b, "Note: %s\n", scan.LocalNote)
	}
	b.WriteString("\n")

	switch r.Mode {
	case scan.ModeDeep:
		fmt.Fprintf(&b, "Deep first scan: recorded %d items as this host's baseline; %d low-risk ones were accepted automatically.\n", r.ItemsAdded, r.AutoAccepted)
		if n := r.Baseline.Pending + r.Baseline.Suspicious; n > 0 {
			fmt.Fprintf(&b, "%d item(s) need your review: driftkey triage %s\n", n, r.target)
		}
		b.WriteString("\n")
	case scan.ModeNormal:
		if n := r.Baseline.Pending; n > 0 {
			fmt.Fprintf(&b, "Compared with the baseline. %d item(s) still wait for review: driftkey triage %s\n\n", n, r.target)
		}
	}
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
		r.writeTail(&b)
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintf(&b, "%d finding(s)\n", len(r.Findings))
	var last checks.Severity
	single, installs := splitInstalls(r.Findings)
	for _, g := range groupFindings(single) {
		f := g[0]
		if f.Severity != last {
			fmt.Fprintf(&b, "\n== %s ==\n", strings.ToUpper(string(f.Severity)))
			last = f.Severity
		}
		fmt.Fprintf(&b, "\n[%s] %s (%s)%s\n", f.CheckID, f.Title, f.Technique, repeats(g))
		fmt.Fprintf(&b, "  %s\n", f.Detail)
		for i, f := range g {
			// A blank line keeps each match's facts together.
			if i > 0 {
				b.WriteString("\n")
			}
			writeEvidence(&b, f.Evidence)
		}
	}
	if len(installs) > 0 {
		fmt.Fprintf(&b, "\n== CAME WITH INSTALLED SOFTWARE ==\n%s\n", baseline.InstallNote)
		for _, g := range installs {
			fmt.Fprintf(&b, "\n%s\n", g.Headline())
			for _, i := range g.Members {
				f := r.Findings[i]
				fmt.Fprintf(&b, "  %-6s [%s] %s\n", f.Severity, f.CheckID, f.Title)
			}
		}
	}
	r.writeTail(&b)
	_, err := io.WriteString(w, b.String())
	return err
}

// splitInstalls takes the changes that came with installed software out of the
// findings. Members of a group index into the full list.
func splitInstalls(findings []checks.Finding) ([]checks.Finding, []baseline.InstallGroup) {
	groups := baseline.InstallGroups(len(findings), func(i int) (string, string) {
		return findings[i].Evidence[baseline.EvidenceGroup], findings[i].Evidence[baseline.EvidencePackage]
	})
	in := map[int]bool{}
	for _, g := range groups {
		for _, i := range g.Members {
			in[i] = true
		}
	}
	var single []checks.Finding
	for i, f := range findings {
		if !in[i] {
			single = append(single, f)
		}
	}
	return single, groups
}

// groupFindings puts findings that read the same into one group, in the order
// each group first appears.
func groupFindings(findings []checks.Finding) [][]checks.Finding {
	type same struct {
		check, technique, title, detail string
		severity                        checks.Severity
	}
	at := map[same]int{}
	var groups [][]checks.Finding
	for _, f := range findings {
		k := same{f.CheckID, f.Technique, f.Title, f.Detail, f.Severity}
		i, ok := at[k]
		if !ok {
			i = len(groups)
			at[k] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], f)
	}
	return groups
}

// repeats says how many findings a group stands for, if more than one.
func repeats(g []checks.Finding) string {
	if len(g) < 2 {
		return ""
	}
	noun := "processes"
	for _, f := range g {
		if f.Evidence["pid"] == "" {
			noun = "matches"
		}
	}
	return fmt.Sprintf(": %d %s", len(g), noun)
}

func writeEvidence(b *strings.Builder, evidence map[string]string) {
	keys := make([]string, 0, len(evidence))
	for k, v := range evidence {
		if v != "" && k != baseline.EvidenceGroup {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "    %-14s %s\n", k+":", evidence[k])
	}
}

// writeTail prints the known findings and the removed items.
func (r report) writeTail(b *strings.Builder) {
	if n := len(r.KnownFindings); n > 0 {
		fmt.Fprintf(b, "\nKnown/accepted: %d finding(s) already in the baseline (not counted above)\n", n)
		for _, g := range groupFindings(r.KnownFindings) {
			fmt.Fprintf(b, "  [%s] %s%s\n", g[0].CheckID, g[0].Title, repeats(g))
		}
	}
	if len(r.Removed) > 0 {
		fmt.Fprintf(b, "\nRemoved since the baseline: %d item(s) are gone\n", len(r.Removed))
		for _, it := range r.Removed {
			fmt.Fprintf(b, "  - %s: %s\n", it.Kind, it.Label)
		}
	}
	if r.AI != nil {
		writeAI(b, r.AI, r.target, r.NotChecked)
	}
}
