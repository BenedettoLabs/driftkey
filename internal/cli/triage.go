package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

type triageOpts struct {
	acceptAll  bool
	list       bool
	suspicious bool
}

func newTriageCmd(g *globalOpts) *cobra.Command {
	o := &triageOpts{}
	cmd := &cobra.Command{
		Use:   "triage <host>",
		Short: "Review what a first scan found and say what is expected",
		Long: "Walk through the items that wait for review on <host> (as typed for `driftkey scan`),\n" +
			"one question at a time. Accepted items become the host's baseline; items you mark\n" +
			"suspicious keep being reported. Decisions are saved as you go, so you can quit and continue.\n" +
			"With --suspicious, walk through what is held as suspicious instead, to accept what turned out to be expected.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			return runTriage(cmd.Context(), st, args[0], cmd.InOrStdin(), cmd.OutOrStdout(), *o)
		},
	}
	cmd.Flags().BoolVar(&o.acceptAll, "accept-all", false, "accept every pending item except high or critical detections and items flagged suspicious")
	cmd.Flags().BoolVar(&o.list, "list", false, "print the pending items and exit")
	cmd.Flags().BoolVar(&o.suspicious, "suspicious", false, "go through the items held as suspicious, also those you marked yourself")
	cmd.MarkFlagsMutuallyExclusive("accept-all", "suspicious")
	return cmd
}

var kindTitles = map[string]string{
	baseline.KindListener:   "Listening ports",
	baseline.KindUser:       "Accounts",
	baseline.KindCron:       "Scheduled jobs",
	baseline.KindUnit:       "Systemd units",
	baseline.KindSSHKey:     "SSH keys",
	baseline.KindFile:       "Startup files, sudo rules and other files the system runs",
	baseline.KindSUID:       "Programs that run with their owner's rights",
	baseline.KindModule:     "Kernel modules",
	baseline.KindContainer:  "Containers with power over the host",
	baseline.KindProcessExe: "Programs",
	baseline.KindFinding:    "Detections",
}

// toItem converts a stored item for question wording.
func toItem(it store.Item) baseline.Item {
	b := baseline.Item{Kind: it.Kind, Key: it.Key, Label: it.Label}
	_ = json.Unmarshal(it.Data, &b.Data)
	return b
}

// persistKinds are the item kinds attackers use to keep access, plus
// ports open to the network; a bulk accept names the ones it takes.
var persistKinds = map[string]bool{baseline.KindCron: true, baseline.KindUnit: true, baseline.KindSSHKey: true, baseline.KindUser: true, baseline.KindListener: true, baseline.KindFile: true, baseline.KindSUID: true, baseline.KindModule: true, baseline.KindContainer: true}

// reviewInstalls groups the undecided items that came with installed software.
// Those that skip reports are left to be asked about one by one.
func reviewInstalls(items []store.Item, skip func(store.Item) bool) []baseline.InstallGroup {
	return baseline.InstallGroups(len(items), func(i int) (string, string) {
		in := baseline.ParseInstall(items[i].Install)
		if in == nil || items[i].Status != store.StatusPending || skip(items[i]) {
			return "", ""
		}
		return in.Group, in.Package
	})
}

// protected reports whether an item must be reviewed one by one: a high or
// critical detection is never accepted in bulk.

func protected(it baseline.Item) bool {
	if it.Kind != baseline.KindFinding {
		return false
	}
	s := it.Data["severity"]
	return s == "high" || s == "critical"
}

// runTriage is the triage command with its input and output injected.
func runTriage(ctx context.Context, st *store.Store, target string, in io.Reader, out io.Writer, o triageOpts) error {
	host, err := st.HostByTarget(ctx, target)
	if err != nil {
		return fmt.Errorf("no scans of %q yet: run `driftkey scan %s` first", target, target)
	}
	hints := aiHints(ctx, st, host.ID)
	seen := scan.SeenInLatest(ctx, st, host.ID)
	gone := func(it store.Item) bool { return seen != nil && !seen[it.Kind+"\x00"+it.Key] }
	held, err := st.Baseline(ctx, host.ID, store.StatusSuspicious, "")
	if err != nil {
		return err
	}
	items := held
	if !o.suspicious {
		if items, err = st.ReviewItems(ctx, host.ID); err != nil {
			return err
		}
	}
	// Walk by kind, oldest first within a kind.
	order := map[string]int{}
	for i, k := range baseline.Kinds {
		order[k] = i
	}
	sort.SliceStable(items, func(i, j int) bool {
		if a, b := order[items[i].Kind], order[items[j].Kind]; a != b {
			return a < b
		}
		return items[i].FirstSeenScan < items[j].FirstSeenScan
	})
	if len(items) == 0 {
		switch {
		case o.suspicious:
			fmt.Fprintf(out, "Nothing is held as suspicious on %s.\n", target)
		case len(held) > 0:
			fmt.Fprintf(out, "Nothing to review on %s. %d item(s) you marked suspicious are still reported; to look at them again: driftkey triage --suspicious %s\n", target, len(held), target)
		default:
			fmt.Fprintf(out, "Nothing to review on %s.\n", target)
		}
		return nil
	}
	if len(hints) > 0 {
		if gaps, err := scan.HostGaps(ctx, st, host.ID, time.Now()); err == nil && len(gaps) > 0 {
			fmt.Fprintf(out, "Not checked, so weigh the AI's suggestions with this in mind: %s.\n", strings.Join(gaps, "; "))
		}
	}
	finish := func(accepted, suspicious, skipped int) error {
		if o.suspicious {
			fmt.Fprintf(out, "\nDone: %d accepted; %d item(s) still held as suspicious on %s.\n", accepted, len(items)-accepted, target)
			return nil
		}
		return finishTriage(out, target, accepted, suspicious, skipped, len(items))
	}

	if o.list {
		var last string
		for _, it := range items {
			if it.Kind != last {
				fmt.Fprintf(out, "\n== %s ==\n", kindTitles[it.Kind])
				last = it.Kind
			}
			note := ""
			if it.Status == store.StatusSuspicious && it.DecidedAt.IsZero() {
				note = "  [flagged suspicious by the scan]"
			} else if it.Status == store.StatusSuspicious {
				note = "  [marked suspicious by " + marker(it) + "]"
			}
			if gone(it) {
				note += "  [no longer on the host]"
			}
			fmt.Fprintf(out, "  %s%s\n", it.Label, note)
			if h, ok := hints[it.Kind+"\x00"+it.Key]; ok {
				fmt.Fprintf(out, "      AI suggests %s: %s\n", h.Recommendation, h.Reason)
			}
		}
		if o.suspicious {
			fmt.Fprintf(out, "\n%d item(s) are held as suspicious on %s.\n", len(items), target)
			return nil
		}
		fmt.Fprintf(out, "\n%d item(s) wait for review on %s.\n", len(items), target)
		return nil
	}

	if o.acceptAll {
		var ds []store.Decision
		skipped := 0
		for _, it := range items {
			if protected(toItem(it)) || it.Status == store.StatusSuspicious {
				skipped++
				continue
			}
			ds = append(ds, store.Decision{Kind: it.Kind, Key: it.Key, Status: store.StatusAccepted, Seen: it.Fingerprint()})
		}
		if err := st.Decide(ctx, host.ID, ds); err != nil {
			return err
		}
		// Name what was accepted from the places attackers use to stay on
		// a machine, so a bulk accept never waves them through silently.
		var named []string
		for _, it := range items {
			if persistKinds[it.Kind] && it.Status != store.StatusSuspicious && !protected(toItem(it)) {
				named = append(named, "  "+kindTitles[it.Kind]+": "+it.Label)
			}
		}
		if len(named) > 0 {
			fmt.Fprintf(out, "Accepted these as normal (check you recognize them):\n%s\n", strings.Join(named, "\n"))
		}
		fmt.Fprintf(out, "Accepted %d item(s) on %s.", len(ds), target)
		if skipped > 0 {
			fmt.Fprintf(out, " %d high-risk item(s) were held back for you to review one by one: driftkey triage %s", skipped, target)
		}
		fmt.Fprintln(out)
		return nil
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Kind]++
	}
	done := map[string]bool{} // "kind\x00key" already decided in this run
	var accepted, suspicious, skipped int
	acceptKind := ""
	var last string
	claims, err := scan.FleetClaims(ctx, st)
	if err != nil {
		return err
	}
	inIncident := func(it store.Item) bool { return claims.Incident(target, it.Kind, it.Key) != "" }
	for _, g := range reviewInstalls(items, inIncident) {
		var ds []store.Decision
		var names []string
		for _, i := range g.Members {
			ds = append(ds, store.Decision{Kind: items[i].Kind, Key: items[i].Key, Status: store.StatusAccepted, Seen: items[i].Fingerprint()})
			name := "  " + kindTitles[items[i].Kind] + ": " + items[i].Label
			if h, ok := hints[items[i].Kind+"\x00"+items[i].Key]; ok {
				name += "\n    (AI suggests " + h.Recommendation + ": " + h.Reason + ")"
			}
			if gone(items[i]) {
				name += "\n    (It was not found on the host in the latest scan; it may have been removed.)"
			}
			names = append(names, name)
		}
		fmt.Fprintf(out, "\n%s\n%s\n%s\n", g.Headline(), baseline.InstallNote, strings.Join(names, "\n"))
		for asking := true; asking; {
			fmt.Fprint(out, "[y]es, all of these are expected / [o]ne by one / [s]kip / [q]uit: ")
			if !sc.Scan() {
				fmt.Fprintln(out)
				return finish(accepted, suspicious, skipped)
			}
			asking = false
			switch strings.ToLower(strings.TrimSpace(sc.Text())) {
			case "y", "yes":
				if err := st.Decide(ctx, host.ID, ds); err != nil {
					return err
				}
				accepted += len(ds)
			case "o", "one":
				continue
			case "s", "skip":
				skipped += len(ds)
			case "q", "quit":
				return finish(accepted, suspicious, skipped)
			default:
				fmt.Fprintln(out, "Please answer y, o, s or q.")
				asking = true
				continue
			}
			for _, d := range ds {
				done[d.Kind+"\x00"+d.Key] = true
				counts[d.Kind]--
			}
		}
	}
	for _, it := range items {
		id := it.Kind + "\x00" + it.Key
		if done[id] {
			continue
		}
		bi := toItem(it)
		if it.Kind != last {
			fmt.Fprintf(out, "\n== %s (%d to review) ==\n", kindTitles[it.Kind], counts[it.Kind])
			last = it.Kind
		}
		decide := func(status string) error {
			done[id] = true
			if status == store.StatusAccepted {
				accepted++
			} else {
				suspicious++
			}
			return st.Decide(ctx, host.ID, []store.Decision{{Kind: it.Kind, Key: it.Key, Status: status, Seen: it.Fingerprint()}})
		}
		if acceptKind == it.Kind && !protected(bi) && it.Status != store.StatusSuspicious {
			if err := decide(store.StatusAccepted); err != nil {
				return err
			}
			continue
		}
	prompt:
		for {
			fmt.Fprintf(out, "\n%s\n", baseline.Question(bi))
			if h, ok := hints[id]; ok {
				fmt.Fprintf(out, "(AI suggests %s: %s)\n", h.Recommendation, h.Reason)
			}
			if it.Status == store.StatusSuspicious && it.DecidedAt.IsZero() {
				fmt.Fprintln(out, "(Driftkey flagged this as suspicious on its own.)")
			} else if it.Status == store.StatusSuspicious {
				fmt.Fprintf(out, "(Marked suspicious by %s.)\n", marker(it))
			}
			if gone(it) {
				fmt.Fprintln(out, "(It was not found on the host in the latest scan; it may have been removed.)")
			}
			fmt.Fprint(out, "[y]es / [n]o, suspicious / [s]kip / [a]ccept all remaining of this kind / [q]uit: ")
			if !sc.Scan() {
				fmt.Fprintln(out)
				return finish(accepted, suspicious, skipped)
			}
			switch strings.ToLower(strings.TrimSpace(sc.Text())) {
			case "y", "yes":
				if err := decide(store.StatusAccepted); err != nil {
					return err
				}
			case "n", "no":
				if err := decide(store.StatusSuspicious); err != nil {
					return err
				}
			case "s", "skip":
				skipped++
				done[id] = true
			case "a", "all":
				if protected(bi) {
					fmt.Fprintln(out, "High and critical detections must be answered one by one.")
					continue prompt
				}
				acceptKind = it.Kind
				if err := decide(store.StatusAccepted); err != nil {
					return err
				}
			case "q", "quit":
				return finish(accepted, suspicious, skipped)
			default:
				fmt.Fprintln(out, "Please answer y, n, s, a or q.")
				continue prompt
			}
			break
		}
	}
	return finish(accepted, suspicious, skipped)
}

// marker names who marked an item suspicious.
func marker(it store.Item) string {
	if it.DecidedBy == "" {
		return "you"
	}
	return it.DecidedBy
}

func finishTriage(out io.Writer, target string, accepted, suspicious, skipped, total int) error {
	left := total - accepted - suspicious
	fmt.Fprintf(out, "\nDone: %d accepted, %d marked suspicious, %d skipped; %d item(s) still to review on %s.\n",
		accepted, suspicious, skipped, left, target)
	return nil
}

func showHelp(cmd *cobra.Command, _ []string) error { return cmd.Help() }

func newBaselineCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "Show or update a host's baseline",
		// Without these an unknown subcommand prints help and succeeds.
		Args: cobra.NoArgs,
		RunE: showHelp,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "accept <host>",
		Short: "Accept the latest scan as the new normal",
		Long: "Mark the items from the host's latest scan, and the pending ones, as accepted.\n" +
			"Use it after a change you made on purpose, such as installing software.\n" +
			"Items held as suspicious and high or critical alerts are left as they are.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			return acceptBaseline(cmd.Context(), st, args[0], cmd.OutOrStdout())
		},
	}, &cobra.Command{
		Use:   "show <host>",
		Short: "List a host's baseline items and their status",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			return showBaseline(cmd.Context(), st, args[0], cmd.OutOrStdout())
		},
	})
	return cmd
}

// acceptBaseline accepts the latest scan and says what it left out.
func acceptBaseline(ctx context.Context, st *store.Store, target string, out io.Writer) error {
	n, err := scan.AcceptLatest(ctx, st, target)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Accepted %d item(s) on %s.\n", n, target)
	host, err := st.HostByTarget(ctx, target)
	if err != nil {
		return err
	}
	c, err := st.BaselineCounts(ctx, host.ID)
	if err != nil {
		return err
	}
	// Whatever is still not accepted was held back.
	if left := c.Pending + c.Suspicious; left > 0 {
		fmt.Fprintf(out, "Left %d item(s): held as suspicious, or high-risk alerts.\n"+
			"Review the undecided ones with: driftkey triage %s\n"+
			"See all of them with: driftkey baseline show %s\n", left, target, target)
	}
	return nil
}

func showBaseline(ctx context.Context, st *store.Store, target string, out io.Writer) error {
	host, err := st.HostByTarget(ctx, target)
	if err != nil {
		return fmt.Errorf("no scans of %q yet: run `driftkey scan %s` first", target, target)
	}
	items, err := st.Baseline(ctx, host.ID, "", "")
	if err != nil {
		return err
	}
	kc, err := st.KindCounts(ctx, host.ID)
	if err != nil {
		return err
	}
	tot, err := st.BaselineCounts(ctx, host.ID)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Baseline for %s: %d accepted, %d pending, %d suspicious\n\n", target, tot.Accepted, tot.Pending, tot.Suspicious)
	fmt.Fprintf(out, "%-14s %9s %9s %11s\n", "KIND", "ACCEPTED", "PENDING", "SUSPICIOUS")
	for _, k := range baseline.Kinds {
		c := kc[k]
		fmt.Fprintf(out, "%-14s %9d %9d %11d\n", k, c[store.StatusAccepted], c[store.StatusPending], c[store.StatusSuspicious])
	}
	var last string
	for _, it := range items {
		if it.Kind != last {
			fmt.Fprintf(out, "\n== %s ==\n", kindTitles[it.Kind])
			last = it.Kind
		}
		fmt.Fprintf(out, "  %-10s %s\n", it.Status, it.Label)
	}
	return nil
}

func newHostsCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hosts",
		Short: "List hosts Driftkey has scanned",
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
			return listHosts(cmd.Context(), st, cmd.OutOrStdout())
		},
	}
	cmd.AddCommand(newHostsImportCmd(g), newHostsRemoveCmd(g))
	return cmd
}

func newHostsRemoveCmd(g *globalOpts) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "remove <host>",
		Short: "Forget a host: its scans, baseline, groups and schedules",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			if !yes {
				return fmt.Errorf("this deletes everything recorded about %q and cannot be undone; pass --yes to do it", args[0])
			}
			if err := st.RemoveHost(cmd.Context(), args[0]); errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("no host is named %q", args[0])
			} else if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %s.\n", args[0])
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm the removal")
	return cmd
}

func listHosts(ctx context.Context, st *store.Store, out io.Writer) error {
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		fmt.Fprintln(out, "No hosts yet. Scan one with: driftkey scan <host>")
		return nil
	}
	fmt.Fprintf(out, "%-24s %-20s %-17s  %13s  %15s\n", "HOST", "HOSTNAME", "LAST SCAN", "OPEN FINDINGS", "ITEMS TO REVIEW")
	for _, h := range hosts {
		last := "never"
		if !h.LastScanAt.IsZero() {
			last = h.LastScanAt.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(out, "%-24s %-20s %-17s  %13d  %15d\n", h.Target, h.Hostname, last, h.ActiveFindings, h.NeedsReview)
	}
	return nil
}

// aiHints returns the AI's suggestions from the host's latest scan, by
// "kind\x00key". Missing or unreadable reports give none.
func aiHints(ctx context.Context, st *store.Store, hostID int64) map[string]agent.ReviewNote {
	out := map[string]agent.ReviewNote{}
	id, err := st.LatestScanID(ctx, hostID)
	if err != nil {
		return out
	}
	rep, err := scan.LoadExplanation(ctx, st, id)
	if err != nil || rep == nil {
		return out
	}
	for _, r := range rep.Review {
		out[r.Kind+"\x00"+r.Key] = r
	}
	return out
}
