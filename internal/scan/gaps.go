package scan

// What the records cannot show: a scan without root, a step that failed,
// was turned off or was cut short, an old scan, a failed attempt. The AI, the
// person's assistant and the dashboard are all told this, in these words.
// Error text is never passed on, because a host can write it.

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/fleet"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// staleAfter is how old a scan is before it is said to be.
const staleAfter = 7 * 24 * time.Hour

// maxGapHosts bounds the hosts named for one gap.
const maxGapHosts = 20

const (
	gapNoRoot  = "no root access: most of what other accounts run and many files were not seen"
	gapStale   = "the last good scan is more than a week old, so newer changes would not show"
	gapFailed  = "the latest scan attempt failed, so this is from an earlier scan"
	gapNever   = "no scan has succeeded, so nothing is known about this host"
	gapUnknown = "part of the host: not fully checked, so something there might not show"
)

// stepGaps says, per collector (as named in its errors), what was not seen
// and what would be missed.
var stepGaps = []struct{ step, what, missed string }{
	{"users", "accounts", "a new account"},
	{"processes", "running programs", "a harmful program"},
	{"kubernetes", "Kubernetes containers and settings", "a container that controls the host or a planted pod"},
	{"hidden_processes", "hidden processes", "one"},
	{"sockets", "network connections", "an open port or remote connection"},
	{"packet_sockets", "programs that read network traffic", "a sniffer"},
	{"cron", "scheduled jobs", "a planted job"},
	{"systemd", "services", "a planted service"},
	{"authorized_keys", "SSH keys", "an added key"},
	{"files", "shell startup files and sudo rules", "a change there"},
	{"autorun", "other files the system runs by itself", "a change there"},
	{"logins", "SSH logins", "guessed passwords"},
	{"tracks", "logging settings", "switched-off logging"},
	{"immutable", "locked files (chattr)", "a locked backdoor"},
	{"modules", "kernel modules", "a planted module"},
	{"module_view", "hidden kernel modules", "one"},
	{"process_memory", "process memory", "code slipped into a running program"},
	{"packages", "installed programs against their packages", "a replaced program"},
	{"stray_programs", "programs no package installed", "one"},
	{"suid", "programs with root power (set-user-id)", "a planted one"},
	{"host", "the system release", "an outdated system"},
}

// errorGaps turns a scan's errors into fixed phrases. Only the step's name is
// read from each, and the one message Driftkey writes for a step turned off.
func errorGaps(errs []string) []string {
	const off = "skipped by your settings"
	failed := map[string]bool{} // step -> turned off
	unknown := false
	for _, e := range errs {
		name, rest, _ := strings.Cut(e, ":")
		if name == sortsOnly {
			continue
		}
		known := false
		for _, g := range stepGaps {
			known = known || g.step == name
		}
		if !known {
			unknown = true
			continue
		}
		failed[name] = strings.TrimSpace(rest) == off
	}
	var out []string
	for _, g := range stepGaps {
		turnedOff, ok := failed[g.step]
		switch {
		case !ok:
		case turnedOff:
			out = append(out, g.what+": turned off in the settings, so "+g.missed+" would not show")
		default:
			out = append(out, g.what+": not fully checked, so "+g.missed+" might not show")
		}
	}
	if unknown {
		out = append(out, gapUnknown)
	}
	return out
}

// stepNames lists the steps this version collects.
func stepNames() []string {
	out := make([]string, len(stepGaps))
	for i, g := range stepGaps {
		out[i] = g.step
	}
	return out
}

// Releases before the steps were recorded: what the first one collected, and
// what 0.2 and 0.3 added.
var (
	firstSteps = []string{"host", "users", "processes", "sockets", "cron", "systemd", "authorized_keys", "files", "modules", "process_memory", "suid"}
	v03Steps   = []string{"autorun", "logins", "tracks", "packages", "stray_programs"}
)

// olderGap names what the version that made a scan did not collect. Older
// records list no steps, so they are told apart by what their scans covered:
// 0.2 started covering groups within a kind, 0.3 the autorun groups. A step
// that failed or was turned off is in the errors, so it counts as known.
func olderGap(sum summary, errs []string) string {
	ran := map[string]bool{}
	for _, e := range errs {
		name, _, _ := strings.Cut(e, ":")
		ran[name] = true
	}
	for _, s := range sum.Steps {
		ran[s] = true
	}
	if len(sum.Steps) == 0 {
		v02, v03 := ran["hidden_processes"], ran["autorun"]
		for _, label := range sum.Covered {
			v02 = v02 || strings.Contains(label, ":")
			for _, g := range baseline.AutorunGroups {
				v03 = v03 || label == baseline.KindFile+":"+g
			}
		}
		for _, s := range firstSteps {
			ran[s] = true
		}
		if v02 || v03 {
			ran["hidden_processes"] = true
		}
		if v03 {
			for _, s := range v03Steps {
				ran[s] = true
			}
		}
	}
	var missed []string
	for _, g := range stepGaps {
		if !ran[g.step] {
			missed = append(missed, g.what)
		}
	}
	if len(missed) == 0 {
		return ""
	}
	return "made by an older version of Driftkey, which did not check " + strings.Join(missed, ", ") + "; scan again"
}

// ScanGaps lists what one stored, successful scan of a host cannot show,
// including that it is old or that a later attempt failed. It is nil when
// there is nothing to say.
func ScanGaps(ctx context.Context, st *store.Store, rec store.ScanRecord, now time.Time) ([]string, error) {
	_, last, err := st.LastLooks(ctx, rec.HostID)
	if err != nil {
		return nil, err
	}
	var out []string
	if last != nil && last.Status == store.ScanError && last.StartedAt.After(rec.StartedAt) {
		out = append(out, gapFailed)
	}
	if now.Sub(rec.StartedAt) > staleAfter {
		out = append(out, gapStale)
	}
	return append(out, ownGaps(rec)...), nil
}

// ownGaps lists what a scan could not see when it ran.
func ownGaps(rec store.ScanRecord) []string {
	var out []string
	var sum summary
	err := json.Unmarshal(rec.Summary, &sum)
	if err != nil || !sum.Root {
		out = append(out, gapNoRoot)
	}
	if older := olderGap(sum, rec.Errors); err == nil && older != "" {
		out = append(out, older)
	}
	return append(out, errorGaps(rec.Errors)...)
}

// HostGaps is ScanGaps of the host's latest successful scan.
func HostGaps(ctx context.Context, st *store.Store, hostID int64, now time.Time) ([]string, error) {
	ok, last, err := st.LastLooks(ctx, hostID)
	switch {
	case err != nil:
		return nil, err
	case ok != nil:
		return ScanGaps(ctx, st, *ok, now)
	case last != nil:
		return []string{gapNever}, nil
	}
	return nil, nil
}

// FleetGaps groups HostGaps over the hosts that keep, by gap. A nil keep
// means every host.
func FleetGaps(ctx context.Context, st *store.Store, keep func(target string) bool, now time.Time) ([]agent.Gap, error) {
	if st == nil {
		return nil, nil
	}
	hosts, err := st.AllHosts(ctx)
	if err != nil {
		return nil, err
	}
	var out []agent.Gap
	at := map[string]int{}
	for _, h := range hosts {
		if keep != nil && !keep(h.Target) {
			continue
		}
		gaps, err := HostGaps(ctx, st, h.ID, now)
		if err != nil {
			return nil, err
		}
		for _, what := range gaps {
			i, ok := at[what]
			if !ok {
				i, at[what] = len(out), len(out)
				out = append(out, agent.Gap{What: what})
			}
			if len(out[i].Hosts) < maxGapHosts {
				out[i].Hosts = append(out[i].Hosts, h.Target)
			} else {
				out[i].MoreHosts++
			}
		}
	}
	return out, nil
}

// GapsOn is FleetGaps of the named hosts.
func GapsOn(ctx context.Context, st *store.Store, targets []string, now time.Time) ([]agent.Gap, error) {
	want := map[string]bool{}
	for _, t := range targets {
		want[t] = true
	}
	return FleetGaps(ctx, st, func(t string) bool { return want[t] }, now)
}

// QueryGaps is FleetGaps of the hosts a search covers, so that finding
// nothing is not read as there being nothing.
func QueryGaps(ctx context.Context, st *store.Store, q fleet.Query, now time.Time) ([]agent.Gap, error) {
	var members map[string]bool
	if q.Group != "" {
		groups, err := st.Groups(ctx)
		if err != nil {
			return nil, err
		}
		members = map[string]bool{}
		for _, g := range groups {
			for _, m := range g.Members {
				if g.Name == q.Group {
					members[m] = true
				}
			}
		}
	}
	named := map[string]bool{}
	for _, h := range q.Hosts {
		named[h] = true
	}
	return FleetGaps(ctx, st, func(t string) bool {
		return (members == nil || members[t]) && (len(named) == 0 || named[t])
	}, now)
}
