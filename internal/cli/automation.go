package cli

// What `scan` does for scripts and playbooks: several hosts at once, one JSON
// line per finding, and exit codes to branch on. See docs/AUTOMATION.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/event"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// Exit statuses of `scan`; 1 is any other failure.
const (
	exitFindings   = 2
	exitHostFailed = 3 // several hosts, and at least one was not scanned
)

// failing reports whether the findings should end the program with
// exitFindings: any of them, or with --fail-on one at least that severe.
func failing(findings []checks.Finding, failOn string) bool {
	for _, f := range findings {
		if failOn == "" || f.Severity.Rank() >= checks.Severity(failOn).Rank() {
			return true
		}
	}
	return false
}

// writeEvents writes a scanned host's findings and then its summary, all as
// JSON lines in one write.
func writeEvents(ctx context.Context, w io.Writer, st *store.Store, res *scan.Result) error {
	var first map[string]store.FirstReport
	if res.ScanID != 0 {
		var err error
		if first, err = st.FirstReported(ctx, res.ScanID); err != nil {
			return fmt.Errorf("read when findings were first seen: %w", err)
		}
	}
	host := event.Line(res.Target, event.MaxName)
	sum := event.Summary{
		SchemaVersion: event.SchemaVersion, Type: event.TypeSummary, ScanID: res.ScanID,
		Host: host, Hostname: event.Text(res.Hostname, event.MaxName), Status: event.StatusOK,
		StartedAt: res.StartedAt.UTC(), CollectedAt: res.CollectedAt.UTC(), DurationMS: res.DurationMS,
		Root: res.Root, Mode: res.Mode, CollectorErrors: event.Errors(res.Errors),
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, f := range res.Findings {
		e := event.Finding{
			SchemaVersion: event.SchemaVersion, Type: event.TypeFinding, ScanID: res.ScanID,
			Host: host, Hostname: sum.Hostname, ScannedAt: sum.StartedAt,
			CheckID: f.CheckID, Technique: f.Technique, TechniqueName: event.TechniqueName(f.Technique),
			Severity: string(f.Severity), Title: event.Text(f.Title, event.MaxTitle),
			Detail: event.Text(f.Detail, event.MaxDetail), Evidence: event.Evidence(f.Evidence),
			BaselineStatus: f.BaselineStatus, Active: f.BaselineStatus != store.FindingBaselined,
			New: true, FirstSeen: sum.StartedAt,
			FindingKey: event.Key(res.Target, f.CheckID, f.Key, f.Title),
		}
		if e.BaselineStatus == "" {
			e.BaselineStatus = store.FindingNew
		}
		if seen, ok := first[f.Key]; ok {
			e.New, e.FirstSeen = seen.ScanID == res.ScanID, seen.At.UTC()
		}
		if e.Active {
			sum.Findings.Add(e.Severity)
		} else {
			sum.KnownFindings++
		}
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if err := enc.Encode(sum); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeFailure is the only event of a host that could not be scanned.
func writeFailure(w io.Writer, target string, started time.Time, cause error) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(event.Summary{
		SchemaVersion: event.SchemaVersion, Type: event.TypeSummary,
		Host: event.Line(target, event.MaxName), Status: event.StatusFailed,
		Error:     event.Text(cause.Error(), event.MaxDetail),
		StartedAt: started.UTC(), DurationMS: time.Since(started).Milliseconds(),
		CollectorErrors: []string{},
	})
}

// scanTargets is the hosts named on the command line, then the group's
// members, each once.
func scanTargets(ctx context.Context, st *store.Store, hosts []string, group string) ([]string, error) {
	all := slices.Clone(hosts)
	if group != "" {
		groups, err := st.Groups(ctx)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(groups, func(g store.Group) bool { return g.Name == group })
		if i < 0 {
			return nil, fmt.Errorf("no group named %q (make groups on the Hosts page of `driftkey ui`)", group)
		}
		if len(groups[i].Members) == 0 {
			return nil, fmt.Errorf("group %q has no hosts", group)
		}
		for _, t := range groups[i].Members {
			if transport.IsImported(t) {
				fmt.Fprintf(os.Stderr, "Skipping %s: it was imported from a file\n", t)
				continue
			}
			all = append(all, t)
		}
		if len(all) == 0 {
			return nil, fmt.Errorf("every host in group %q was imported from a file; import new files to update them", group)
		}
	}
	var out []string
	for _, t := range all {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

// hostResult is one host in the JSON array printed for several hosts.
type hostResult struct {
	Target string  `json:"target"`
	Report *report `json:"report,omitempty"`
	Error  string  `json:"error,omitempty"`
}

// scanBatch scans several hosts. A host that fails does not stop the others.
func scanBatch(ctx context.Context, out io.Writer, cfg *config.Config, st *store.Store, o *scanOpts, targets []string) error {
	var (
		mu       sync.Mutex // output, and the one question asked at a time
		ai       sync.Mutex // one model request at a time
		results  = make([]hostResult, len(targets))
		failed   []string
		found    bool
		writeErr error
	)
	asker := o.asker()
	asker.mu = &mu
	note := func(err error) {
		if writeErr == nil {
			writeErr = err
		}
	}
	// fail must be called with mu held.
	fail := func(target string, started time.Time, err error) {
		failed = append(failed, target)
		why := event.Line(err.Error(), event.MaxDetail)
		i := slices.Index(targets, target)
		results[i] = hostResult{Target: target, Error: err.Error()}
		if o.format != "text" {
			fmt.Fprintf(os.Stderr, "%s: scan failed: %s\n", terminalSafe(target), why)
		}
		switch o.format {
		case "jsonl":
			note(writeFailure(out, target, started, err))
		case "text":
			_, werr := fmt.Fprintf(out, "=== %s ===\nScan failed: %s\n\n", terminalSafe(target), why)
			note(werr)
		}
	}
	left := scan.Each(ctx, make(chan struct{}, scan.Parallel), targets, func(target string) {
		started := time.Now()
		res, err := o.scanHost(ctx, cfg, st, asker, target)
		if err != nil {
			mu.Lock()
			defer mu.Unlock()
			fail(target, started, err)
			return
		}
		r := newReport(res)
		// Event lines carry nothing a model says, so none is asked for them.
		if o.format != "jsonl" && !o.noAI && cfg.AI.Provider != "" && res.ScanID != 0 {
			ai.Lock()
			if scan.ModelAllowed(ctx, st) {
				if res.Mode == store.ModeDeep {
					profileAfterScan(ctx, cfg, st, res)
				}
				if r.AI = explainAfterScan(ctx, cfg, st, res); r.AI != nil {
					r.NotChecked = scanGaps(ctx, st, res.ScanID)
				}
			}
			ai.Unlock()
		}
		mu.Lock()
		defer mu.Unlock()
		found = found || failing(r.Findings, o.failOn)
		results[slices.Index(targets, target)] = hostResult{Target: target, Report: &r}
		switch o.format {
		case "jsonl":
			note(writeEvents(ctx, out, st, res))
		case "text":
			_, err := fmt.Fprintf(out, "=== %s ===\n", terminalSafe(target))
			note(errors.Join(err, r.writeText(out)))
			_, err = io.WriteString(out, "\n")
			note(err)
		}
	})
	for _, target := range left {
		fail(target, time.Now(), errors.New("not scanned: interrupted"))
	}
	switch o.format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		note(enc.Encode(results))
	case "text":
		_, err := fmt.Fprintf(out, "%d host(s): %d scanned, %d failed\n", len(targets), len(targets)-len(failed), len(failed))
		note(err)
	}
	switch {
	case writeErr != nil:
		return writeErr
	case len(failed) > 0:
		return exitCode(exitHostFailed)
	case found:
		return exitCode(exitFindings)
	}
	return nil
}
