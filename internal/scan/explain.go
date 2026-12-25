package scan

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Explain runs the AI triage agent on a stored scan: its active findings
// and everything waiting for review on the host. The report is saved with
// the scan, replacing an older one.
func Explain(ctx context.Context, st *store.Store, p ai.Provider, scanID int64, redact bool) (*agent.Report, error) {
	in, err := TriageInput(ctx, st, scanID, redact)
	if err != nil {
		return nil, err
	}
	rep, err := agent.Analyze(ctx, p, in)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	if err := st.SaveAIReport(ctx, scanID, rep.Model, data); err != nil {
		return nil, err
	}
	return rep, nil
}

// TriageInput gathers what the AI triage agent looks at for a stored scan.
func TriageInput(ctx context.Context, st *store.Store, scanID int64, redact bool) (agent.Input, error) {
	res, rec, facts, err := load(ctx, st, scanID)
	if err != nil {
		return agent.Input{}, err
	}
	if res == nil {
		return agent.Input{}, errors.New("that scan failed, so there is nothing to explain")
	}
	var active []checks.Finding
	for _, f := range res.Findings {
		if f.BaselineStatus != store.FindingBaselined {
			active = append(active, f)
		}
	}
	items, err := st.ReviewItems(ctx, rec.HostID)
	if err != nil {
		return agent.Input{}, err
	}
	// Items waiting for review that this scan did not see are marked gone,
	// so the model does not describe them as present. Without facts
	// (pruned) nothing can be said either way.
	seen := seenIn(res, facts)
	gone := map[string]bool{}
	review := make([]baseline.Item, 0, len(items))
	for _, it := range items {
		b := baseline.Item{Kind: it.Kind, Key: it.Key, Label: it.Label}
		_ = json.Unmarshal(it.Data, &b.Data)
		if seen != nil && !seen[b.ID()] {
			gone[b.ID()] = true
		}
		review = append(review, b)
	}
	// The item behind each finding, so the model is asked about it once.
	fs, err := st.Findings(ctx, scanID)
	if err != nil {
		return agent.Input{}, err
	}
	about := map[string]string{}
	for _, f := range fs {
		if f.ItemKind != "" && f.ItemKey != "" {
			about[agent.FindingID(checks.Finding{CheckID: f.CheckID, Title: f.Title, Key: f.Key})] = f.ItemKind + "\x00" + f.ItemKey
		}
	}
	gaps, err := ScanGaps(ctx, st, rec, time.Now())
	if err != nil {
		return agent.Input{}, err
	}
	return agent.Input{
		NotChecked: gaps,
		Host: agent.Host{Target: rec.Target, Hostname: res.Hostname, Kernel: res.Kernel, Release: res.Release,
			Role: roleFor(ctx, st, rec.HostID)},
		Findings:  active,
		Review:    review,
		Redact:    redact,
		FirstScan: rec.Mode == store.ModeDeep,
		Gone:      gone,
		About:     about,
	}, nil
}

// LoadExplanation returns the saved AI report of a scan, or nil.
func LoadExplanation(ctx context.Context, st *store.Store, scanID int64) (*agent.Report, error) {
	data, err := st.AIReport(ctx, scanID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rep agent.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// seenIn returns the ids of the baseline items a loaded scan saw, or nil
// when its facts were pruned and nothing can be said.
func seenIn(res *Result, facts collect.Facts) map[string]bool {
	if res == nil || res.FactsPruned {
		return nil
	}
	seen := map[string]bool{}
	for _, it := range baseline.Derive(facts, res.Findings) {
		seen[it.ID()] = true
	}
	return seen
}

// SeenInLatest returns the ids ("kind\x00key") of the items the host's
// latest successful scan saw, or nil when that is unknown. An item waiting
// for review that is not in it is no longer on the host. A scan that could
// not read everything, or had less access than an earlier one, cannot show
// that anything is gone.
func SeenInLatest(ctx context.Context, st *store.Store, hostID int64) map[string]bool {
	id, err := st.LatestScanID(ctx, hostID)
	if err != nil {
		return nil
	}
	res, _, facts, err := load(ctx, st, id)
	if err != nil || res == nil || slices.ContainsFunc(res.Errors, func(e string) bool { return !strings.HasPrefix(e, sortsOnly+":") }) || !facts.Host.Root && hadRoot(ctx, st, hostID) {
		return nil
	}
	return seenIn(res, facts)
}

// hadRoot reports whether any recent scan of the host had root.
func hadRoot(ctx context.Context, st *store.Store, hostID int64) bool {
	recs, err := st.HostScans(ctx, hostID, 100)
	if err != nil {
		return true
	}
	for _, r := range recs {
		var sum summary
		if json.Unmarshal(r.Summary, &sum) == nil && (sum.Root || sum.HadRoot) {
			return true
		}
	}
	return false
}
