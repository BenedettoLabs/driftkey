package scan

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Explain runs the AI triage agent on a stored scan: its active findings
// and everything waiting for review on the host. The report is saved with
// the scan, replacing an older one.
func Explain(ctx context.Context, st *store.Store, p ai.Provider, scanID int64, redact bool) (*agent.Report, error) {
	res, rec, err := Load(ctx, st, scanID)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errors.New("that scan failed, so there is nothing to explain")
	}
	var active []checks.Finding
	for _, f := range res.Findings {
		if f.BaselineStatus != store.FindingBaselined {
			active = append(active, f)
		}
	}
	items, err := st.ReviewItems(ctx, rec.HostID)
	if err != nil {
		return nil, err
	}
	review := make([]baseline.Item, 0, len(items))
	for _, it := range items {
		b := baseline.Item{Kind: it.Kind, Key: it.Key, Label: it.Label}
		_ = json.Unmarshal(it.Data, &b.Data)
		review = append(review, b)
	}
	rep, err := agent.Analyze(ctx, p, agent.Input{
		Host:      agent.Host{Target: rec.Target, Hostname: res.Hostname, Kernel: res.Kernel, Release: res.Release},
		Findings:  active,
		Review:    review,
		Redact:    redact,
		FirstScan: rec.Mode == store.ModeDeep,
	})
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
