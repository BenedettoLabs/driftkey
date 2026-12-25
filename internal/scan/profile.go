package scan

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Profile asks the AI what the host of a stored scan is for, and saves the
// answer with the host.
func Profile(ctx context.Context, st *store.Store, p ai.Provider, scanID int64, redact bool) (*agent.Profile, error) {
	res, rec, facts, err := load(ctx, st, scanID)
	if err != nil {
		return nil, err
	}
	if res == nil || res.FactsPruned {
		return nil, errors.New("that scan has no collected data to describe; scan the host again")
	}
	gaps, err := ScanGaps(ctx, st, rec, time.Now())
	if err != nil {
		return nil, err
	}
	prof, err := agent.ProfileHost(ctx, p, agent.ProfileInput{
		NotChecked: gaps,
		Host:       agent.Host{Target: rec.Target, Hostname: res.Hostname, Kernel: res.Kernel, Release: res.Release},
		Items:      baseline.Derive(facts, res.Findings),
		Redact:     redact,
	})
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(prof)
	if err != nil {
		return nil, err
	}
	if err := st.SaveHostProfile(ctx, rec.HostID, data); err != nil {
		return nil, err
	}
	return prof, nil
}

// LoadProfile returns a host's saved description (nil when there is none) and
// the user's own words for its role.
func LoadProfile(ctx context.Context, st *store.Store, hostID int64) (*agent.Profile, string, error) {
	data, role, err := st.HostProfile(ctx, hostID)
	if err != nil || data == nil {
		return nil, role, err
	}
	var p agent.Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, role, err
	}
	return &p, role, nil
}

// roleFor is what later explanations are told the host is: the user's words,
// else the AI's earlier description, marked as such.
func roleFor(ctx context.Context, st *store.Store, hostID int64) string {
	p, role, err := LoadProfile(ctx, st, hostID)
	switch {
	case err != nil:
		return ""
	case role != "":
		return role + " (stated by the owner)"
	case p != nil:
		return p.Purpose + " (an earlier AI guess)"
	}
	return ""
}
