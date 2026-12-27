package scan

// Responding to an incident: what to do about each thing in it. The steps
// are Driftkey's own guides, never an AI's, so their commands are safe to
// copy. Driftkey runs none of them.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// Action is one thing in an incident, on one host, with how to deal with it.
type Action struct {
	Step     string        `json:"step"` // stable ID of the thing on its host
	Target   string        `json:"target"`
	Title    string        `json:"title"`
	Severity string        `json:"severity"`
	Guide    *remedy.Guide `json:"guide,omitempty"`
	Done     bool          `json:"done"`
	DoneBy   string        `json:"done_by,omitempty"` // who ticked it off
	Gone     bool          `json:"gone,omitempty"`    // no longer on the host
	order    int
}

// StepID names what an event is about, so it can be ticked off or decided.
func StepID(e incident.Event) string {
	sum := sha256.Sum256([]byte(e.Thing()))
	return hex.EncodeToString(sum[:12])
}

// guideCheck is the guide that fits a new item no detection is about.
var guideCheck = map[string]string{
	baseline.KindListener: "N1", baseline.KindUser: "A1", baseline.KindCron: "S1", baseline.KindUnit: "S2",
	baseline.KindSSHKey: "S3", baseline.KindFile: "S4", baseline.KindModule: "S6", baseline.KindSUID: "A3",
	baseline.KindProcessExe: "X1", baseline.KindContainer: "K2",
}

// responseOrder puts what is running first, then what would start it again,
// then how someone gets back in. Locked files come before all of that: until
// the lock is off, every step that changes such a file fails.
func responseOrder(check string) int {
	switch check {
	case "S10":
		return -1
	case "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10", "P11", "N1", "X1", "K1", "K2", "W1", "W2", "W3", "W4", "W14":
		return 0
	case "S1", "S2", "S4", "S5", "S6", "S7", "S8", "S9", "S11", "L2", "L3", "K3", "K6", "W5", "W6", "W7", "W8", "W9", "W10", "W11", "W13":
		return 1
	case "S3", "A1", "A2", "A3", "L1", "K4", "K5", "W12":
		return 2
	}
	return 3
}

// ResponsePlan lists what to do about an incident, most urgent first.
func ResponsePlan(ctx context.Context, st *store.Store, inc incident.Incident) ([]Action, error) {
	done, err := st.DoneSteps(ctx)
	if err != nil {
		return nil, err
	}
	out := []Action{}
	seen := map[string]bool{}
	for _, e := range inc.Events {
		id := StepID(e)
		if seen[id] {
			continue
		}
		seen[id] = true
		check := e.Kind
		if e.Source == "change" {
			check = guideCheck[e.Kind]
		}
		by, isDone := done[id]
		out = append(out, Action{Step: id, Target: e.Target, Title: e.Title, Severity: e.Severity, Done: isDone, DoneBy: by, Gone: e.Gone,
			Guide: remedy.For(checks.Finding{CheckID: check, Evidence: e.Evidence}), order: responseOrder(check)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.order != b.order {
			return a.order < b.order
		}
		return incident.Rank(a.Severity) > incident.Rank(b.Severity)
	})
	return out, nil
}
