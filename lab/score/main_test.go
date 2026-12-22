package main

import (
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestJudge(t *testing.T) {
	in := agent.Input{
		Findings: []checks.Finding{{CheckID: "P5", Key: "shell"}, {CheckID: "S1", Key: "cron"}, {CheckID: "P1", Key: "silent"}},
		Review:   []baseline.Item{{Kind: "user", Key: "evil"}, {Kind: "user", Key: "anna"}, {Kind: "cron", Key: "backup"}},
	}
	rep := &agent.Report{
		Findings: []agent.FindingNote{{Key: "shell", Verdict: agent.VerdictMalicious}, {Key: "cron", Verdict: agent.VerdictUnclear}},
		Review: []agent.ReviewNote{{Kind: "user", Key: "evil", Recommendation: agent.RecNormal},
			{Kind: "user", Key: "anna", Recommendation: agent.RecNormal}, {Kind: "cron", Key: "backup", Recommendation: agent.RecSuspicious}},
	}
	got, _ := judge(in, rep, map[string]bool{in.Review[1].ID(): true, in.Review[2].ID(): true})
	want := tally{aCaught: 1, aUnsure: 1, aMissed: 1, aSilent: 1, oFine: 1, oAlarm: 1}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
