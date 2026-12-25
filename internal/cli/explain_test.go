package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/ai"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

type fakeAI struct{ reply string }

func (f fakeAI) Complete(context.Context, ai.Request) (string, error) { return f.reply, nil }
func (f fakeAI) Name() string                                         { return "fake/m" }

func TestExplainAndTriageHints(t *testing.T) {
	ctx := context.Background()
	st, res := triageStore(t)
	p := fakeAI{reply: `{"summary":"One program runs from /tmp.","findings":[{"id":"F1","name":"P2 Process is running from an unusual location: /tmp/.x","verdict":"suspicious","explanation":"runs from /tmp","next_steps":["ls -l /tmp/.x"]}],"review":[{"id":"R1","name":"detection P2","recommendation":"normal","reason":"standard account"}]}`}
	rep, err := scan.Explain(ctx, st, p, res.ScanID, true)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	writeAI(&b, rep, "web", nil)
	out := b.String()
	for _, want := range []string{"AI triage (fake/m)", "One program runs from /tmp.", "suspicious: runs from /tmp", "- ls -l /tmp/.x", "0 look normal, 1 suspicious"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	list := triage(t, st, "", triageOpts{list: true})
	if !strings.Contains(list, "AI suggests suspicious: runs from /tmp") {
		t.Errorf("no hint in list:\n%s", list)
	}
	again, err := scan.LoadExplanation(ctx, st, res.ScanID)
	if err != nil || again == nil || again.Summary != rep.Summary {
		t.Errorf("stored report = %+v, %v", again, err)
	}
}
