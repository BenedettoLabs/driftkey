package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestDecisionsRecordWho(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "d.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	res, err := st.ApplyScan(ctx, ScanInput{Target: "web", StartedAt: time.Now()},
		func(json.RawMessage, []Item) (Plan, error) {
			return Plan{Mode: ModeDeep, Items: []ItemOp{{Op: OpInsert, Kind: "user", Key: "k", Label: "l", Status: StatusPending}}}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	_ = res
	h, err := st.HostByTarget(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	decided := func(status string) string {
		if err := st.Decide(WithActor(ctx, "sam"), h.ID, []Decision{{Kind: "user", Key: "k", Status: status}}); err != nil {
			t.Fatal(err)
		}
		items, err := st.Baseline(ctx, h.ID, "", "")
		if err != nil || len(items) != 1 {
			t.Fatalf("items %v %v", items, err)
		}
		return items[0].DecidedBy
	}
	if got := decided(StatusAccepted); got != "sam" {
		t.Errorf("accepted by %q", got)
	}
	if got := decided(StatusPending); got != "" {
		t.Errorf("an undone decision is still credited to %q", got)
	}

	who := WithActor(ctx, "alex")
	if err := st.SetCaseNote(who, "inc", "looking"); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseCase(who, Closing{IncidentID: "inc", Status: CaseResolved, Data: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	cases, err := st.ClosedCases(ctx)
	if err != nil || len(cases) != 1 || cases[0].By != "alex" {
		t.Errorf("closed = %+v %v", cases, err)
	}
}
