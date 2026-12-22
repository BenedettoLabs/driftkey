package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestReplaceRememberedHoldsTheWriteLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "dk.db")
	a, err := Open(ctx, path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(ctx, path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	done := make(chan error, 1)
	err = a.ReplaceRemembered(ctx, func(ctx context.Context, r *Store) ([]Remembered, error) {
		go func() { done <- b.SetStepDone(ctx, "step", true) }()
		select {
		case err := <-done:
			t.Errorf("another handle wrote during the read (%v)", err)
			done <- err
		case <-time.After(300 * time.Millisecond):
		}
		_, err := r.Remembered(ctx) // reading still works
		return nil, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCloseCaseStopsAfterANewScan(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	saved, err := st.ApplyScan(ctx, ScanInput{Target: "web", StartedAt: time.Now()}, func(json.RawMessage, []Item) (Plan, error) {
		return Plan{Mode: ModeDeep}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c := Closing{IncidentID: "inc", Status: CaseResolved, Data: json.RawMessage(`{}`), Scans: map[int64]int64{saved.HostID: saved.ScanID - 1}}
	if err := st.CloseCase(ctx, c); !errors.Is(err, ErrNewScan) {
		t.Fatalf("err = %v", err)
	}
	if got, _ := st.ClosedCases(ctx); len(got) != 0 {
		t.Fatal("the incident was recorded as closed")
	}
}
