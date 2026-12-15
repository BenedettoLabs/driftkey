package scan

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// A scan that could not read everything must not make a threat look gone.
func TestSeenInLatestNeedsACompleteScan(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "d.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Now().Add(-time.Hour)
	run := func(root bool, errs ...error) bool {
		t.Helper()
		start = start.Add(time.Minute)
		facts := collect.Facts{Host: collect.Host{Hostname: "web", Root: root}, CollectedAt: start}
		if _, err := Process(ctx, st, Meta{Target: "web", StartedAt: start}, facts, errs); err != nil {
			t.Fatal(err)
		}
		h, err := st.HostByTarget(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		return SeenInLatest(ctx, st, h.ID) != nil
	}
	if !run(false) {
		t.Error("a host never scanned with root is known without it")
	}
	if !run(true) {
		t.Error("a complete scan with root is known")
	}
	if run(true, errors.New("keys: permission denied")) {
		t.Error("a scan with errors was trusted")
	}
	if run(false) {
		t.Error("a scan that lost root was trusted")
	}
	if !run(true) {
		t.Error("root is back")
	}
}
