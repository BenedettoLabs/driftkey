package scan

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestNewKindIsNotDrift(t *testing.T) {
	st := openStore(t)
	scan := func(f collect.Facts, errs ...error) *Result {
		t.Helper()
		res, err := Process(context.Background(), st, Meta{Target: "web", StartedAt: time.Now()}, f, errs)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// The first scan could not collect modules or set-user-id files.
	scan(cleanFacts(), errors.New("modules: no"), errors.New("suid: no"))

	f := cleanFacts()
	f.Modules = []collect.Module{{Name: "tls"}}
	f.SUID = []collect.SUIDFile{{Path: "/usr/bin/passwd", Owner: "root", Mode: "4755"}}
	res := scan(f)
	if len(res.Findings) != 0 || res.AutoAccepted != 2 {
		t.Fatalf("first collection: %d findings, %d accepted: %+v", len(res.Findings), res.AutoAccepted, res.Findings)
	}

	// From then on a new one is drift.
	f.SUID = append(f.SUID, collect.SUIDFile{Path: "/usr/local/bin/x", Owner: "root", Mode: "4755"})
	if res = scan(f); len(res.Findings) == 0 {
		t.Fatal("a later set-user-id file was not reported")
	}
}

func TestCoveredBeforeOldScan(t *testing.T) {
	old := json.RawMessage(`{"items_added":3}`)
	base := []store.Item{{Kind: baseline.KindUser}}
	c := coveredBefore(old, base)
	// A kind the old build collected stays covered even with no items, so a
	// host's first SSH key is still reported.
	if !c[baseline.KindSSHKey] || c[baseline.KindFile] || c[baseline.KindModule] || c[baseline.KindSUID] {
		t.Errorf("covered = %v", c)
	}
	if c = coveredBefore(nil, nil); len(c) != 0 {
		t.Errorf("new host covered = %v", c)
	}
}
