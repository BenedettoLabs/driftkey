package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A decision made on what was shown does not count for what a scan put there
// in the meantime.
func TestDecideOnWhatWasSeen(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	apply := func(ops ...ItemOp) int64 {
		t.Helper()
		return saveScan(t, s, "web", time.Now(), Plan{Mode: "normal", Items: ops}).HostID
	}
	id := apply(ItemOp{Op: OpInsert, Kind: "unit", Key: "a", Label: "a", Data: []byte(`{"x":"1"}`), Install: []byte(`{"package":"p"}`)},
		ItemOp{Op: OpInsert, Kind: "unit", Key: "b", Label: "b", Data: []byte(`{}`)})
	items, err := s.ReviewItems(ctx, id)
	if err != nil || len(items) != 2 {
		t.Fatal(items, err)
	}
	var ds []Decision
	for _, it := range items {
		ds = append(ds, Decision{Kind: it.Kind, Key: it.Key, Status: StatusAccepted, Seen: it.Fingerprint()})
	}
	apply(ItemOp{Op: OpAlone, Kind: "unit", Key: "a"})
	var changed ErrItemChanged
	if err := s.Decide(ctx, id, ds); !errors.As(err, &changed) || changed.Label != "a" {
		t.Errorf("no longer the package's: %v", err)
	}
	apply(ItemOp{Op: OpRepend, Kind: "unit", Key: "a", Label: "a", Data: []byte(`{"x":"2"}`), Status: StatusSuspicious})
	if err := s.Decide(ctx, id, ds); !errors.As(err, &changed) {
		t.Errorf("changed: %v", err)
	}
	items, _ = s.ReviewItems(ctx, id)
	if len(items) != 2 {
		t.Errorf("a refused decision was saved in part: %d left", len(items))
	}
	for i, it := range items {
		ds[i].Kind, ds[i].Key, ds[i].Seen = it.Kind, it.Key, it.Fingerprint()
	}
	if err := s.Decide(ctx, id, ds); err != nil {
		t.Error(err)
	}
}
