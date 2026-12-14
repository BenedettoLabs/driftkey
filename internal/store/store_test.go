package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "sub", "dk.db"), "90d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func js(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func saveScan(t *testing.T, st *Store, target string, started time.Time, plan Plan) Saved {
	t.Helper()
	saved, err := st.ApplyScan(context.Background(), ScanInput{
		Target: target, Hostname: "web", Addr: "1.2.3.4:22", User: "root", Kernel: "Linux", Release: "6",
		StartedAt: started, DurationMS: 12, Counts: js(map[string]int{"processes": 7}), Facts: js(map[string]string{"a": "b"}),
	}, func(json.RawMessage, []Item) (Plan, error) { return plan, nil })
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

func ins(kind, key, status string) ItemOp {
	return ItemOp{Op: OpInsert, Kind: kind, Key: key, Label: key, Data: js(map[string]string{"k": key}), Status: status}
}

func TestOpenCreatesPrivateFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	st := open(t)
	di, err := os.Stat(filepath.Dir(st.Path()))
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v, %v", di.Mode(), err)
	}
	fi, err := os.Stat(st.Path())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v, %v", fi.Mode(), err)
	}
	var mode string
	st.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	var fk int
	st.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	if mode != "wal" || fk != 1 {
		t.Errorf("journal_mode %q foreign_keys %d", mode, fk)
	}
}

func TestMigrations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "dk.db")
	st, err := Open(ctx, path, "")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := st.SchemaVersion(ctx); v != len(migrations) {
		t.Errorf("version = %d, want %d", v, len(migrations))
	}
	saveScan(t, st, "web", time.Now(), Plan{Mode: ModeDeep})
	st.Close()

	// Reopening keeps data and does not re-run migrations.
	st, err = Open(ctx, path, "")
	if err != nil {
		t.Fatal(err)
	}
	hs, _ := st.Hosts(ctx)
	if len(hs) != 1 {
		t.Errorf("hosts after reopen = %d", len(hs))
	}
	// A database from a newer Driftkey is refused rather than damaged.
	if _, err := st.db.Exec(`UPDATE schema_version SET version = 999`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := Open(ctx, path, ""); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("err = %v, want newer-schema refusal", err)
	}
}

func TestParseRetention(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"90d", 90 * 24 * time.Hour, false}, {"12h", 12 * time.Hour, false}, {"2w", 14 * 24 * time.Hour, false},
		{"", 0, false}, {"0", 0, false}, {"abc", 0, true}, {"-1d", 0, true}, {"10y", 0, true}, {"d", 0, true},
	}
	for _, tc := range tests {
		got, err := ParseRetention(tc.in)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("ParseRetention(%q) = %v, %v", tc.in, got, err)
		}
	}
}

func TestScanRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	started := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	saved := saveScan(t, st, "web", started, Plan{
		Mode:     ModeDeep,
		Summary:  js(map[string]int{"items_added": 2}),
		Findings: []Finding{{CheckID: "P1", Technique: "T1", Severity: "high", Title: "t", Detail: "d", Evidence: map[string]string{"pid": "1"}, Key: "P1:/x", BaselineStatus: FindingSuspect, ItemKind: "finding", ItemKey: "P1:/x"}},
		Items:    []ItemOp{ins("listener", "tcp:0.0.0.0:22:sshd", StatusPending), ins("finding", "P1:/x", StatusSuspicious)},
	})
	if saved.ScanID == 0 || saved.Baseline.Pending != 1 || saved.Baseline.Suspicious != 1 {
		t.Fatalf("saved = %+v", saved)
	}
	rec, fs, facts, err := st.GetScan(ctx, saved.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Target != "web" || rec.Mode != ModeDeep || rec.Status != ScanOK || !rec.StartedAt.Equal(started) || rec.DurationMS != 12 {
		t.Errorf("rec = %+v", rec)
	}
	if len(fs) != 1 || fs[0].Evidence["pid"] != "1" || fs[0].BaselineStatus != FindingSuspect {
		t.Errorf("findings = %+v", fs)
	}
	if string(facts) != `{"a":"b"}` {
		t.Errorf("facts = %s", facts)
	}
	h, err := st.HostByTarget(ctx, "web")
	if err != nil || h.Hostname != "web" || h.Kernel != "Linux" || h.LastScanAt.IsZero() {
		t.Errorf("host = %+v, %v", h, err)
	}
	if _, err := st.HostByTarget(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
	if _, _, _, err := st.GetScan(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}

	sums, _ := st.Hosts(ctx)
	if len(sums) != 1 || sums[0].ActiveFindings != 1 || sums[0].Pending != 1 || sums[0].NeedsReview != 2 {
		t.Errorf("hosts = %+v", sums)
	}
	// An error scan shows in the list but does not become the "latest" scan.
	eid, err := st.RecordError(ctx, "web", time.Now(), 5, "dial: refused")
	if err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListScans(ctx, 10)
	if len(list) != 2 || list[0].ID != eid || list[0].Status != ScanError || list[0].Error == "" {
		t.Errorf("list = %+v", list)
	}
	if id, _ := st.LatestScanID(ctx, h.ID); id != saved.ScanID {
		t.Errorf("latest = %d", id)
	}
}

func TestFactsCompression(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	big := map[string]string{"blob": strings.Repeat("abcdefgh", 30000)}
	saved, err := st.ApplyScan(ctx, ScanInput{Target: "h", StartedAt: time.Now(), Facts: js(big)},
		func(json.RawMessage, []Item) (Plan, error) { return Plan{Mode: ModeDeep}, nil })
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var gz bool
	st.db.QueryRow(`SELECT length(data_json), compressed FROM facts WHERE scan_id=?`, saved.ScanID).Scan(&n, &gz)
	if !gz || n > 20000 {
		t.Errorf("stored %d bytes, compressed=%v", n, gz)
	}
	_, _, facts, err := st.GetScan(ctx, saved.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(facts, &got); err != nil || got["blob"] != big["blob"] {
		t.Errorf("round trip failed: %v", err)
	}
}

func TestRetentionPrunesFactsOnly(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "dk.db")
	st, err := Open(ctx, path, "90d")
	if err != nil {
		t.Fatal(err)
	}
	old := saveScan(t, st, "web", time.Now().Add(-100*24*time.Hour), Plan{Mode: ModeDeep,
		Findings: []Finding{{CheckID: "P1", Severity: "high"}}})
	recent := saveScan(t, st, "web", time.Now().Add(-10*24*time.Hour), Plan{Mode: ModeNormal})
	st.Close()

	st, err = Open(ctx, path, "90d") // retention runs on open
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, fs, facts, err := st.GetScan(ctx, old.ScanID)
	if err != nil || rec.ID == 0 || len(fs) != 1 || facts != nil {
		t.Errorf("old scan: rec %v findings %d facts %s err %v", rec.ID, len(fs), facts, err)
	}
	if _, _, facts, _ := st.GetScan(ctx, recent.ScanID); facts == nil {
		t.Error("recent facts were pruned")
	}
	// Retention "" keeps everything.
	st2, _ := Open(ctx, filepath.Join(t.TempDir(), "x.db"), "")
	defer st2.Close()
	saveScan(t, st2, "web", time.Now().Add(-1000*24*time.Hour), Plan{Mode: ModeDeep})
	n, _ := st2.PruneFacts(ctx, time.Now().Add(-time.Hour))
	if n != 1 {
		t.Errorf("PruneFacts removed %d", n)
	}
}

func TestItemOpsAndDecide(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	s1 := saveScan(t, st, "web", time.Now(), Plan{Mode: ModeDeep, Items: []ItemOp{
		ins("listener", "a", StatusPending), ins("listener", "b", StatusPending), ins("cron", "c", StatusPending), ins("finding", "f", StatusSuspicious),
	}})
	items, _ := st.Baseline(ctx, s1.HostID, "", "")
	if len(items) != 4 || items[0].Kind != "cron" {
		t.Fatalf("items = %+v", items)
	}
	if got, _ := st.Baseline(ctx, s1.HostID, StatusPending, "listener"); len(got) != 2 {
		t.Errorf("pending listeners = %d", len(got))
	}
	rv, _ := st.ReviewItems(ctx, s1.HostID)
	if len(rv) != 4 {
		t.Errorf("review = %d, want 4 (incl. auto-suspicious)", len(rv))
	}

	if err := st.Decide(ctx, s1.HostID, []Decision{{Kind: "listener", Key: "a", Status: StatusAccepted}, {Kind: "finding", Key: "f", Status: StatusSuspicious}}); err != nil {
		t.Fatal(err)
	}
	rv, _ = st.ReviewItems(ctx, s1.HostID)
	if len(rv) != 2 {
		t.Errorf("review after decide = %d, want 2", len(rv))
	}
	// Unknown item: nothing is applied.
	err := st.Decide(ctx, s1.HostID, []Decision{{Kind: "listener", Key: "b", Status: StatusAccepted}, {Kind: "listener", Key: "zzz", Status: StatusAccepted}})
	var unk ErrUnknownItem
	if !errors.As(err, &unk) {
		t.Fatalf("err = %v", err)
	}
	if got, _ := st.Baseline(ctx, s1.HostID, StatusAccepted, ""); len(got) != 1 {
		t.Errorf("accepted = %d, decision batch was not atomic", len(got))
	}
	if err := st.Decide(ctx, s1.HostID, []Decision{{Kind: "listener", Key: "b", Status: "bogus"}}); err == nil {
		t.Error("bad status accepted")
	}

	// Second scan: update keeps status, repending resets, delete removes, insert is idempotent.
	saveScan(t, st, "web", time.Now(), Plan{Mode: ModeNormal, Items: []ItemOp{
		{Op: OpUpdate, Kind: "listener", Key: "a", Label: "new label", Data: js(map[string]string{"k": "2"})},
		{Op: OpRepend, Kind: "finding", Key: "f", Label: "f", Data: js(map[string]string{})},
		{Op: OpDelete, Kind: "cron", Key: "c"},
		ins("listener", "a", StatusPending),
	}})
	items, _ = st.Baseline(ctx, s1.HostID, "", "")
	got := map[string]Item{}
	for _, it := range items {
		got[it.Kind+"/"+it.Key] = it
	}
	if len(items) != 3 || got["listener/a"].Status != StatusAccepted || got["listener/a"].Label != "new label" ||
		got["finding/f"].Status != StatusPending || !got["finding/f"].DecidedAt.IsZero() {
		t.Errorf("items = %+v", items)
	}

	kc, _ := st.KindCounts(ctx, s1.HostID)
	if kc["listener"][StatusAccepted] != 1 || kc["listener"][StatusPending] != 1 {
		t.Errorf("kind counts = %v", kc)
	}
}

func TestDecideUpdatesLatestScanFindings(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	s := saveScan(t, st, "web", time.Now(), Plan{Mode: ModeDeep,
		Findings: []Finding{{CheckID: "P2", Severity: "medium", Key: "P2:/opt/x", ItemKind: "finding", ItemKey: "P2:/opt/x"}},
		Items:    []ItemOp{ins("finding", "P2:/opt/x", StatusPending)}})
	if err := st.Decide(ctx, s.HostID, []Decision{{Kind: "finding", Key: "P2:/opt/x", Status: StatusAccepted}}); err != nil {
		t.Fatal(err)
	}
	fs, _ := st.Findings(ctx, s.ScanID)
	if fs[0].BaselineStatus != FindingBaselined {
		t.Errorf("status = %s", fs[0].BaselineStatus)
	}
	hs, _ := st.Hosts(ctx)
	if hs[0].ActiveFindings != 0 {
		t.Errorf("active = %d", hs[0].ActiveFindings)
	}
}

func TestAcceptAll(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	s := saveScan(t, st, "web", time.Now(), Plan{Mode: ModeDeep, Items: []ItemOp{ins("listener", "a", StatusPending), ins("cron", "old", StatusPending)}})
	n, err := st.AcceptAll(ctx, s.HostID, []ItemOp{ins("listener", "a", ""), ins("user", "new", "")})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := st.BaselineCounts(ctx, s.HostID)
	if c.Accepted != 3 || c.Pending != 0 || n != 3 {
		t.Errorf("counts = %+v, n = %d", c, n)
	}
	if n, _ := st.AcceptAll(ctx, s.HostID, []ItemOp{ins("listener", "a", "")}); n != 0 {
		t.Errorf("second accept changed %d", n)
	}
}

func TestPlanErrorRollsBack(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	_, err := st.ApplyScan(ctx, ScanInput{Target: "h", StartedAt: time.Now()}, func(json.RawMessage, []Item) (Plan, error) { return Plan{}, errors.New("boom") })
	if err == nil {
		t.Fatal("want error")
	}
	if hs, _ := st.Hosts(ctx); len(hs) != 0 {
		t.Errorf("host left behind: %v", hs)
	}
	_, err = st.ApplyScan(ctx, ScanInput{Target: "h", StartedAt: time.Now()}, func(json.RawMessage, []Item) (Plan, error) {
		return Plan{Mode: ModeDeep, Items: []ItemOp{ins("a", "b", "bogus")}}, nil
	})
	if err == nil {
		t.Fatal("constraint violation should fail")
	}
	var n int
	st.db.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n)
	if n != 0 {
		t.Errorf("scan row survived rollback: %d", n)
	}
}

// Scans, decisions and reads at the same time must neither fail nor lose updates.
func TestConcurrentUse(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	first := saveScan(t, st, "web", time.Now(), Plan{Mode: ModeDeep})
	var ops []ItemOp
	for i := 0; i < 50; i++ {
		ops = append(ops, ins("listener", fmt.Sprint("k", i), StatusPending))
	}
	saveScan(t, st, "web", time.Now(), Plan{Mode: ModeDeep, Items: ops})

	var wg sync.WaitGroup
	errc := make(chan error, 200)
	for i := 0; i < 50; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			err := st.Decide(ctx, first.HostID, []Decision{{Kind: "listener", Key: fmt.Sprint("k", i), Status: StatusAccepted}})
			errc <- err
		}()
		go func() {
			defer wg.Done()
			_, err := st.ApplyScan(ctx, ScanInput{Target: fmt.Sprint("t", i%3), StartedAt: time.Now()},
				func(json.RawMessage, []Item) (Plan, error) {
					return Plan{Mode: ModeNormal, Items: []ItemOp{ins("cron", fmt.Sprint(i), StatusPending)}}, nil
				})
			errc <- err
		}()
		go func() {
			defer wg.Done()
			_, err := st.Hosts(ctx)
			errc <- err
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil {
			t.Error(err)
		}
	}
	c, _ := st.BaselineCounts(ctx, first.HostID)
	if c.Accepted != 50 || c.Pending != 0 {
		t.Errorf("counts = %+v", c)
	}
}

func TestAIReport(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	saved, err := st.ApplyScan(ctx, ScanInput{Target: "web"}, func(json.RawMessage, []Item) (Plan, error) { return Plan{Mode: ModeDeep}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AIReport(ctx, saved.ScanID); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing report: %v", err)
	}
	for _, r := range []string{`{"summary":"a"}`, `{"summary":"b"}`} {
		if err := st.SaveAIReport(ctx, saved.ScanID, "m", json.RawMessage(r)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.AIReport(ctx, saved.ScanID)
	if err != nil || string(got) != `{"summary":"b"}` {
		t.Errorf("report = %s, %v", got, err)
	}
}

func TestActivity(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id1, err := st.LogActivity(ctx, Activity{Who: "nick", Client: "cli 1", Tool: "search_fleet", Summary: "2 hosts", Result: json.RawMessage(`{"n":2}`)})
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := st.LogActivity(ctx, Activity{Tool: "list_hosts"})
	list, err := st.ActivitySince(ctx, 0, 10)
	if err != nil || len(list) != 2 || list[0].ID != id2 || list[1].Who != "nick" || list[1].Result != nil {
		t.Fatalf("%+v %v", list, err)
	}
	if list, _ = st.ActivitySince(ctx, id1, 10); len(list) != 1 {
		t.Errorf("after: %+v", list)
	}
	a, err := st.ActivityByID(ctx, id1)
	if err != nil || a == nil || string(a.Result) != `{"n":2}` || string(a.Input) != "{}" {
		t.Errorf("%+v %v", a, err)
	}
	if a, _ := st.ActivityByID(ctx, 999); a != nil {
		t.Error("missing record found")
	}
	if _, err := st.LogActivity(ctx, Activity{Tool: "x", Result: make(json.RawMessage, maxActivityResult+1)}); err != ErrActivityTooLarge {
		t.Errorf("big: %v", err)
	}
}
