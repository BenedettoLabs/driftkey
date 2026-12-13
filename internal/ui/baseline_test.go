package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func storeServer(t *testing.T) (*Server, http.Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "dk.db"), "90d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Default()
	cfg.SSH.ConfigFiles = nil
	facts := collect.Facts{
		Host:  collect.Host{Hostname: "web", Kernel: "Linux"},
		Users: []collect.User{{Name: "root", UID: 0, Shell: "/bin/bash"}},
		Sockets: []collect.Socket{
			{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 22, Procs: []collect.SocketProc{{Name: "sshd", PID: 1}}},
		},
		Processes: []collect.Process{{PID: 1, Exe: "/usr/sbin/sshd", Comm: "sshd"}},
	}
	s, err := New(Options{
		Config: cfg, Store: st, Version: "test",
		Scan: func(ctx context.Context, _ *config.Config, dest string, o scan.Options) (*scan.Result, error) {
			if dest == "down" {
				return nil, context.DeadlineExceeded
			}
			return scan.Process(ctx, o.Store, scan.Meta{Target: dest, StartedAt: time.Now(), ReviewAll: true}, facts, nil)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(testAddr), st
}

func decode(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
}

func TestStoreBackedScanHistory(t *testing.T) {
	s, h, _ := storeServer(t)
	rec := do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	var sc Scan
	decode(t, rec, &sc)
	if rec.Code != 200 || sc.ID == 0 || sc.Status != "ok" || sc.Mode != "deep" || sc.Result == nil || sc.Result.ScanID != int64(sc.ID) {
		t.Fatalf("scan = %d %+v", rec.Code, sc)
	}
	rec = do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"down"}`)
	var bad Scan
	decode(t, rec, &bad)
	if bad.Status != "error" || bad.ID == 0 || bad.Error == "" {
		t.Errorf("failed scan = %+v", bad)
	}

	rec = do(t, h, "GET", "/api/scans", s.Token(), testAddr, "")
	var list struct{ Scans []Summary }
	decode(t, rec, &list)
	if len(list.Scans) != 2 || list.Scans[0].ID != bad.ID || list.Scans[1].ProcessCount != 1 || list.Scans[1].Hostname != "web" || list.Scans[1].Mode != "deep" {
		t.Errorf("list = %+v", list.Scans)
	}

	rec = do(t, h, "GET", "/api/scans/"+itoa(sc.ID), s.Token(), testAddr, "")
	var got Scan
	decode(t, rec, &got)
	if rec.Code != 200 || got.Result == nil || len(got.Result.Processes) != 1 || got.Result.Mode != "deep" || got.Result.Baseline.Pending == 0 {
		t.Errorf("get = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, "GET", "/api/scans/"+itoa(bad.ID), s.Token(), testAddr, "")
	var failed Scan
	decode(t, rec, &failed)
	got = failed
	if rec.Code != 200 || got.Status != "error" || got.Result != nil {
		t.Errorf("get failed scan = %d %s", rec.Code, rec.Body.String())
	}
	if rec = do(t, h, "GET", "/api/scans/9999", s.Token(), testAddr, ""); rec.Code != 404 {
		t.Errorf("missing scan status %d", rec.Code)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestHostsIncludeKnown(t *testing.T) {
	s, h, _ := storeServer(t)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	rec := do(t, h, "GET", "/api/hosts", s.Token(), testAddr, "")
	var body struct {
		Hosts []map[string]any
		Known []store.HostSummary
	}
	decode(t, rec, &body)
	if rec.Code != 200 || body.Hosts == nil || len(body.Known) != 1 || body.Known[0].Target != "web" || body.Known[0].NeedsReview == 0 {
		t.Errorf("hosts = %d %s", rec.Code, rec.Body.String())
	}
}

func TestBaselineEndpointsAndDecisions(t *testing.T) {
	s, h, st := storeServer(t)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)

	rec := do(t, h, "GET", "/api/hosts/web/baseline?status=pending", s.Token(), testAddr, "")
	var bl struct {
		Target string
		Counts store.Counts
		Items  []struct {
			Kind, Key, Label, Status, Question string
			Data                               map[string]string
		}
	}
	decode(t, rec, &bl)
	if rec.Code != 200 || bl.Target != "web" || len(bl.Items) < 3 || bl.Counts.Pending != len(bl.Items) {
		t.Fatalf("baseline = %d %s", rec.Code, rec.Body.String())
	}
	var listenerKey string
	for _, it := range bl.Items {
		if it.Status != "pending" || it.Question == "" || it.Data == nil {
			t.Errorf("item = %+v", it)
		}
		if it.Kind == "listener" {
			listenerKey = it.Key
		}
	}
	if rec = do(t, h, "GET", "/api/hosts/web/baseline?kind=cron", s.Token(), testAddr, ""); !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Errorf("empty kind filter: %s", rec.Body.String())
	}
	for _, path := range []string{"/api/hosts/web/baseline?status=bogus", "/api/hosts/web/baseline?kind=bogus"} {
		if rec = do(t, h, "GET", path, s.Token(), testAddr, ""); rec.Code != 400 {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	if rec = do(t, h, "GET", "/api/hosts/ghost/baseline", s.Token(), testAddr, ""); rec.Code != 404 {
		t.Errorf("unknown host: %d", rec.Code)
	}

	post := func(body string) *httptest.ResponseRecorder {
		return do(t, h, "POST", "/api/hosts/web/baseline/decisions", s.Token(), testAddr, body)
	}
	good := `[{"kind":"listener","key":` + jsonStr(listenerKey) + `,"status":"accepted"}]`
	bad := []struct{ name, body string }{
		{"unknown field", `[{"kind":"listener","key":"x","status":"accepted","note":"hi"}]`},
		{"bad status", `[{"kind":"listener","key":` + jsonStr(listenerKey) + `,"status":"pending"}]`},
		{"bad kind", `[{"kind":"nope","key":"x","status":"accepted"}]`},
		{"unknown key", `[{"kind":"listener","key":"tcp:1.2.3.4:1:x","status":"accepted"}]`},
		{"mixed good and unknown key is atomic", `[` + good[1:len(good)-1] + `,{"kind":"user","key":"ghost","status":"accepted"}]`},
		{"empty key", `[{"kind":"user","key":"","status":"accepted"}]`},
		{"object not array", `{"kind":"user","key":"a","status":"accepted"}`},
		{"empty array", `[]`},
		{"trailing data", good + `[]`},
		{"not json", `nope`},
	}
	for _, tc := range bad {
		if rec := post(tc.body); rec.Code != 400 {
			t.Errorf("%s: status %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}
	host, _ := st.HostByTarget(context.Background(), "web")
	if c, _ := st.BaselineCounts(context.Background(), host.ID); c.Accepted != 0 {
		t.Errorf("rejected requests changed the baseline: %+v", c)
	}
	if rec := post(`[` + strings.Repeat(" ", 1<<20) + `]`); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", rec.Code)
	}

	rec = post(good)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"updated":1`) {
		t.Fatalf("good decision: %d %s", rec.Code, rec.Body.String())
	}
	if c, _ := st.BaselineCounts(context.Background(), host.ID); c.Accepted != 1 {
		t.Errorf("counts = %+v", c)
	}
	rec = do(t, h, "GET", "/api/hosts/web/baseline?status=accepted", s.Token(), testAddr, "")
	if !strings.Contains(rec.Body.String(), jsonStr(listenerKey)) {
		t.Errorf("accepted list lacks item: %s", rec.Body.String())
	}
	rec = do(t, h, "GET", "/api/hosts/web/baseline?status=review", s.Token(), testAddr, "")
	if strings.Contains(rec.Body.String(), jsonStr(listenerKey)) {
		t.Errorf("review list still has accepted item")
	}
}

func jsonStr(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestDecisionRoutesAreProtected(t *testing.T) {
	s, h, _ := storeServer(t)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	body := `[{"kind":"user","key":"root:0:/bin/bash","status":"accepted"}]`
	for _, path := range []string{"/api/hosts/web/baseline/decisions"} {
		if rec := do(t, h, "POST", path, "", testAddr, body); rec.Code != 401 {
			t.Errorf("no token: %d", rec.Code)
		}
		if rec := do(t, h, "POST", path, "wrong", testAddr, body); rec.Code != 401 {
			t.Errorf("wrong token: %d", rec.Code)
		}
		if rec := do(t, h, "POST", path, s.Token(), "evil.example:8765", body); rec.Code != 403 {
			t.Errorf("bad host: %d", rec.Code)
		}
	}
	if rec := do(t, h, "GET", "/api/hosts/web/baseline", "", testAddr, ""); rec.Code != 401 {
		t.Errorf("baseline without token: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/hosts/web/baseline", s.Token(), "evil.example:8765", ""); rec.Code != 403 {
		t.Errorf("baseline with bad host: %d", rec.Code)
	}
	// GET on the decisions route is not allowed.
	if rec := do(t, h, "GET", "/api/hosts/web/baseline/decisions", s.Token(), testAddr, ""); rec.Code == 200 {
		t.Errorf("GET decisions: %d", rec.Code)
	}
}

// Scans and decisions at the same time (run with -race).
func TestConcurrentScansAndDecisions(t *testing.T) {
	s, h, _ := storeServer(t)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			if rec := do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`); rec.Code != 200 && rec.Code != 429 { // 429: all scan slots busy
				t.Errorf("scan: %d %s", rec.Code, rec.Body.String())
			}
		}()
		go func() {
			defer wg.Done()
			rec := do(t, h, "POST", "/api/hosts/web/baseline/decisions", s.Token(), testAddr, `[{"kind":"user","key":"root:0:/bin/bash","status":"accepted"}]`)
			if rec.Code != 200 {
				t.Errorf("decide: %d %s", rec.Code, rec.Body.String())
			}
		}()
		go func() {
			defer wg.Done()
			if rec := do(t, h, "GET", "/api/hosts/web/baseline?status=pending", s.Token(), testAddr, ""); rec.Code != 200 {
				t.Errorf("get: %d", rec.Code)
			}
		}()
	}
	wg.Wait()
}

func TestHostScansHistory(t *testing.T) {
	s, h, _ := storeServer(t)
	path := "/api/hosts/web/scans"
	if rec := do(t, h, "GET", path, "", testAddr, ""); rec.Code != 401 {
		t.Errorf("no token: %d", rec.Code)
	}
	if rec := do(t, h, "GET", path, s.Token(), "evil.example:8765", ""); rec.Code != 403 {
		t.Errorf("bad host: %d", rec.Code)
	}
	if rec := do(t, h, "GET", path, s.Token(), testAddr, ""); rec.Code != 404 {
		t.Errorf("unknown host: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/hosts/-x/scans", s.Token(), testAddr, ""); rec.Code != 400 {
		t.Errorf("bad target: %d", rec.Code)
	}
	if rec := do(t, h, "POST", path, s.Token(), testAddr, ""); rec.Code == 200 {
		t.Errorf("POST allowed: %d", rec.Code)
	}
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"web"}`)
	do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"other"}`)
	rec := do(t, h, "GET", path, s.Token(), testAddr, "")
	var body struct {
		Target string
		Scans  []Summary
	}
	decode(t, rec, &body)
	if rec.Code != 200 || body.Target != "web" || len(body.Scans) != 2 || body.Scans[0].ID < body.Scans[1].ID ||
		body.Scans[1].Mode == "" || body.Scans[0].Findings == nil {
		t.Fatalf("history = %d %s", rec.Code, rec.Body.String())
	}
	for _, sc := range body.Scans {
		if sc.Target != "web" {
			t.Errorf("foreign scan in history: %+v", sc)
		}
	}
}
