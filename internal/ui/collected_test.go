package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestCollectedFiles(t *testing.T) {
	s, h, _ := storeServer(t)
	call := func(method, path, body string) (int, string) {
		rec := do(t, h, method, path, s.Token(), testAddr, body)
		return rec.Code, rec.Body.String()
	}
	if code, body := call("GET", "/api/collect-script", ""); code != 200 || !strings.Contains(body, "driftkey-collect 1") {
		t.Errorf("script: %d", code)
	}
	file := func(at time.Time, host string) string {
		uname := "Linux " + host + "\n"
		return fmt.Sprintf("driftkey-collect 1\nscripts x\ntime %d\npid 9\nstep uname 0 %d 0\n%s\n\nend 1 %d\n", at.Unix(), len(uname), uname, at.Unix()+3)
	}
	good := file(time.Now().Add(-time.Minute), "web01")
	if rec := do(t, h, "POST", "/api/collected", "", testAddr, good); rec.Code != 401 {
		t.Errorf("without a token: %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/api/collected", s.Token(), "evil.example", good); rec.Code != 403 && rec.Code != 421 {
		t.Errorf("wrong Host header: %d", rec.Code)
	}
	if code, _ := call("PUT", "/api/collected", good); code != 405 {
		t.Errorf("PUT: %d", code)
	}
	if code, body := call("POST", "/api/collected", good); code != 200 || !strings.Contains(body, `"target":"file:web01"`) {
		t.Fatalf("import: %d %s", code, body)
	}
	for in, want := range map[string]string{
		good:                          "already has data",
		"hello":                       "not a file made",
		file(time.Now(), "localhost"): `"need_name":true`,
	} {
		if code, body := call("POST", "/api/collected", in); code != 400 || !strings.Contains(body, want) {
			t.Errorf("%d %s, want %s", code, body, want)
		}
	}
	big := "driftkey-collect 1\n" + strings.Repeat("x", transport.MaxCollectedFile)
	if code, _ := call("POST", "/api/collected", big); code < 400 || code >= 500 {
		t.Errorf("too large: %d", code)
	}

	// Nothing that needs a connection is accepted for it.
	for path, body := range map[string]string{
		"/api/scans":          `{"target":"file:web01"}`,
		"/api/check":          `{"target":"file:web01"}`,
		"/api/schedules":      `{"scope":"host","target":"file:web01","every_minutes":60}`,
		"/api/investigations": `{"host":"file:web01"}`,
	} {
		if code, got := call("POST", path, body); code != 400 || !strings.Contains(got, "imported from a file") {
			t.Errorf("%s: %d %s", path, code, got)
		}
	}
	if _, body := call("GET", "/api/hosts/file:web01/scans", ""); strings.Count(body, `"status":"ok"`) != 1 {
		t.Errorf("scans: %s", body)
	}
	if got, err := s.scheduleTargets(t.Context(), store.Schedule{Scope: store.ScopeAll}); err != nil || len(got) != 0 {
		t.Errorf("a schedule would scan %v, %v", got, err)
	}
}
