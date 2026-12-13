package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

const testAddr = "127.0.0.1:8765"

func newTestServer(t *testing.T, fake func(dest string) (*scan.Result, error)) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	sshCfg := filepath.Join(dir, "ssh.config")
	if err := os.WriteFile(sshCfg, []byte("Host lab-web lab-db\n  HostName 127.0.0.1\nHost *.internal !bad\n  User x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.SSH.ConfigFiles = nil
	s, err := New(Options{
		Config:     cfg,
		SSHConfigs: []string{sshCfg},
		Version:    "test",
		Scan: func(_ context.Context, _ *config.Config, dest string, _ scan.Options) (*scan.Result, error) {
			return fake(dest)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(testAddr)
}

func do(t *testing.T, h http.Handler, method, path, token, host, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = host
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func okScan(dest string) (*scan.Result, error) {
	return &scan.Result{Target: dest, Hostname: dest, Kernel: "Linux", Processes: []collect.Process{{PID: 1, User: "root", Cmdline: "<script>alert(1)</script>"}}, Counts: scan.Counts{Processes: 1}, Findings: []checks.Finding{{CheckID: "P1", Severity: checks.High, Evidence: map[string]string{"pid": "1"}}}}, nil
}

func TestTokenRequired(t *testing.T) {
	s, h := newTestServer(t, okScan)
	for _, tok := range []string{"", "wrong", s.Token() + "x"} {
		if rec := do(t, h, "GET", "/api/info", tok, testAddr, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("token %q: status %d, want 401", tok, rec.Code)
		}
	}
	if rec := do(t, h, "GET", "/api/info", s.Token(), testAddr, ""); rec.Code != http.StatusOK {
		t.Errorf("good token: status %d", rec.Code)
	}
}

func TestHostHeaderChecked(t *testing.T) {
	s, h := newTestServer(t, okScan)
	for _, host := range []string{"evil.example:8765", "127.0.0.1:9999", "localhost.evil.example:8765", ""} {
		if rec := do(t, h, "GET", "/api/info", s.Token(), host, ""); rec.Code != http.StatusForbidden {
			t.Errorf("host %q: status %d, want 403", host, rec.Code)
		}
		if rec := do(t, h, "GET", "/", "", host, ""); rec.Code != http.StatusForbidden {
			t.Errorf("host %q on /: status %d, want 403", host, rec.Code)
		}
	}
	for _, host := range []string{"127.0.0.1:8765", "localhost:8765", "[::1]:8765"} {
		if rec := do(t, h, "GET", "/api/info", s.Token(), host, ""); rec.Code != http.StatusOK {
			t.Errorf("host %q: status %d, want 200", host, rec.Code)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	_, h := newTestServer(t, okScan)
	rec := do(t, h, "GET", "/", "", testAddr, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("missing X-Frame-Options")
	}
}

func TestHostsListsConcreteAliases(t *testing.T) {
	s, h := newTestServer(t, okScan)
	rec := do(t, h, "GET", "/api/hosts", s.Token(), testAddr, "")
	var body struct {
		Hosts []struct{ Alias string } `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range body.Hosts {
		got = append(got, x.Alias)
	}
	if strings.Join(got, ",") != "lab-web,lab-db" {
		t.Errorf("hosts = %v, want [lab-web lab-db]", got)
	}
}

func TestScanAndHistory(t *testing.T) {
	s, h := newTestServer(t, func(dest string) (*scan.Result, error) {
		if dest == "down" {
			return nil, errors.New("connect 10.0.0.9:22: connection refused")
		}
		return okScan(dest)
	})
	tok := s.Token()

	rec := do(t, h, "POST", "/api/scans", tok, testAddr, `{"target":" lab-web "}`)
	var sc Scan
	if err := json.Unmarshal(rec.Body.Bytes(), &sc); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("scan: %d %s", rec.Code, rec.Body)
	}
	if sc.Status != "ok" || sc.Target != "lab-web" || sc.Result == nil || len(sc.Result.Processes) != 1 {
		t.Errorf("scan = %+v", sc)
	}

	rec = do(t, h, "POST", "/api/scans", tok, testAddr, `{"target":"down"}`)
	_ = json.Unmarshal(rec.Body.Bytes(), &sc)
	if rec.Code != http.StatusOK || sc.Status != "error" || !strings.Contains(sc.Error, "connection refused") {
		t.Errorf("failed scan: %d %+v", rec.Code, sc)
	}

	rec = do(t, h, "GET", "/api/scans", tok, testAddr, "")
	var list struct{ Scans []Summary }
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Scans) != 2 || list.Scans[0].Target != "down" || list.Scans[1].ProcessCount != 1 {
		t.Errorf("history = %+v", list.Scans)
	}

	if rec = do(t, h, "GET", "/api/scans/1", tok, testAddr, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"lab-web"`) {
		t.Errorf("get scan 1: %d %s", rec.Code, rec.Body)
	}
	// JSON encoding escapes HTML, so hostile process args can't become markup.
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Error("process args were not HTML-escaped in JSON")
	}
	if rec = do(t, h, "GET", "/api/scans/99", tok, testAddr, ""); rec.Code != http.StatusNotFound {
		t.Errorf("missing scan: %d", rec.Code)
	}
}

func TestScanRejectsBadTargets(t *testing.T) {
	s, h := newTestServer(t, func(string) (*scan.Result, error) {
		t.Fatal("scan should not run")
		return nil, nil
	})
	for _, body := range []string{`{"target":""}`, `{"target":"-oProxyCommand=x"}`, `{"target":"a b"}`, `{"target":"a\nb"}`, `not json`, `{"target":"` + strings.Repeat("a", 300) + `"}`} {
		if rec := do(t, h, "POST", "/api/scans", s.Token(), testAddr, body); rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status %d, want 400", body, rec.Code)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8765": true, "[::1]:0": true, "localhost:1": true,
		"0.0.0.0:8765": false, ":8765": false, "10.0.0.5:80": false, "bad": false,
	} {
		if got := IsLoopback(addr); got != want {
			t.Errorf("IsLoopback(%q) = %v", addr, got)
		}
	}
}

func TestScanJSONContract(t *testing.T) {
	s, h := newTestServer(t, func(dest string) (*scan.Result, error) {
		r := scan.NewResult(collect.Facts{Processes: []collect.Process{{PID: 1}}}, nil, nil)
		r.Target = dest
		return r, nil
	})
	rec := do(t, h, "POST", "/api/scans", s.Token(), testAddr, `{"target":"x"}`)
	var top struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &top); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"target", "hostname", "kernel", "release", "user", "addr", "started_at", "collected_at",
		"duration_ms", "counts", "errors", "findings", "processes", "sockets", "users", "cron", "units", "keys"} {
		if _, ok := top.Result[k]; !ok {
			t.Errorf("result lacks %q", k)
		}
	}
	for _, k := range []string{"errors", "findings", "sockets", "users", "cron", "units", "keys"} {
		if string(top.Result[k]) != "[]" {
			t.Errorf("%s = %s, want []", k, top.Result[k])
		}
	}
}
