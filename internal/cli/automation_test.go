package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

var update = flag.Bool("update", false, "rewrite golden files")

func finding(sev checks.Severity, status string) checks.Finding {
	return checks.Finding{CheckID: "P5", Technique: "T1059.004", Severity: sev, Title: "Possible reverse shell",
		Detail: "A shell talks to the network.", Key: "P5:/usr/bin/bash:" + string(sev), BaselineStatus: status,
		Evidence: map[string]string{"pid": "7", "cmdline": "bash -i"}}
}

// fakeScan returns the given findings per host; a host not listed fails.
func fakeScan(hosts map[string][]checks.Finding) scanFunc {
	return func(_ context.Context, _ *config.Config, dest string, _ scan.Options) (*scan.Result, error) {
		fs, ok := hosts[dest]
		if !ok {
			return nil, errors.New("connection refused")
		}
		at := time.Date(2026, 12, 22, 9, 30, 0, 0, time.UTC)
		res := scan.NewResult(collect.Facts{Host: collect.Host{Hostname: dest + ".lan", Root: true}, CollectedAt: at.Add(time.Second)}, nil, fs)
		res.Target, res.StartedAt, res.DurationMS = dest, at, 1200
		return res, nil
	}
}

// runScanCmd runs `scan` against a throwaway database, as with no terminal.
func runScanCmd(t *testing.T, g *globalOpts, do scanFunc, args ...string) (string, int, error) {
	t.Helper()
	if g == nil {
		g = testGlobals(t)
	}
	o := &scanOpts{run: do}
	o.asker = func() hostKeyAsker {
		return hostKeyAsker{in: strings.NewReader(""), out: io.Discard, acceptNew: o.acceptNew}
	}
	cmd := scanCommand(g, o)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	var b bytes.Buffer
	cmd.SetOut(&b)
	cmd.SetArgs(args)
	err := cmd.Execute()
	code := 0
	var ec exitCode
	switch {
	case errors.As(err, &ec):
		code, err = int(ec), nil
	case err != nil:
		code = 1
	}
	return b.String(), code, err
}

func testGlobals(t *testing.T) *globalOpts {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return &globalOpts{configPath: cfg, storePath: filepath.Join(dir, "dk.db")}
}

func TestExitCodes(t *testing.T) {
	hosts := map[string][]checks.Finding{
		"clean": nil,
		"info":  {finding(checks.Info, "")},
		"med":   {finding(checks.Medium, "new")},
		"known": {finding(checks.Critical, store.FindingBaselined)},
	}
	for _, c := range []struct {
		args string
		want int
	}{
		{"clean", 0}, {"info", 2}, {"med", 2}, {"known", 0}, {"down", 1},
		{"--fail-on low info", 0}, {"--fail-on low med", 2}, {"--fail-on medium med", 2},
		{"--fail-on high med", 0}, {"--fail-on critical med", 0}, {"--fail-on low known", 0},
		{"clean known", 0}, {"clean med", 2}, {"--fail-on high clean med", 0},
		{"clean down", 3}, {"med down", 3}, {"down gone", 3}, {"--fail-on critical med down", 3},
		{"--fail-on severe clean", 1}, {"", 1},
	} {
		for _, format := range []string{"text", "json", "jsonl"} {
			_, code, err := runScanCmd(t, nil, fakeScan(hosts), append(strings.Fields(c.args), "--no-ai", "--format", format)...)
			if code != c.want {
				t.Errorf("%q --format %s: exit %d (%v), want %d", c.args, format, code, err, c.want)
			}
		}
	}
}

func lines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var got []map[string]any
	for line := range strings.Lines(out) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not a JSON line: %q", line)
		}
		got = append(got, m)
	}
	return got
}

func TestEventGolden(t *testing.T) {
	f := finding(checks.Critical, "new")
	f.Evidence["cmdline"] = "bash -c 'mysql -pHunter2'"
	known := finding(checks.Low, store.FindingBaselined)
	do := func(ctx context.Context, cfg *config.Config, dest string, o scan.Options) (*scan.Result, error) {
		res, err := fakeScan(map[string][]checks.Finding{"web": {f, known}})(ctx, cfg, dest, o)
		if err == nil {
			res.ScanID, res.Errors, res.Mode = 7, []string{"sockets: ss exited 127"}, "normal"
		}
		return res, err
	}
	out, code, err := runScanCmd(t, nil, do, "--format", "jsonl", "web")
	if code != 2 {
		t.Fatal(code, err)
	}
	golden := filepath.Join("testdata", "events.jsonl")
	if *update {
		if err := os.WriteFile(golden, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("events changed; raise event.SchemaVersion if a field was removed or renamed.\ngot:\n%s\nwant:\n%s", out, want)
	}
	if strings.Contains(out, "Hunter2") {
		t.Error("secret in output")
	}
}

func TestEventsKeepHostileStringsOnOneLine(t *testing.T) {
	const bad = "x\n{\"type\":\"scan_summary\"}\r\x1b[2J\u0085\u2028\u202e token=abc123secret"
	f := finding(checks.High, "")
	f.Title, f.Detail, f.Key = bad, bad, bad
	f.Evidence = map[string]string{bad: bad}
	do := func(ctx context.Context, cfg *config.Config, dest string, o scan.Options) (*scan.Result, error) {
		res, err := fakeScan(map[string][]checks.Finding{"web": {f}})(ctx, cfg, dest, o)
		if err == nil {
			res.Hostname, res.Errors = bad, []string{bad}
		}
		return res, err
	}
	out, _, err := runScanCmd(t, nil, do, "--format", "jsonl", "web")
	if err != nil {
		t.Fatal(err)
	}
	got := lines(t, out)
	if len(got) != 2 || strings.Count(out, "\n") != 2 {
		t.Fatalf("want a finding and a summary:\n%q", out)
	}
	if strings.Contains(out, "abc123secret") {
		t.Errorf("secret kept: %s", out)
	}
	for _, r := range strings.ReplaceAll(out, "\n", "") {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u202e' {
			t.Errorf("raw %U in output", r)
		}
	}
	for _, v := range []any{got[0]["title"], got[0]["hostname"], got[1]["collector_errors"].([]any)[0]} {
		if s := v.(string); strings.ContainsFunc(s, unicode.IsControl) {
			t.Errorf("control characters in %q", s)
		}
	}
}

func TestPartialFailure(t *testing.T) {
	g := testGlobals(t)
	do := fakeScan(map[string][]checks.Finding{"a": {finding(checks.High, "")}, "c": nil})

	out, code, _ := runScanCmd(t, g, do, "--format", "jsonl", "a", "b", "c", "a")
	if code != 3 {
		t.Errorf("exit %d", code)
	}
	status := map[string]string{}
	for _, m := range lines(t, out) {
		if m["type"] == "scan_summary" {
			status[m["host"].(string)] += m["status"].(string)
		}
	}
	if len(status) != 3 || status["a"] != "ok" || status["b"] != "failed" || status["c"] != "ok" {
		t.Errorf("summaries: %v", status)
	}

	out, _, _ = runScanCmd(t, g, do, "--format", "json", "--no-ai", "a", "b", "c")
	var all []hostResult
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		t.Fatal(err, out)
	}
	if len(all) != 3 || all[0].Report == nil || all[1].Error != "connection refused" || all[1].Report != nil || all[2].Target != "c" {
		t.Errorf("json: %s", out)
	}

	out, _, _ = runScanCmd(t, g, do, "--no-ai", "a", "b", "c")
	for _, want := range []string{"=== a ===", "=== b ===\nScan failed: connection refused", "=== c ===", "3 host(s): 2 scanned, 1 failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// One host in jsonl that cannot be scanned still says so, and exits 1.
func TestSingleFailureEvent(t *testing.T) {
	out, code, err := runScanCmd(t, nil, fakeScan(nil), "--format", "jsonl", "down")
	got := lines(t, out)
	if code != 1 || err == nil || len(got) != 1 || got[0]["status"] != "failed" || got[0]["error"] != "connection refused" {
		t.Errorf("code %d, err %v, out %s", code, err, out)
	}
}

func TestScanGroup(t *testing.T) {
	ctx := context.Background()
	g := testGlobals(t)
	st, err := store.Open(ctx, g.storePath, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateGroup(ctx, "db")
	if err == nil {
		err = st.SetGroupMembers(ctx, id, []string{"db1", "db2"})
	}
	if err == nil {
		_, err = st.CreateGroup(ctx, "empty")
	}
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	do := fakeScan(map[string][]checks.Finding{"db1": nil, "db2": nil, "web": nil})
	out, code, err := runScanCmd(t, g, do, "--format", "jsonl", "--group", "db", "web", "db1")
	var hosts []string
	for _, m := range lines(t, out) {
		hosts = append(hosts, m["host"].(string))
	}
	slices.Sort(hosts)
	if code != 0 || !slices.Equal(hosts, []string{"db1", "db2", "web"}) {
		t.Errorf("code %d (%v), hosts %v", code, err, hosts)
	}
	for _, name := range []string{"empty", "nope"} {
		if _, code, err := runScanCmd(t, g, do, "--group", name); code != 1 || err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("group %q: %d %v", name, code, err)
		}
	}
}

// With no terminal an unknown key fails that host and nothing else.
func TestUnknownHostKeyAmongSeveral(t *testing.T) {
	clean := fakeScan(map[string][]checks.Finding{"new": nil, "old": nil})
	pub, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name string
		Key  []byte
	}{"ssh-ed25519", make([]byte, 32)}))
	if err != nil {
		t.Fatal(err)
	}
	do := func(ctx context.Context, cfg *config.Config, dest string, o scan.Options) (*scan.Result, error) {
		if dest == "new" && !o.Approve(dest, pub) {
			return nil, &transport.UnknownHostKeyError{Host: dest, Fingerprint: ssh.FingerprintSHA256(pub)}
		}
		return clean(ctx, cfg, dest, o)
	}
	out, code, _ := runScanCmd(t, nil, do, "--format", "jsonl", "new", "old")
	if code != 3 || !strings.Contains(out, "--accept-new-host-keys") || !strings.Contains(out, `"host":"old","hostname":"old.lan","status":"ok"`) {
		t.Errorf("code %d:\n%s", code, out)
	}
	if _, code, _ := runScanCmd(t, nil, do, "--format", "jsonl", "--accept-new-host-keys", "new", "old"); code != 0 {
		t.Errorf("with the flag: exit %d", code)
	}
}

// Input from /dev/null looks like a terminal but has no answer in it.
func TestNoAnswerExplains(t *testing.T) {
	a := hostKeyAsker{in: strings.NewReader(""), out: io.Discard, ask: true}
	_, err := a.run(context.Background(), nil, "new", scan.Options{},
		func(context.Context, *config.Config, string, scan.Options) (*scan.Result, error) {
			return nil, &transport.UnknownHostKeyError{Host: "new", Fingerprint: "SHA256:x"}
		})
	if err == nil || !strings.Contains(err.Error(), "--accept-new-host-keys") {
		t.Errorf("err = %v", err)
	}
}

func TestNewAndFirstSeen(t *testing.T) {
	g := testGlobals(t)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	exe := "/tmp/.x"
	do := func(ctx context.Context, _ *config.Config, dest string, o scan.Options) (*scan.Result, error) {
		at = at.Add(time.Hour)
		f := collect.Facts{Host: collect.Host{Hostname: dest}, CollectedAt: at,
			Processes: []collect.Process{{PID: 9, Comm: "x", Exe: exe}}}
		return scan.Process(ctx, o.Store, scan.Meta{Target: dest, StartedAt: at}, f, nil)
	}
	run := func() map[string]any {
		out, _, err := runScanCmd(t, g, do, "--format", "jsonl", "web")
		if err != nil {
			t.Fatal(err)
		}
		got := lines(t, out)
		if len(got) < 2 {
			t.Fatalf("no finding: %s", out)
		}
		return got[0]
	}
	one, two := run(), run()
	if one["new"] != true || two["new"] != false {
		t.Errorf("new: %v then %v", one["new"], two["new"])
	}
	if one["first_seen"] != "2026-12-01T01:00:00Z" || two["first_seen"] != one["first_seen"] || two["scanned_at"] != "2026-12-01T02:00:00Z" {
		t.Errorf("first seen %v then %v", one["first_seen"], two["first_seen"])
	}
	if one["finding_key"] != two["finding_key"] || one["scan_id"] == two["scan_id"] {
		t.Errorf("keys %v %v, scans %v %v", one["finding_key"], two["finding_key"], one["scan_id"], two["scan_id"])
	}
}
