package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func triageStore(t *testing.T) (*store.Store, *scan.Result) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := collect.Facts{
		Host:  collect.Host{Hostname: "web"},
		Users: []collect.User{{Name: "root", UID: 0, Shell: "/bin/bash"}, {Name: "app", UID: 1001, Shell: "/bin/sh"}},
		Sockets: []collect.Socket{
			{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 22, Procs: []collect.SocketProc{{Name: "sshd", PID: 1}}},
			{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 80, Procs: []collect.SocketProc{{Name: "nginx", PID: 2}}},
			{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: 8080, Procs: []collect.SocketProc{{Name: "app", PID: 3}}},
		},
		Processes: []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", User: "nobody", Cmdline: "/tmp/.x"}},
	}
	res, err := scan.Process(ctx, st, scan.Meta{Target: "web", StartedAt: time.Now(), ReviewAll: true}, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	return st, res
}

func triage(t *testing.T, st *store.Store, input string, o triageOpts) string {
	t.Helper()
	var out bytes.Buffer
	if err := runTriage(context.Background(), st, "web", strings.NewReader(input), &out, o); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func statusOf(t *testing.T, st *store.Store) map[string]string {
	t.Helper()
	h, _ := st.HostByTarget(context.Background(), "web")
	items, _ := st.Baseline(context.Background(), h.ID, "", "")
	m := map[string]string{}
	for _, it := range items {
		m[it.Kind+"/"+it.Key] = it.Status
	}
	return m
}

func TestTriageScriptedAnswers(t *testing.T) {
	st, _ := triageStore(t)
	// Order: listeners (22, 8080, 80: by key), then users, ... The first listener gets y, the second n,
	// the third gets junk then s; the first user gets a (accept the remaining accounts), then quit.
	out := triage(t, st, "y\nn\nmaybe\ns\na\nq\n", triageOpts{})
	for _, want := range []string{
		"== Listening ports (3 to review) ==",
		"New listening port 0.0.0.0:22 (sshd). Is this expected on this host?",
		"[y]es / [n]o, suspicious / [s]kip / [a]ccept all remaining of this kind / [q]uit",
		"Please answer y, n, s, a or q.",
		"== Accounts (2 to review) ==",
		"Done: 3 accepted, 1 marked suspicious, 1 skipped",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	got := statusOf(t, st)
	want := map[string]string{
		"listener/tcp:0.0.0.0:22:sshd":  "accepted",
		"listener/tcp:0.0.0.0:8080:app": "suspicious",
		"listener/tcp:0.0.0.0:80:nginx": "pending",
		"user/root:0:/bin/bash":         "accepted",
		"user/app:1001:/bin/sh":         "accepted",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	// A skipped item is asked again next time; decided ones are not.
	out = triage(t, st, "q\n", triageOpts{})
	if strings.Contains(out, "0.0.0.0:22") || !strings.Contains(out, "0.0.0.0:80 (nginx)") {
		t.Errorf("second run:\n%s", out)
	}
}

func TestTriageEOFSavesProgress(t *testing.T) {
	st, _ := triageStore(t)
	triage(t, st, "y\ny\n", triageOpts{}) // input ends mid-way
	n := 0
	for _, s := range statusOf(t, st) {
		if s == "accepted" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("accepted = %d, want 2", n)
	}
}

func TestTriageHighFindingNeedsIndividualAnswer(t *testing.T) {
	st, _ := triageStore(t)
	// Everything but the finding gets accepted in bulk; the finding (flagged suspicious by the scan) is asked last.
	triage(t, st, "a\na\na\na\n", triageOpts{})
	var out string
	out = triage(t, st, "a\ny\n", triageOpts{})
	if !strings.Contains(out, "High and critical detections must be answered one by one.") {
		t.Errorf("no refusal:\n%s", out)
	}
	if !strings.Contains(out, "flagged this as suspicious on its own") {
		t.Errorf("auto flag not shown:\n%s", out)
	}
	for k, v := range statusOf(t, st) {
		if strings.HasPrefix(k, "finding/") && v != "accepted" {
			t.Errorf("%s = %s", k, v)
		}
	}
}

func TestTriageAcceptAllSkipsHighFindings(t *testing.T) {
	st, _ := triageStore(t)
	out := triage(t, st, "", triageOpts{acceptAll: true})
	if !strings.Contains(out, "held back for you to review one by one") || !strings.Contains(out, "Accepted ") {
		t.Errorf("out = %s", out)
	}
	for k, v := range statusOf(t, st) {
		isFinding := strings.HasPrefix(k, "finding/")
		if isFinding && v == "accepted" {
			t.Errorf("high finding accepted in bulk: %s", k)
		}
		if !isFinding && v != "accepted" {
			t.Errorf("%s = %s", k, v)
		}
	}
}

func TestTriageList(t *testing.T) {
	st, _ := triageStore(t)
	out := triage(t, st, "", triageOpts{list: true})
	for _, want := range []string{"== Listening ports ==", "== Accounts ==", "== Detections ==", "flagged suspicious by the scan", "item(s) wait for review"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	// --list changes nothing.
	for k, v := range statusOf(t, st) {
		if v == "accepted" {
			t.Errorf("%s accepted by --list", k)
		}
	}
	triage(t, st, "", triageOpts{acceptAll: true})
	var buf bytes.Buffer
	runTriage(context.Background(), st, "web", strings.NewReader(""), &buf, triageOpts{list: true})
	if !strings.Contains(buf.String(), "1 item(s)") {
		t.Errorf("only the finding should remain:\n%s", buf.String())
	}
}

func TestTriageUnknownHost(t *testing.T) {
	st, _ := triageStore(t)
	err := runTriage(context.Background(), st, "nope", strings.NewReader(""), &bytes.Buffer{}, triageOpts{})
	if err == nil || !strings.Contains(err.Error(), "driftkey scan nope") {
		t.Errorf("err = %v", err)
	}
}

func TestBaselineShowAndHosts(t *testing.T) {
	st, res := triageStore(t)
	var b bytes.Buffer
	if err := showBaseline(context.Background(), st, "web", &b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Baseline for web:", "KIND", "listener", "pending", "== Listening ports =="} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("show lacks %q:\n%s", want, b.String())
		}
	}
	n, err := scan.AcceptLatest(context.Background(), st, "web")
	// All but the program in /tmp, which is held as suspicious.
	if err != nil || n != res.ItemsAdded-1 {
		t.Errorf("accept = %d, %v (added %d)", n, err, res.ItemsAdded)
	}
	b.Reset()
	if err := listHosts(context.Background(), st, &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "web") || !strings.Contains(b.String(), "TO REVIEW") {
		t.Errorf("hosts:\n%s", b.String())
	}
	if _, err := scan.AcceptLatest(context.Background(), st, "ghost"); err == nil {
		t.Error("unknown host accepted")
	}
}

func TestReportTextModes(t *testing.T) {
	_, res := triageStore(t)
	var b bytes.Buffer
	if err := newReport(res).writeText(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "Deep first scan: ") || !strings.Contains(out, "need your review: driftkey triage web") {
		t.Errorf("deep text:\n%s", out)
	}
	// Known findings are listed apart and not counted as active.
	res.Mode = scan.ModeNormal
	res.Findings[0].BaselineStatus = store.FindingBaselined
	res.Removed = append(res.Removed, baseline.Item{Kind: "cron", Label: "old job"})
	b.Reset()
	newReport(res).writeText(&b)
	out = b.String()
	if !strings.Contains(out, "No findings.") || !strings.Contains(out, "Known/accepted: 1 finding(s)") || !strings.Contains(out, "Removed since the baseline: 1") || !strings.Contains(out, "old job") {
		t.Errorf("normal text:\n%s", out)
	}
	r := newReport(res)
	if len(r.Findings) != 0 || len(r.KnownFindings) != 1 {
		t.Errorf("split wrong: %d active, %d known", len(r.Findings), len(r.KnownFindings))
	}
}

func TestStoreEnvOverride(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DRIFTKEY_STORE", "/tmp/from-env.db")
	cfg, err := (&globalOpts{}).load()
	if err != nil || cfg.Store.Path != "/tmp/from-env.db" {
		t.Errorf("env: %v %v", cfg, err)
	}
	cfg, err = (&globalOpts{storePath: "/tmp/flag.db"}).load()
	if err != nil || cfg.Store.Path != "/tmp/flag.db" {
		t.Errorf("flag: %v %v", cfg, err)
	}
}

func TestTriageAcceptAllSkipsHighDrift(t *testing.T) {
	ctx := context.Background()
	st, _ := triageStore(t)
	triage(t, st, "", triageOpts{acceptAll: true})
	// A backdoor appears after the baseline: a cron job and a new account.
	f := collect.Facts{
		Host:  collect.Host{Hostname: "web"},
		Users: []collect.User{{Name: "root", UID: 0, Shell: "/bin/bash"}, {Name: "app", UID: 1001, Shell: "/bin/sh"}, {Name: "svc", UID: 1002, Shell: "/bin/sh"}},
		Cron:  []collect.CronEntry{{Source: "/etc/cron.d/x", User: "root", Schedule: "* * * * *", Command: "/tmp/a"}},
	}
	if _, err := scan.Process(ctx, st, scan.Meta{Target: "web", StartedAt: time.Now()}, f, nil); err != nil {
		t.Fatal(err)
	}
	out := triage(t, st, "", triageOpts{acceptAll: true})
	if !strings.Contains(out, "held back for you to review") {
		t.Errorf("out = %s", out)
	}
	for k, v := range statusOf(t, st) {
		if (strings.HasPrefix(k, baseline.KindCron+"/") || strings.HasPrefix(k, baseline.KindUser+"/svc")) && v == store.StatusAccepted {
			t.Errorf("backdoor accepted in bulk: %s", k)
		}
	}
}

// What a person marked suspicious leaves the review, but can still be found
// and accepted.
func TestTriageSuspicious(t *testing.T) {
	st, _ := triageStore(t)
	triage(t, st, strings.Repeat("n\n", 50), triageOpts{})
	if out := triage(t, st, "", triageOpts{}); !strings.Contains(out, "Nothing to review") || !strings.Contains(out, "driftkey triage --suspicious web") {
		t.Errorf("no way back to them: %s", out)
	}
	if out := triage(t, st, "", triageOpts{list: true, suspicious: true}); !strings.Contains(out, "[marked suspicious by you]") {
		t.Errorf("list: %s", out)
	}
	h, err := st.HostByTarget(context.Background(), "web")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := st.BaselineCounts(context.Background(), h.ID)
	if out := triage(t, st, "y\nq\n", triageOpts{suspicious: true}); !strings.Contains(out, "1 accepted") {
		t.Errorf("accept: %s", out)
	}
	after, _ := st.BaselineCounts(context.Background(), h.ID)
	if after.Accepted != before.Accepted+1 || after.Suspicious != before.Suspicious-1 {
		t.Errorf("counts %+v then %+v", before, after)
	}
}
