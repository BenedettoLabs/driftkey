package export

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

const (
	secret   = "hunter2secret"
	pemBody  = "MIIEpAIBAAKCAQEAsecretkeybody"
	fakeHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	keyPrint = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
)

// Hosts whose names try to leave the folder or collide.
var hostile = []string{"../../etc/x", "Web\x1b[31m", "web\x1b[31M"}

var when0 = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

func fixture(t *testing.T) (*store.Store, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "90d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clean := collect.Facts{Host: collect.Host{Hostname: "h", Kernel: "Linux"}, Users: []collect.User{{Name: "root", Shell: "/bin/bash"}}}
	bad := clean
	bad.Users = []collect.User{{Name: "root", Shell: "/bin/bash"}, {Name: "=cmd", UID: 1001, Shell: "/bin/bash"}}
	bad.Keys = []collect.AuthKey{{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: keyPrint, Comment: "x password=" + secret}}
	bad.Cron = []collect.CronEntry{{Source: "/etc/crontab", Schedule: "@reboot", User: "root", Command: "/tmp/.x --password " + secret + " http://203.0.113.9/a"}}
	bad.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", User: "nobody", Cmdline: "/tmp/.x --token=" + secret}}
	bad.Sockets = []collect.Socket{{Proto: "tcp", State: "ESTAB", LocalAddr: "10.0.0.5", LocalPort: 40000, PeerAddr: "203.0.113.9", PeerPort: 443, Procs: []collect.SocketProc{{Name: ".x", PID: 9}}}}
	bad.Files = []collect.WatchedFile{{Path: "/etc/rc.local", SHA256: fakeHash, Lines: []string{"-----BEGIN OPENSSH PRIVATE KEY-----", pemBody, "-----END OPENSSH PRIVATE KEY-----"}}}
	for _, h := range hostile {
		for _, x := range []struct {
			f  collect.Facts
			at time.Time
		}{{clean, when0}, {bad, when0.Add(time.Hour)}} {
			if _, err := scan.Process(ctx, st, scan.Meta{Target: h, StartedAt: x.at}, x.f, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil || len(incs) == 0 {
		t.Fatalf("no incident: %v %v", incs, err)
	}
	id := incs[0].ID
	story, _ := json.Marshal(agent.Story{IncidentID: id, Summary: "Someone ran it with password=" + secret, Model: "test-model", Confidence: "low"})
	if err := st.SaveIncidentStory(ctx, id, story); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCaseNote(ctx, id, "token="+secret); err != nil {
		t.Fatal(err)
	}
	inv := &scan.Investigation{ID: "inv1", Scope: scan.IncidentScope(id), Incident: incs[0], Rounds: []scan.Round{{
		ApprovedBy: "sam", Results: []scan.FollowResult{{FollowCheck: scan.FollowCheck{Host: hostile[0], Check: "../../x", Title: "Look", Command: "cat /etc/x"},
			Output: "line one\n\x1b[2Jpassword=" + secret + "\n-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n", RanAt: when0.Add(2 * time.Hour)}},
		Analysis: &agent.FollowAnalysis{Verdict: "likely_compromise", Summary: "bad", Model: "test-model"},
	}}}
	if err := inv.Save(ctx, st); err != nil {
		t.Fatal(err)
	}
	return st, id
}

var exportTime = time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)

func build(t *testing.T, st *store.Store, c Case, o Options) ([]byte, map[string]string, *Result) {
	t.Helper()
	if o.Now.IsZero() {
		o.Now = exportTime
	}
	o.Version = "test"
	var b bytes.Buffer
	res, err := Write(context.Background(), st, &b, c, o)
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	seen := map[string]bool{}
	safe := regexp.MustCompile(`^((checks|hosts)/)?[A-Za-z0-9_.-]+$`)
	for _, f := range r.File {
		if !safe.MatchString(f.Name) || strings.Contains(f.Name, "..") && strings.Contains(f.Name, "../") || seen[strings.ToLower(f.Name)] {
			t.Errorf("unsafe or colliding entry name %q", f.Name)
		}
		seen[strings.ToLower(f.Name)] = true
		if f.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", f.Name, f.Mode())
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(data)
	}
	return b.Bytes(), files, res
}

func open(t *testing.T, st *store.Store, id string) Case {
	t.Helper()
	c, err := Find(context.Background(), st, id[:8])
	if err != nil || c.Open == nil {
		t.Fatalf("find: %+v %v", c, err)
	}
	return c
}

func count(files map[string]string, prefix string) (n int) {
	for name := range files {
		if strings.HasPrefix(name, prefix) {
			n++
		}
	}
	return n
}

func checkSums(t *testing.T, files map[string]string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(files["SHA256SUMS"]), "\n")
	if len(lines) != len(files)-1 {
		t.Errorf("SHA256SUMS lists %d of %d files", len(lines), len(files)-1)
	}
	for _, l := range lines {
		sum, name, ok := strings.Cut(l, "  ")
		got := sha256.Sum256([]byte(files[name]))
		if !ok || hex.EncodeToString(got[:]) != sum {
			t.Errorf("wrong checksum line %q", l)
		}
	}
}

func TestContentsAndMasking(t *testing.T) {
	st, id := fixture(t)
	data, files, res := build(t, st, open(t, st, id), Options{})
	if len(res.Cut) != 0 || res.Closed {
		t.Errorf("result %+v", res)
	}
	for _, name := range []string{"report.md", "report.html", "incident.json", "indicators.csv", "attack-navigator-layer.json", "README.txt", "SHA256SUMS"} {
		if files[name] == "" {
			t.Errorf("no %s", name)
		}
	}
	if count(files, "checks/") != 1 || count(files, "hosts/") != 3 {
		t.Errorf("files: %v", keys(files))
	}
	checkSums(t, files)
	for name, text := range files {
		if strings.Contains(text, secret) || strings.Contains(text, pemBody) {
			t.Errorf("%s holds a secret", name)
		}
	}
	var cf struct {
		Events       []json.RawMessage
		Hosts        []string
		Severity     string
		Status, Note string
		StoryBy      string `json:"story_written_by"`
		Story        struct{ Summary string }
		Verdict      struct{ Verdict string }
	}
	if err := json.Unmarshal([]byte(files["incident.json"]), &cf); err != nil {
		t.Fatal(err)
	}
	if len(cf.Hosts) != 3 || len(cf.Events) == 0 || cf.Status != "open" || cf.StoryBy != "test-model" || cf.Verdict.Verdict != "likely_compromise" || cf.Story.Summary == "" {
		t.Errorf("incident.json: %+v", cf)
	}
	for name, text := range files {
		if strings.HasPrefix(name, "checks/") && (!strings.Contains(text, "Approved by: sam") || !strings.Contains(text, "line one") || strings.Contains(text, "\x1b")) {
			t.Errorf("%s: %q", name, text)
		}
		if strings.HasPrefix(name, "hosts/") && (!json.Valid([]byte(text)) || !strings.Contains(text, `"facts"`) || !strings.Contains(text, "latest scan")) {
			t.Errorf("%s: %s", name, text)
		}
	}
	if !strings.Contains(files["README.txt"], "Secrets: masked") {
		t.Error(files["README.txt"])
	}

	// shasum accepts the file as written.
	if _, err := exec.LookPath("shasum"); err == nil {
		dir := t.TempDir()
		for name, text := range files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			os.MkdirAll(filepath.Dir(p), 0o700)
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("shasum", "-a", "256", "-c", "SHA256SUMS")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("shasum: %v\n%s", err, out)
		}
	}

	// The table is safe to open and can be swept.
	rows, err := csv.NewReader(strings.NewReader(files["indicators.csv"])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows[1:] {
		for _, c := range r {
			if c != "" && strings.ContainsRune("=+-@", rune(c[0])) {
				t.Errorf("formula cell %q", c)
			}
		}
		if r[2] != SeenLabel {
			t.Errorf("label %q", r[2])
		}
	}
	in, err := sweep.Parse(files["indicators.csv"])
	if err != nil || len(in.Unusable) != 0 {
		t.Fatalf("sweep: %v %+v", err, in.Unusable)
	}
	got := map[string]bool{}
	for _, x := range in.Indicators {
		got[x.Value] = true
	}
	for _, want := range []string{"/tmp/.x", "203.0.113.9", fakeHash, keyPrint} {
		if !got[want] {
			t.Errorf("no indicator %s in %s", want, files["indicators.csv"])
		}
	}

	var l layer
	if err := json.Unmarshal([]byte(files["attack-navigator-layer.json"]), &l); err != nil {
		t.Fatal(err)
	}
	if l.Versions["layer"] != "4.5" || l.Domain != "enterprise-attack" || len(l.Techniques) == 0 {
		t.Errorf("layer %+v", l)
	}

	// The same input gives the same bytes; only a full export shows secrets.
	again, _, _ := build(t, st, open(t, st, id), Options{})
	if !bytes.Equal(data, again) {
		t.Error("two exports differ")
	}
	_, full, _ := build(t, st, open(t, st, id), Options{Full: true})
	all := ""
	for _, text := range full {
		all += text
	}
	if !strings.Contains(all, secret) || !strings.Contains(all, pemBody) || !strings.Contains(full["README.txt"], "NOT MASKED") {
		t.Error("the full export is masked or not labelled")
	}
	checkSums(t, full)
}

func keys(m map[string]string) (out []string) {
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSizeCap(t *testing.T) {
	st, id := fixture(t)
	for _, max := range []int{100, 3000, 10000, 25000} {
		_, files, res := build(t, st, open(t, st, id), Options{MaxBytes: max})
		total := 0
		for name, text := range files {
			if name != "README.txt" && name != "SHA256SUMS" {
				total += len(text)
			}
			if strings.HasSuffix(name, ".json") && !json.Valid([]byte(text)) {
				t.Errorf("%d: %s is cut mid-way", max, name)
			}
		}
		if total > max || len(res.Cut) == 0 || !strings.Contains(files["README.txt"], "CUT:") {
			t.Errorf("%d: wrote %d bytes, cut %v", max, total, res.Cut)
		}
		checkSums(t, files)
	}
}

func TestRemovedDetailsAreNamed(t *testing.T) {
	st, id := fixture(t)
	if _, err := st.PruneFacts(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, files, _ := build(t, st, open(t, st, id), Options{})
	if !strings.Contains(files["README.txt"], "retention setting had removed") {
		t.Error(files["README.txt"])
	}
}

func TestClosedCase(t *testing.T) {
	st, id := fixture(t)
	c := open(t, st, id)
	// Closed with masking off, so the saved report holds the secrets.
	if err := scan.CloseIncident(context.Background(), st, *c.Open, store.CaseFalseAlarm, "password="+secret, "test", false); err != nil {
		t.Fatal(err)
	}
	c, err := Find(context.Background(), st, id[:8])
	if err != nil || c.Closed == nil {
		t.Fatalf("find: %+v %v", c, err)
	}
	_, files, res := build(t, st, c, Options{})
	if !res.Closed || len(files) != 5 {
		t.Errorf("%+v %v", res, keys(files))
	}
	for name, text := range files {
		if strings.Contains(text, secret) || strings.Contains(text, pemBody) {
			t.Errorf("%s holds a secret", name)
		}
	}
	if !strings.Contains(files["README.txt"], "This incident is closed") {
		t.Error(files["README.txt"])
	}
	checkSums(t, files)
}

func TestHTMLReport(t *testing.T) {
	st, id := fixture(t)
	ctx := context.Background()
	o := Options{Version: "test", Now: exportTime}
	page := func(c Case, o Options) string {
		t.Helper()
		b, err := HTML(ctx, st, c, o)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	host, err := FindHost(ctx, st, hostile[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Case{"incident": open(t, st, id), "host": host} {
		s := page(c, o)
		for _, bad := range []string{secret, pemBody, "<script", "\x1b", "http://"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s holds %q", name, bad)
			}
		}
		for _, want := range []string{"not verified yet", "no root access", "[REDACTED", "203.0.113[.]9", "What to do"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s misses %q", name, want)
			}
		}
		full := o
		full.Full = true
		if s := page(c, full); !strings.Contains(s, secret) || !strings.Contains(s, "NOT MASKED") {
			t.Errorf("%s: the full report is masked", name)
		}
		if page(c, o) != s {
			t.Errorf("%s: not the same twice", name)
		}
	}
	if got := host.HTMLFilename(true); got != "report-host-_.._etc_x-full.html" {
		t.Errorf("name %q", got)
	}
	c := open(t, st, id)
	if err := scan.CloseIncident(ctx, st, *c.Open, store.CaseFalseAlarm, "password="+secret, "test", false); err != nil {
		t.Fatal(err)
	}
	c, err = Find(ctx, st, id[:8])
	if err != nil {
		t.Fatal(err)
	}
	if s := page(c, o); !strings.Contains(s, "Closed by a person as: False alarm") || strings.Contains(s, secret) || strings.Contains(s, pemBody) {
		t.Errorf("closed page: %s", s)
	}
}

func TestHTMLNamesWhatWasNotChecked(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "dk.db"), "90d")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	f := collect.Facts{Host: collect.Host{Kernel: "Linux", Root: true}}
	bad := f
	bad.Processes = []collect.Process{{PID: 4321, Exe: "/tmp/.x", Comm: ".x"}}
	if _, err := scan.Process(ctx, st, scan.Meta{Target: "a", StartedAt: when0}, f, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := scan.Process(ctx, st, scan.Meta{Target: "a", StartedAt: when0.Add(time.Hour)}, bad, []error{errors.New("suid: skipped by your settings")}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordError(ctx, "a", when0.Add(2*time.Hour), 1, "connection refused"); err != nil {
		t.Fatal(err)
	}
	c, err := FindHost(ctx, st, "a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := HTML(ctx, st, c, Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"turned off in the settings, so a planted one would not show", "the latest scan attempt failed", "No follow-up checks have been run", "-p 4321"} {
		if !strings.Contains(s, want) {
			t.Errorf("misses %q", want)
		}
	}
	if strings.Contains(s, "connection refused") {
		t.Error("shows raw error text")
	}
	if strings.Contains(s, "no root access") {
		t.Error("says a root scan had no root")
	}
}
