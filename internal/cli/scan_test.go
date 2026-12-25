package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func sampleReport(findings []checks.Finding, errs ...error) report {
	f := collect.Facts{
		Host:        collect.Host{Hostname: "web", Kernel: "Linux", Release: "6.14.0-27-generic", Root: true},
		CollectedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		Processes:   make([]collect.Process, 3),
		Keys:        make([]collect.AuthKey, 2),
	}
	res := scan.NewResult(f, errs, findings)
	res.Addr, res.User, res.DurationMS = "127.0.0.1:60022", "nick", 1500
	return newReport(res)
}

func TestTextNoFindings(t *testing.T) {
	var b bytes.Buffer
	if err := sampleReport(nil).writeText(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Host: web (Linux 6.14.0-27-generic, nick@127.0.0.1:60022)", "3 processes", "2 SSH keys", "1.5s", "No findings."} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestTextFindingsGroupedBySeverityWithWarnings(t *testing.T) {
	findings := []checks.Finding{
		{CheckID: "P5", Technique: "T1059.004", Severity: checks.Critical, Title: "Possible reverse shell", Detail: "Why it matters.", Evidence: map[string]string{"pid": "7", "connection": "a -> b", "empty": ""}},
		{CheckID: "P1", Technique: "T1070.004", Severity: checks.High, Title: "Deleted exe", Detail: "d1", Evidence: map[string]string{"pid": "8"}},
		{CheckID: "P2", Technique: "T1105", Severity: checks.High, Title: "Odd place", Detail: "d2", Evidence: map[string]string{"pid": "8"}},
	}
	var b bytes.Buffer
	if err := sampleReport(findings, errors.New("sockets: ss exited 127")).writeText(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "No findings.") {
		t.Error("should not say no findings")
	}
	if !strings.Contains(out, "Warning: sockets: ss exited 127") || !strings.Contains(out, "3 finding(s)") {
		t.Errorf("missing warning or count:\n%s", out)
	}
	crit, high := strings.Index(out, "== CRITICAL =="), strings.Index(out, "== HIGH ==")
	if crit < 0 || high < crit || strings.Count(out, "== HIGH ==") != 1 {
		t.Errorf("severity headings wrong:\n%s", out)
	}
	if strings.Index(out, "[P1]") > strings.Index(out, "[P2]") || !strings.Contains(out, "connection:") || strings.Contains(out, "empty:") {
		t.Errorf("finding layout wrong:\n%s", out)
	}
}

// A scan without root sees little, so its result must say so.
func TestScanWithoutRootSaysSo(t *testing.T) {
	r := newReport(scan.NewResult(collect.Facts{Host: collect.Host{Hostname: "web"}}, nil, nil))
	var b bytes.Buffer
	if err := r.writeText(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Warning: "+scan.LimitedNote) {
		t.Errorf("no warning:\n%s", b.String())
	}
	if data, _ := json.Marshal(r); !strings.Contains(string(data), `"limited":true`) {
		t.Errorf("JSON: %s", data)
	}
	b.Reset()
	if err := sampleReport(nil).writeText(&b); err != nil || strings.Contains(b.String(), scan.LimitedNote) {
		t.Errorf("a scan with root warns too: %v\n%s", err, b.String())
	}
}

func TestJSONShape(t *testing.T) {
	r := sampleReport(nil)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"host", "collected_at", "counts", "errors", "findings", "known_findings", "mode", "scan_id", "baseline", "removed", "items_added", "auto_accepted"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, data)
		}
	}
	if len(m) != 12 {
		t.Errorf("unexpected keys: %s", data)
	}
	// Empty lists must be [] and not null so consumers can iterate them.
	if string(m["findings"]) != "[]" || string(m["errors"]) != "[]" || string(m["removed"]) != "[]" || string(m["known_findings"]) != "[]" {
		t.Errorf("findings = %s errors = %s", m["findings"], m["errors"])
	}
	if string(m["collected_at"]) != `"2026-12-13T10:00:00Z"` {
		t.Errorf("collected_at = %s", m["collected_at"])
	}
}

func TestScanRejectsUnknownFormat(t *testing.T) {
	root := newRootCmd()
	root.SetArgs([]string{"scan", "--format", "xml", "somehost"})
	root.SetOut(&bytes.Buffer{})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown --format") {
		t.Errorf("err = %v", err)
	}
}

func TestTextGroupsIdenticalFindings(t *testing.T) {
	f := func(pid string) checks.Finding {
		return checks.Finding{CheckID: "P1", Technique: "T1036", Severity: "high", Title: "Same title",
			Detail: "Same detail", Evidence: map[string]string{"pid": pid}}
	}
	r := report{Findings: []checks.Finding{f("11"), f("22")}, KnownFindings: []checks.Finding{f("33"), f("44")}}
	var b bytes.Buffer
	if err := r.writeText(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"2 finding(s)", "[P1] Same title (T1036): 2 processes", "11\n\n    pid:", "22\n", "  [P1] Same title: 2 processes"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "Same detail"); n != 1 {
		t.Errorf("detail printed %d times", n)
	}
}

func TestTextInstalledSoftware(t *testing.T) {
	ev := func(pkg string) map[string]string {
		return map[string]string{"from_package": pkg, "install_group": "install-1"}
	}
	findings := []checks.Finding{
		{CheckID: "S3", Severity: checks.High, Title: "New SSH key", Evidence: map[string]string{}},
		{CheckID: "S2", Severity: checks.Medium, Title: "New unit docker", Detail: "long words", Evidence: ev("docker-ce")},
		{CheckID: "S2", Severity: checks.Medium, Title: "New unit containerd", Detail: "long words", Evidence: ev("containerd.io")},
		{CheckID: "X1", Severity: checks.Low, Title: "New program dockerd", Detail: "long words", Evidence: ev("docker-ce")},
	}
	var b bytes.Buffer
	if err := sampleReport(findings).writeText(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"4 finding(s)", "Installed or updated docker-ce, containerd.io: 3 changes", "  medium [S2] New unit containerd", "  low    [X1] New program dockerd"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "long words") || strings.Contains(out, "== MEDIUM ==") {
		t.Errorf("shown twice:\n%s", out)
	}
}
