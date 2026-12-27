package remedy

import (
	"os"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func winSteps(g *Guide) []Step { return append(append([]Step{}, g.Investigate...), g.Contain...) }

func TestEveryWindowsCheckHasAGuide(t *testing.T) {
	for _, c := range checks.Windows() {
		if g := For(checks.Finding{CheckID: c.ID(), Evidence: map[string]string{}}); g == nil || len(g.Investigate) == 0 || len(g.Contain) == 0 || g.Verify == "" {
			t.Errorf("%s: %+v", c.ID(), g)
		}
	}
	data, err := os.ReadFile("../../testdata/facts/windows_server2022.txt")
	if err != nil {
		t.Fatal(err)
	}
	w, _ := collect.WindowsFacts(transport.ParseWindowsSession(data))
	for _, it := range baseline.Derive(collect.Facts{Windows: w}, nil) {
		f, _ := baseline.DriftFinding(it, nil)
		g := For(f)
		if g == nil {
			t.Fatalf("%s: no guide", f.Title)
		}
		for _, s := range winSteps(g) {
			for _, linux := range []string{"sudo", "/etc/", "journalctl", "systemctl", "| cat"} {
				if strings.Contains(s.Text+s.Command, linux) {
					t.Errorf("%s: %s", f.Title, s.Text+s.Command)
				}
			}
		}
	}
}

// inQuotes returns what stands outside the single-quoted strings of a command,
// reading it as PowerShell does.
func outside(cmd string) string {
	var out strings.Builder
	in := false
	rs := []rune(cmd)
	isQuote := func(r rune) bool { return strings.ContainsRune("'\u2018\u2019\u201a\u201b", r) }
	for i := 0; i < len(rs); i++ {
		if !isQuote(rs[i]) {
			if !in {
				out.WriteRune(rs[i])
			}
			continue
		}
		if in && i+1 < len(rs) && isQuote(rs[i+1]) {
			i++
			continue
		}
		in = !in
	}
	if in {
		return "UNCLOSED " + out.String()
	}
	return out.String()
}

func TestWindowsHostTextStaysInQuotes(t *testing.T) {
	for _, evil := range []string{`x'; EVIL; '`, "x\u2019; EVIL; \u2018", "x\u201a\u201b; EVIL #", "x\n; EVIL", `$(EVIL)`, "`EVIL", `x" EVIL "`, "\u201d EVIL", `C:\a\EVIL.exe`} {
		e := map[string]string{"os": "windows"}
		for _, k := range []string{"pid", "parent_pid", "exe", "path", "name", "command", "task", "source", "service", "driver", "key", "kind", "namespace", "exclusion", "file", "fingerprint", "port", "proto", "sid", "address"} {
			e[k] = evil
		}
		for _, id := range []string{"W1", "W2", "W3", "W4", "W5", "W6", "W7", "W8", "W9", "W10", "W11", "W12", "W13", "W14", "N1", "S1", "S2", "S3", "S4", "S6", "A1", "X1"} {
			for _, member := range []string{"", "Administrators"} {
				e["member_of"] = member
				for _, s := range winSteps(For(checks.Finding{CheckID: id, Evidence: e})) {
					if o := outside(s.Command); strings.Contains(o, "EVIL") && !strings.Contains(o, "Exclusion") || strings.Contains(o, "UNCLOSED") || strings.ContainsAny(s.Command, "\n\r") {
						t.Errorf("%s with %q: %s", id, evil, s.Command)
					}
				}
			}
		}
	}
}

func TestWindowsGuidesLeaveWindowsAlone(t *testing.T) {
	g := For(checks.Finding{CheckID: "W6", Evidence: map[string]string{"task": `\x`, "command": `C:\Windows\System32\cmd.exe /c C:\Users\Public\a.bat`}})
	for _, s := range winSteps(g) {
		if strings.Contains(s.Command, "Move-Item") {
			t.Errorf("moves a part of Windows: %s", s.Command)
		}
	}
	for _, pid := range []string{"0", "4", ""} {
		if s := winStop(pid, "Stop it."); s.Command != "" {
			t.Errorf("stops process %q", pid)
		}
	}
}
