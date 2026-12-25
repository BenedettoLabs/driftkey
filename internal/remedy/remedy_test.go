package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestEveryCheckHasAGuide(t *testing.T) {
	for _, id := range []string{"P1", "P2", "P3", "P4", "P5", "N1", "S1", "S2", "S3", "S4", "S5", "S6", "A1", "A2", "A3", "X1"} {
		g := For(checks.Finding{CheckID: id, Evidence: map[string]string{"pid": "42", "path": "/etc/x", "name": "x"}})
		if g == nil || len(g.Investigate) == 0 || len(g.Contain) == 0 || g.Verify == "" {
			t.Errorf("%s: %+v", id, g)
		}
	}
	if For(checks.Finding{CheckID: "ZZ"}) != nil {
		t.Error("unknown check got a guide")
	}
}

func TestHostileValuesAreQuoted(t *testing.T) {
	evil := "/tmp/x'; rm -rf / #"
	for _, id := range []string{"P2", "S1", "S2", "S3", "S4", "A1", "A3", "X1", "N1", "S6"} {
		g := For(checks.Finding{CheckID: id, Evidence: map[string]string{
			"pid": "1; reboot", "exe": evil, "source": evil, "path": evil, "file": evil, "name": evil, "user": evil, "port": "22; reboot",
		}})
		for _, st := range append(g.Investigate, g.Contain...) {
			c := st.Command
			if strings.Contains(c, "reboot") || (strings.Contains(c, "rm -rf") && !strings.Contains(c, `'\''; rm -rf / #'`)) {
				t.Errorf("%s: unsafe command %q", id, c)
			}
		}
	}
	if Quote("a b") != "'a b'" || Quote("it's") != `'it'\''s'` || Quote("/usr/bin/x") != "/usr/bin/x" {
		t.Error("Quote")
	}
}

// Moving the interpreter away would break the host.
func TestScriptGuideLeavesTheInterpreter(t *testing.T) {
	g := For(checks.Finding{CheckID: "P2", Evidence: map[string]string{"pid": "42", "exe": "/usr/bin/python3", "script": "/tmp/a'b.py"}})
	all := ""
	for _, st := range append(g.Investigate, g.Contain...) {
		all += st.Command + "\n"
	}
	if strings.Contains(all, "/usr/bin/python3") || strings.Contains(all, "sudo cp /proc/") || !strings.Contains(all, `sudo mv -T '/tmp/a'\''b.py' `) {
		t.Errorf("commands:\n%s", all)
	}
}
