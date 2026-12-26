package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestPacketSocketGuide(t *testing.T) {
	g := For(checks.Finding{CheckID: "P10", Evidence: map[string]string{"pid": "42", "exe": "/opt/x; reboot"}})
	if g == nil || g.Contain[1].Command != "sudo kill 42" || !strings.Contains(g.Investigate[2].Command, "dpkg -S '/opt/x; reboot' ||") {
		t.Errorf("%+v", g)
	}
	if g = For(checks.Finding{CheckID: "P10", Evidence: map[string]string{}}); g == nil || strings.Contains(g.Contain[0].Command, "kill") {
		t.Errorf("no process: %+v", g)
	}
}
