package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestHiddenModuleGuide(t *testing.T) {
	if c := commands(t, "S11", map[string]string{"name": "x; reboot"}); !strings.Contains(c, "grep -F -- 'x; reboot ' /proc/modules") || strings.Contains(c, "modinfo") {
		t.Error(c)
	}
	if c := commands(t, "S11", map[string]string{"name": "nf_x"}); !strings.Contains(c, "/sbin/modinfo nf_x") {
		t.Error(c)
	}
	if g := For(checks.Finding{CheckID: "S11", Evidence: map[string]string{"marks": "OE"}}); g == nil || !strings.Contains(g.Verify, "restart") {
		t.Errorf("mark only: %+v", g)
	}
}
