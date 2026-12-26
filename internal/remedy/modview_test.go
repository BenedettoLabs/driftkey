package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestHiddenModuleGuide(t *testing.T) {
	g := For(checks.Finding{CheckID: "S11", Evidence: map[string]string{"name": "x; reboot"}})
	if g == nil || !strings.HasPrefix(g.Investigate[2].Command, "modinfo -- 'x; reboot';") {
		t.Errorf("%+v", g)
	}
	if g = For(checks.Finding{CheckID: "S11", Evidence: map[string]string{"marks": "OE"}}); g == nil || !strings.Contains(g.Verify, "restart") {
		t.Errorf("mark only: %+v", g)
	}
}
