package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestInjectedCodeGuide(t *testing.T) {
	g := For(checks.Finding{CheckID: "P11", Evidence: map[string]string{"pid": "7", "comm": "a; reboot"}})
	if g == nil || !strings.HasSuffix(g.Investigate[2].Command, "'a; reboot'") || !strings.HasSuffix(g.Contain[0].Command, " 7") {
		t.Errorf("%+v", g)
	}
}
