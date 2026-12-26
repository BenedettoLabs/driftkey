package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestLockedFilesGuide(t *testing.T) {
	g := For(checks.Finding{CheckID: "S10", Evidence: map[string]string{"path": "/etc/cron.d/x; reboot"}})
	if g == nil || g.Contain[0].Command != "sudo chattr -ia '/etc/cron.d/x; reboot'" || !strings.Contains(g.Investigate[0].Command, "'/etc/cron.d/x; reboot'") {
		t.Errorf("%+v", g)
	}
}
