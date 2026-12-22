package remedy

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
)

func TestHiddenProcessGuide(t *testing.T) {
	g := For(checks.Finding{CheckID: "P9", Evidence: map[string]string{"pid": "42", "mount_point": "/proc/42/x; rm -rf /"}})
	if g == nil || !strings.Contains(g.Investigate[1].Command, "sudo umount '/proc/42/x; rm -rf /' &&") {
		t.Errorf("mount guide = %+v", g)
	}
	g = For(checks.Finding{CheckID: "P9", Evidence: map[string]string{"pid": "1; reboot"}})
	if g == nil || strings.Contains(g.Investigate[0].Command, "reboot") {
		t.Errorf("unlisted guide = %+v", g)
	}
}
