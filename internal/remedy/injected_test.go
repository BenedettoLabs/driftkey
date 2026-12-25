package remedy

import (
	"strings"
	"testing"
)

func TestInjectedCodeGuide(t *testing.T) {
	c := commands(t, "P11", map[string]string{"pid": "7", "exe": "/opt/a; reboot"})
	if !strings.Contains(c, "grep -F -- '/opt/a; reboot'") || strings.Index(c, "/proc/7/mem") > strings.Index(c, "sudo kill -9 7") {
		t.Error(c)
	}
}
