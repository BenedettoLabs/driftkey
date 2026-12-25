package remedy

import (
	"strings"
	"testing"
)

func TestPacketSocketGuide(t *testing.T) {
	c := commands(t, "P10", map[string]string{"pid": "42", "exe": "/opt/x; reboot"})
	if !strings.Contains(c, "sudo kill -9 42") || !strings.Contains(c, "dpkg -S '/opt/x; reboot' ||") || strings.Contains(c, "sudo mv") {
		t.Error(c)
	}
	// The interpreter stays, its script goes.
	c = commands(t, "P10", map[string]string{"pid": "42", "exe": "/usr/bin/python3", "script": "/var/tmp/s.py"})
	if !strings.Contains(c, "sudo mv -T /var/tmp/s.py ") || strings.Contains(c, "sudo mv -T /usr/bin") {
		t.Error(c)
	}
	if c := commands(t, "P10", map[string]string{}); strings.Contains(c, "kill") {
		t.Errorf("no process: %s", c)
	}
}
