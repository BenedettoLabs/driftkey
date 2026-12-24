package transport

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A link is a unit's second name only when the unit asks for that name and no
// installed unit has it.
func TestUnitAlias(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the script reads folders of a Linux system")
	}
	root := t.TempDir()
	lib := filepath.Join(root, "/usr/lib/systemd/system")
	etc := filepath.Join(root, "/etc/systemd/system")
	write(t, lib+"/ssh.service", "[Install]\nAlias=other.service sshd.service\nAlias=audit.service\n")
	write(t, lib+"/audit.service", "[Service]\n")
	for _, n := range []string{"sshd.service", "audit.service", "net.service", "Xsshd.service"} {
		link(t, lib+"/ssh.service", etc+"/"+n)
	}
	runScript(t, systemdScript, root, []string{"/root/", "/home/", "/run/systemd/", "/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/"}, func(t *testing.T, out string) {
		var got []string
		file := ""
		for _, line := range strings.Split(out, "\n") {
			if _, f, ok := strings.Cut(line, " FILE "); ok {
				file = filepath.Base(f)
			} else if line == "Alias=yes" {
				got = append(got, file)
			}
		}
		if strings.Join(got, " ") != "sshd.service" {
			t.Errorf("second names: %v\n%s", got, out)
		}
	})
}
