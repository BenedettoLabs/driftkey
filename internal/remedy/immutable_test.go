package remedy

import (
	"strings"
	"testing"
)

func TestLockedFilesGuide(t *testing.T) {
	c := commands(t, "S10", map[string]string{"path": "/etc/cron.d/x; reboot"})
	if !strings.Contains(c, "\nsudo chattr -ia '/etc/cron.d/x; reboot'\n") {
		t.Error(c)
	}
	// Taking the lock off sets the time that says when it was put on.
	if strings.Index(c, "sudo stat") > strings.Index(c, "chattr -ia") {
		t.Error(c)
	}
	// Root must not follow a folder that was swapped for a link.
	if c := commands(t, "S10", map[string]string{"path": "/tmp/.x/a"}); !strings.Contains(c, `d=$(sudo readlink -f /tmp/.x); if [ "$d" = /tmp/.x ]; then sudo chattr -ia /tmp/.x/a;`) {
		t.Error(c)
	}
}

func TestEveryLockedFileOnce(t *testing.T) {
	for _, x := range []struct {
		paths, count string
		want         int
	}{
		{"/etc/a, /etc/b", "2", 2},
		{"/etc/a, /etc/b, /etc/shadow", "2", 1}, // a name with a comma
		{"/etc/a, b", "2", 1},
		{"/etc/c, /etc/a", "2", 1},
		{"", "", 1},
	} {
		if n := strings.Count(commands(t, "S10", map[string]string{"path": "/etc/a", "paths": x.paths, "count": x.count}), "chattr -ia"); n != x.want {
			t.Errorf("%q: %d, want %d", x.paths, n, x.want)
		}
	}
}
