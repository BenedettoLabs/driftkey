package transport

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTracksScript(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	write := func(p, s string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, p)); err != nil {
			t.Fatal(err)
		}
	}
	write(root+"/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000:A:/home/ann:/bin/zsh\nweb:x:33:33::/var/www:/usr/sbin/nologin\nodd\nbob:x:1001:1001::/home/bob:/bin/sh\nevil:x:0:0::/home/evil:/bin/bash", 0o644)
	link("/dev/null", "root/.bash_history")
	link("real", "home/ann/.zsh_history")
	write(root+"/home/ann/real", "x", 0o600)
	link("/dev/null", "var/www/.bash_history")
	link("../../root/.bash_history", "home/bob/.sh_history")
	write(bin+"/journalctl", "#!/bin/sh\ncase $* in *UNIT=rsyslog.service) echo Stopped;; esac\n", 0o755)
	link("/dev/null", "home/evil/.bash_history")
	link("/dev/null", "var/log/wtmp")
	write(root+"/usr/lib/systemd/system/rsyslog.service", "", 0o644)
	write(root+"/var/log/btmp", "", 0o600)
	if err := os.MkdirAll(root+"/run/systemd/system", 0o755); err != nil {
		t.Fatal(err)
	}
	write(bin+"/systemctl", `#!/bin/sh
for n in "$@"; do :; done
case $n in
systemd-journald.service) printf "LoadState=loaded\nActiveState=active\nUnitFileState=static\nConditionResult=yes\nConditionTimestampMonotonic=5\nInactiveEnterTimestampMonotonic=0\n";;
auditd.service) printf "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\nConditionResult=no\nConditionTimestampMonotonic=5\n";;
rsyslog.service) printf "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nConditionResult=no\nConditionTimestampMonotonic=0\nInactiveEnterTimestampMonotonic=0\n";;
syslog-ng.service) printf "LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n";;
*) printf "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n";;
esac
`, 0o755)
	cmd := exec.Command("sh", "-c", strings.Replace(tracksScript, "\nH=\n", "\nH="+root+"\n", 1))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	want := "history\troot\t/root/.bash_history\t/dev/null\nhistory\tbob\t/home/bob/.sh_history\t/dev/null\nhistory\tevil\t/home/evil/.bash_history\t/dev/null\nlog\t-\t/var/log/wtmp\t/dev/null\n" +
		"unit\tsystemd-journald.service\tloaded\tactive\tstatic\t\nunit\trsyslog.service\tloaded\tinactive\tdisabled\tran\n#END\n"
	if err != nil || string(out) != want {
		t.Errorf("%v\ngot\n%swant\n%s", err, out, want)
	}
}
