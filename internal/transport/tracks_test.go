package transport

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	link("/dev/full", "home/evil/.bash_history")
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
	want := "history\troot\t/root/.bash_history\t/dev/null\nhistory\tbob\t/home/bob/.sh_history\t/dev/null\nhistory\tevil\t/home/evil/.bash_history\t/dev/full\nlog\t-\t/var/log/wtmp\t/dev/null\n" +
		"unit\tsystemd-journald.service\tloaded\tactive\tstatic\t\nunit\trsyslog.service\tloaded\tinactive\tdisabled\tran\n#END\n"
	if err != nil || string(out) != want {
		t.Errorf("%v\ngot\n%swant\n%s", err, out, want)
	}
}

// record is one login record as glibc lays it out.
func record(size int, kind byte, pid uint32, user, from string, at uint32) string {
	b := make([]byte, size)
	b[0] = kind
	binary.LittleEndian.PutUint32(b[4:], pid)
	copy(b[8:40], "pts/0")
	copy(b[44:76], user)
	copy(b[76:332], from)
	when := 340
	if size == 400 {
		when = 344
	}
	binary.LittleEndian.PutUint32(b[when:], at)
	return string(b)
}

func TestErasedLoginRecords(t *testing.T) {
	if exec.Command("sh", "-c", "head -c 4 /dev/zero | od -An -v -tx1 -w4").Run() != nil {
		t.Skip("od has no -w here")
	}
	real, err := exec.LookPath("od")
	if err != nil {
		t.Fatal(err)
	}
	// An od that breaks lines in the middle of a record, as the one of newer
	// Ubuntu does every 8192 bytes.
	broken := t.TempDir()
	if err := os.WriteFile(broken+"/od", []byte("#!/bin/sh\nexec "+real+" -An -v -tx1 -w208\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for machine, size := range map[string]int{"x86_64": 384, "aarch64": 400} {
		rec := func(kind byte, pid uint32, user string, at uint32) string {
			return record(size, kind, pid, user, "203.0.113.9", at)
		}
		boot, ann, eve := record(size, 2, 0, "reboot", "6.1", 1000), rec(7, 50, "ann", 2000), rec(7, 60, "eve", 3000)
		blank := string(make([]byte, size))
		found := "session\teve\t203.0.113.9\t3000\t60\tmissing\n"
		gone := strings.Replace(found, "missing", "gone", 1)
		many := strings.Repeat(rec(8, 0, "", 5000), 4000)
		for name, c := range map[string]struct{ utmp, wtmp, old, want string }{
			"all there":         {ann + eve, boot + ann + eve, "-", ""},
			"one removed":       {ann + eve, boot + ann, "-", found},
			"emptied":           {eve, "", "-", gone},
			"zeros":             {ann + eve, boot + ann + blank, "-", "blank\t/var/log/wtmp\t1\t2000\n" + found},
			"moved to old":      {ann + eve, "", boot + ann + eve, ""},
			"older than kept":   {eve, rec(7, 70, "bob", 4000), "gone", ""},
			"removed, with old": {eve, "", boot + ann, found},
			"starts later":      {eve, rec(7, 70, "bob", 4000), "-", gone},
			"long ago, cut":     {eve, boot + eve + many, "-", ""},
			"cut, with old":     {eve, eve + many, boot, ""},
			"gap, newer packed": {eve, "", boot + "|gz", ""},
			"gap, newer cut":    {eve, "", boot + "|" + eve + many, ""},
			"blank, cut":        {"", blank + many, "-", ""},
			"main sshd":         {rec(7, 61, "eve", 3000), boot, "-", ""},
			"not sshd":          {rec(7, 80, "eve", 3000), boot, "-", ""},
			"session over":      {rec(7, 90, "eve", 3000), boot, "-", ""},
			"just now":          {rec(7, 60, "eve", 4294967295), boot, "-", ""},
			"odd size":          {eve, boot + "x", "-", ""},
			"no records kept":   {eve, "none", "-", ""},
			"control bytes":     {rec(7, 60, "e\tv\n", 3000), boot, "-", "session\te?v?\t203.0.113.9\t3000\t60\tmissing\n"},
		} {
			root := t.TempDir()
			write := func(p, s string) {
				if err := os.MkdirAll(filepath.Dir(root+p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(root+p, []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("/etc/passwd", "")
			write("/run/utmp", c.utmp)
			if c.wtmp != "none" {
				write("/var/log/wtmp", c.wtmp)
			}
			switch c.old {
			case "-":
			case "gone":
				write("/var/log/wtmp.2.gz", "x")
			default:
				older, newer, two := strings.Cut(c.old, "|")
				write("/var/log/wtmp.1", older)
				if err := os.Chtimes(root+"/var/log/wtmp.1", time.Unix(1000, 0), time.Unix(1000, 0)); err != nil {
					t.Fatal(err)
				}
				if two && newer == "gz" {
					write("/var/log/wtmp-20260201.gz", newer)
				} else if two {
					write("/var/log/wtmp-20260201", newer)
				}
			}
			write("/proc/50/comm", "sshd\n")
			write("/proc/60/comm", "bash\n")
			write("/proc/60/status", "Name:\tbash\nPPid:\t61\n")
			write("/proc/61/comm", "sshd-session\n")
			write("/proc/61/status", "PPid:\t1\n")
			write("/proc/80/comm", "tmux\n")
			write("/proc/80/status", "PPid:\t1\n")
			write("/proc/1/comm", "systemd\n")
			script := strings.Replace(strings.Replace(tracksScript, "\nH=\n", "\nH="+root+"\n", 1), "$(uname -m)", machine, 1)
			for _, sh := range []string{"sh", "dash", "busybox"} {
				args := []string{"-c", script}
				if sh == "busybox" {
					args = append([]string{"ash"}, args...)
				}
				if _, err := exec.LookPath(sh); err != nil {
					continue
				}
				for _, path := range []string{"", broken + ":"} {
					cmd := exec.Command(sh, args...)
					cmd.Env = append(os.Environ(), "PATH="+path+os.Getenv("PATH"))
					out, err := cmd.CombinedOutput()
					if err != nil || string(out) != c.want+"#END\n" {
						t.Errorf("%s, %s, %s, od in %q: %v\ngot %q\nwant %q", machine, name, sh, path, err, out, c.want)
					}
				}
			}
		}
	}
}
