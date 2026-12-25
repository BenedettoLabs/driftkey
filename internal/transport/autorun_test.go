package transport

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func inRoot(root string) string {
	return strings.NewReplacer(" /etc/", " "+root+"/etc/", " /run/", " "+root+"/run/", " /var/", " "+root+"/var/").Replace(autorunScript)
}

// The script runs against a made-up file system, under each shell at hand.
func TestAutorunScript(t *testing.T) {
	root := t.TempDir()
	write := func(p, content string, mode os.FileMode) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/pam.d/a", "# comment\n\nauth required pam_unix.so\n", 0o644)
	write("etc/cron.daily/job", "#!/bin/sh\n#\n# comment \\\n  # comment\ntrue\n \n: a\\\n# /bin/true hidden\n", 0o644)
	write("etc/cron.daily/.placeholder", "x\n", 0o644)
	write("etc/udev/rules.d/run.rules", `ACTION=="add", RUN+="/bin/true"`+"\n", 0o644)
	write("etc/udev/rules.d/names.rules", "# RUN+=\"/bin/true\"\nSUBSYSTEM==\"net\", NAME=\"eth0\"\n", 0o644)
	write("etc/apt/apt.conf.d/hook", "// comment\nAPT::Update::Pre-Invoke {\n \"/bin/true\";\n};\n", 0o644)
	write("etc/apt/apt.conf.d/plain", "// Pre-Invoke\nAPT::Periodic::Enable \"1\";\n", 0o644)
	write("var/spool/cron/atjobs/a00001", "#!/bin/sh\n# atrun uid=0 gid=0\numask 22\nSECRET=topsecret; export SECRET\nMULTI=one\ntwo; export MULTI\ncd /root || {\n\t echo gone >&2\n\t exit 1\n}\n/bin/true queued\n", 0o644)
	write("var/spool/cron/atjobs/=00001", "running\n", 0o644)
	write("etc/skel/.bashrc", "alias ll=x\n\n: a\\\n#; /bin/true joined\n", 0o644)
	write("etc/skel/.profile", "x=1;"+strings.Repeat(" ", 600)+"/bin/true\n", 0o644)
	write("etc/skel/.zshrc", "x=1;\x00"+strings.Repeat("\x00", 600)+"/bin/true\n", 0o644)
	write("etc/skel/.bash_login", strings.Repeat("x=1\n", 450)+"/bin/true\n", 0o644)
	write("etc/modules-load.d/a.conf", "# comment\nbr_netfilter\n", 0o644)
	write("etc/modprobe.d/a.conf", "# comment\ninstall a \\\n  /bin/true mod\n", 0o644)
	write("etc/modprobe.d/a.conf.bak", "install a /bin/true backup\n", 0o644)
	// For machines without sha256sum.
	write("bin/sha256sum", "#!/bin/sh\nexec shasum -a 256 \"$@\"\n", 0o755)
	for _, shell := range []string{"sh", "dash", "busybox"} {
		bin, err := exec.LookPath(shell)
		if err != nil {
			continue
		}
		args := []string{"-c", inRoot(root)}
		if shell == "busybox" {
			args = append([]string{"ash"}, args...)
		}
		cmd := exec.Command(bin, args...)
		if _, err := exec.LookPath("sha256sum"); err != nil {
			cmd.Env = append(os.Environ(), "PATH="+os.Getenv("PATH")+":"+filepath.Join(root, "bin"))
		}
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		out := strings.ReplaceAll(string(raw), root, "")
		for _, want := range []string{
			" FILE /etc/pam.d/a\n", "auth required pam_unix.so\n", " FILE /etc/cron.daily/job\n", "\n#!/bin/sh\ntrue\n: a\\\n# /bin/true hidden\n",
			" FILE /etc/udev/rules.d/run.rules\n", " FILE /etc/apt/apt.conf.d/hook\n", " \"/bin/true\";\n",
			" FILE /var/spool/cron/atjobs/a00001\n", "/bin/true queued\n",
			" FILE /etc/modules-load.d/a.conf\n", "\nbr_netfilter\n", " FILE /etc/modprobe.d/a.conf\n", "install a \\\n  /bin/true mod\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q in\n%s", shell, want, out)
			}
		}
		if part := strings.Split(out, " FILE /etc/"); strings.Count(out, "#DK-CUT\n") != 3 || !strings.HasPrefix(part[1], "skel/.bashrc") || strings.Contains(part[1], "DK-CUT") || !strings.Contains(part[1], "\n#; /bin/true joined\n") {
			t.Errorf("%s: files not shown whole:\n%.3000s", shell, out)
		}
		for _, bad := range []string{"comment", "placeholder", "names.rules", "apt.conf.d/plain", "topsecret", "two; export", "backup", "=00001"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: %q is in the output\n%s", shell, bad, out)
			}
		}
	}
}

// A host without any of the folders is not an error.
func TestAutorunScriptNothingThere(t *testing.T) {
	out, err := exec.Command("sh", "-c", inRoot(t.TempDir())).Output()
	if err != nil || strings.Contains(string(out), " FILE ") {
		t.Errorf("%v: %s", err, out)
	}
}
