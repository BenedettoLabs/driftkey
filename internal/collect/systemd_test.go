package collect

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func TestParseUnitCommandsAndDropIns(t *testing.T) {
	out := "DKMARK n\n" +
		"n FILE /etc/systemd/system/ssh.service.d/x.conf\nCmd=ExecStartPost=/opt/a\x1b[31m\nCmd=ExecStop=/opt/b\n" +
		"n FILE /usr/lib/systemd/system/a.socket\nCmd=\nnoise\n"
	units, err := parseUnits([]byte(out))
	if err != nil || len(units) != 2 {
		t.Fatalf("units = %+v, %v", units, err)
	}
	if u := units[0]; u.Name != "ssh.service" || !reflect.DeepEqual(u.Commands, []string{"ExecStartPost=/opt/a [31m", "ExecStop=/opt/b"}) {
		t.Errorf("drop-in = %+v", u)
	}
	if u := units[1]; u.Name != "a.socket" || u.Commands == nil || len(u.Commands) != 0 {
		t.Errorf("socket = %+v", u)
	}
}

func TestParseUnitsReportsCaps(t *testing.T) {
	head := "DKMARK n\nn FILE /etc/systemd/system/a.service\n"
	for name, out := range map[string]string{
		"lines": head + strings.Repeat("Cmd=ExecStop=/a\n", maxExecLines+1),
		"long":  head + "Cmd=ExecStart=/" + strings.Repeat("a", maxExecLine) + "\n",
		"files": head + "n FILE #CUT /etc/systemd/system\n",
		"noawk": "DKMARK n\nn FILE #NOAWK\nn FILE /etc/systemd/system/a.service\n",
	} {
		units, err := parseUnits([]byte(out))
		if err == nil || len(units) != 1 {
			t.Errorf("%s: %d units, err %v", name, len(units), err)
		}
		if len(units) == 1 && len(units[0].Commands) > maxExecLines {
			t.Errorf("%s: %d commands", name, len(units[0].Commands))
		}
		if name == "noawk" && units[0].Commands != nil {
			t.Errorf("noawk commands = %v", units[0].Commands)
		}
	}
}

// Runs the real script with its absolute folders moved under a temporary one.
func TestSystemdScriptOnFakeTree(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(p, body string) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/systemd/system/a.service", "[Service]\n ExecStart = /tmp/b\nExecStartPre=/bin/sh -c \\\n  # comment\n  \"/tmp/c\" \\\n  --x\nExecStop=\nEnvironment=ExecStart=/no\n")
	write("/etc/systemd/system/b.service", "[Service]\nExecStart=/usr/bin/b \\\n -v\n")
	write("/etc/systemd/system/ssh.service.d/10.conf", "[Service]\nExecStartPost=/usr/bin/p\n")
	write("/etc/systemd/system/other/skip.conf", "ExecStart=/no\n")
	write("/usr/lib/systemd/system/v.service.d/quiet.conf", "[Service]\nNice=1\n")
	write("/usr/lib/systemd/system/v.socket", "[Socket]\nExecStartPost=-/usr/bin/s\n")
	write("/usr/lib/systemd/user/u.path", "[Path]\n")
	write("/etc/systemd/user/e.service", "[Service]\nExecReload=/usr/bin/r\nExecCondition=/usr/bin/q\nExecStopPost=/usr/bin/t")
	write("/usr/local/lib/systemd/system-generators/gen", "#!/bin/sh\n")

	script := strings.Split(transport.SystemdUnits().String(), "'")[1]
	for _, d := range []string{"/etc/", "/usr/lib/", "/usr/local/lib/", "/lib/systemd", "/run/", "/root/", "/home/"} {
		script = strings.ReplaceAll(script, " "+d, " "+root+d)
		script = strings.ReplaceAll(script, "|"+d, "|"+root+d)
		script = strings.ReplaceAll(script, "case $d in "+d, "case $d in "+root+d)
	}
	script = strings.ReplaceAll(script, "in /lib/*|", "in "+root+"/lib/*|")
	out, err := exec.Command(sh, "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Unit{}
	for _, u := range ParseUnits(out) {
		u.Path = strings.TrimPrefix(u.Path, root)
		got[u.Path] = u
	}
	want := map[string][]string{
		"/etc/systemd/system/a.service":                {"ExecStart=/tmp/b", `ExecStartPre=/bin/sh -c  "/tmp/c"  --x`},
		"/etc/systemd/system/b.service":                {"ExecStart=/usr/bin/b  -v"},
		"/etc/systemd/system/ssh.service.d/10.conf":    {"ExecStartPost=/usr/bin/p"},
		"/usr/lib/systemd/system/v.socket":             {"ExecStartPost=-/usr/bin/s"},
		"/usr/lib/systemd/user/u.path":                 {},
		"/etc/systemd/user/e.service":                  {"ExecReload=/usr/bin/r", "ExecCondition=/usr/bin/q", "ExecStopPost=/usr/bin/t"},
		"/usr/local/lib/systemd/system-generators/gen": {},
	}
	for p, cmds := range want {
		u, ok := got[p]
		if !ok || !reflect.DeepEqual(u.Commands, cmds) {
			t.Errorf("%s: %v %q, want %q", p, ok, u.Commands, cmds)
		}
	}
	if len(got) != len(want) {
		t.Errorf("units = %v", got)
	}
	// The older field keeps exactly what it held before.
	if s := got["/etc/systemd/system/b.service"].ExecStart; s != `/usr/bin/b \` {
		t.Errorf("exec_start = %q", s)
	}
	if s := got["/usr/local/lib/systemd/system-generators/gen"].ExecStart; !strings.HasPrefix(s, "generator sha256:") {
		t.Errorf("generator = %q", s)
	}
}
