package transport

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Every script that needs root must be on the list, or a locked host would
// refuse it.
func TestLockedListIsComplete(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n += len(regexp.MustCompile(`return script\("`).FindAll(b, -1))
	}
	if got := len(lockedCommands()); got != n+linuxFollowUps() {
		t.Errorf("%d commands on the list, want %d scans and %d follow-ups", got, n, linuxFollowUps())
	}
	known := parseLockedList(strings.Split(strings.SplitN(LockedProgram(), `_dk_list="`, 2)[1], `"`)[0])
	for _, s := range FollowUps {
		if s.OS != "" {
			continue
		}
		arg := map[string]string{ArgPath: "/etc/hosts", ArgDir: "/etc", ArgPID: "1", ArgUser: "root", ArgUnit: "cron.service"}[s.Arg]
		c, err := FollowUp(s.ID, arg)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.lockedSent(known); (err != nil) != (s.ID == "file_head") {
			t.Errorf("%s: %v", s.ID, err)
		}
	}
	if c, _ := FollowUp("file_info", "/etc/shadow"); c.argv[2] != fileSecretScript {
		t.Error("file_info on a secret file runs another script")
	} else if _, _, err := c.lockedSent(known); err != nil {
		t.Error(err)
	}
	if _, _, err := Processes().lockedSent(map[string]bool{}); err == nil || !strings.Contains(err.Error(), "make the setup script again and run it there") {
		t.Errorf("an unknown script: %v", err)
	}
	if argv, stdin, err := Processes().lockedSent(known); err != nil || strings.Join(argv, " ") != "sudo -n "+LockedPath || stdin != lockedBody(processesScript) {
		t.Errorf("processes: %q, %v", argv, err)
	}
}

func TestLockedProgramRunsOnlyItsScripts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("runs on the kind of system it is made for")
	}
	const plain, withArg = "echo \"ran $#\"\n", "echo \"got $1\"\n\n"
	dir := t.TempDir()
	prog := filepath.Join(dir, "driftkey-read")
	list := []string{scriptSum(plain) + " none"}
	kinds := []string{ArgPath, ArgPID, ArgUser, ArgUnit}
	for _, k := range kinds {
		list = append(list, scriptSum("# "+k+"\n"+withArg)+" "+k)
	}
	if err := os.WriteFile(prog, []byte(lockedProgram(list)), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, sh := range []string{"sh", "dash", "bash", "busybox"} {
		if _, err := exec.LookPath(sh); err != nil {
			continue
		}
		run := func(script string, args ...string) (string, int) {
			argv := append([]string{prog}, args...)
			if sh == "busybox" {
				argv = append([]string{"ash"}, argv...)
			}
			cmd := exec.Command(sh, argv...)
			cmd.Stdin = strings.NewReader(script)
			out, err := cmd.Output()
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return string(out), ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			return string(out), 0
		}
		if out, code := run(lockedBody(plain)); out != "ran 0\n" || code != 0 {
			t.Errorf("%s: known script: %q, %d", sh, out, code)
		}
		if out, code := run("", "--list"); code != 0 || !parseLockedList(out)[scriptSum(plain)] {
			t.Errorf("%s: list: %q, %d", sh, out, code)
		}
		for name, s := range map[string]string{
			"another":     "id\n",
			"empty":       "",
			"longer":      plain + "id\n",
			"in front":    "id\n" + plain,
			"a space":     strings.Replace(plain, "echo", "echo ", 1),
			"NUL inside":  "id\x00\n" + plain,
			"half of it":  plain[:len(plain)/2],
			"very long":   strings.Repeat("#\n", 200000) + plain,
			"a list line": list[0],
		} {
			if out, code := run(s); code != refusedExit || out != "" {
				t.Errorf("%s: %s: ran: %q, %d", sh, name, out, code)
			}
		}
		if out, code := run(plain, "x"); code != refusedExit || out != "" {
			t.Errorf("%s: an argument that is not expected: %q, %d", sh, out, code)
		}
		good := map[string][]string{ArgPath: {"/etc/hosts", "/a/.hidden/b+c~1"}, ArgPID: {"1", "4194304"},
			ArgUser: {"root", "_apt", "svc-backup"}, ArgUnit: {"cron.service", "user@1000.service"}}
		bad := map[string][]string{
			ArgPath: {"", "etc/hosts", "-x", "/a/../b", "/a/..", "/a/./b", "/a//b", "/a b", "/a\nb", "/a*", "/a;id", "/a$(id)", "/a`id`", "/usr/bin/[", "/\xc3\xa9"},
			ArgPID:  {"", "-1", "1/x", "1 -e w/tmp/x", "1;id", "a", "1\n2"},
			ArgUser: {"", "-n", "a/b", "a b", "a;id", ".x"},
			ArgUnit: {"", "-M", "/etc/shadow", "a/../b.service", "*.service"},
		}
		for _, k := range kinds {
			s := "# " + k + "\n" + withArg
			for _, a := range good[k] {
				if out, code := run(s, a); out != "got "+a+"\n" || code != 0 {
					t.Errorf("%s: %s %q: %q, %d", sh, k, a, out, code)
				}
			}
			for _, a := range bad[k] {
				if out, code := run(s, a); code != refusedExit || out != "" {
					t.Errorf("%s: %s %q was accepted: %q, %d", sh, k, a, out, code)
				}
			}
			if _, code := run(s, good[k][0], "more"); code != refusedExit {
				t.Errorf("%s: %s took two arguments", sh, k)
			}
			if _, code := run(s); code != refusedExit {
				t.Errorf("%s: %s took no argument", sh, k)
			}
		}
	}
}
