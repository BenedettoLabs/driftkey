package transport

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The script runs here against a made-up /proc and cgroup tree. The listing
// and the files opened by number live in separate folders, so a process can
// be hidden from one and not the other.
func TestHiddenProcsScriptOnAFakeTree(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		p := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	status := func(pid, tgid, name string) {
		write("proc/"+pid+"/status", "Name:\t"+name+"\nTgid:\t"+tgid+"\nUid:\t1000\t1000\t1000\t1000\n")
	}
	write("proc/self/status", "Uid:\t0\t0\t0\t0\n")
	write("proc/self/mountinfo",
		"22 1 8:1 / / rw - ext4 /dev/vda1 rw\n"+
			"30 22 0:5 / /proc rw shared:1 - proc proc rw\n"+
			"31 30 0:40 / /proc/sys/fs/binfmt_misc rw - binfmt_misc none rw\n"+
			"40 30 8:1 /tmp/e\\040x /proc/4321 rw shared:2 - ext4 /dev/vda1 rw\n"+
			"41 30 0:41 / /proc/77/status rw - tmpfs tmpfs rw\n")
	write("cg/a.slice/cgroup.procs", "0\n100\n200\n300\n999\n")
	write("cg/a.slice/my svc:1/cgroup.procs", "200\n")
	// A cgroup folder named to look like a listing entry must hide nothing.
	write("cg/x\nL 200\nE\n/cgroup.procs", "100\n")
	for _, p := range []string{"100"} {
		write("list/"+p+"/x", "")
		status(p, p, "shown")
	}
	status("200", "200", "sneaky\ttab") // hidden
	status("300", "100", "thread")      // a thread of 100
	// 999 has exited: no status at all.

	run := func(nsLink string) string {
		t.Helper()
		body := hiddenProcsScript
		body = strings.ReplaceAll(body, "/proc/[0-9]*; do printf", dir+"/list/[0-9]*; do printf")
		body = strings.ReplaceAll(body, "set -- /proc/[0-9]*", "set -- "+dir+"/list/[0-9]*")
		body = strings.ReplaceAll(body, "${d#/proc/}", "${d##*/}")
		body = strings.ReplaceAll(body, "readlink /proc/self/ns/pid", "printf "+nsLink)
		body = strings.ReplaceAll(body, "/sys/fs/cgroup", dir+"/cg")
		body = strings.ReplaceAll(body, "/proc/self/", dir+"/proc/self/")
		body = strings.ReplaceAll(body, `"/proc/$1/status"`, `"`+dir+`/proc/$1/status"`)
		out, err := exec.Command(sh, "-c", body).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}

	got := run(`"pid:[4026531836]"`)
	want := "mount\t/proc/4321\t/tmp/e\\040x\text4\t/dev/vda1\n" +
		"mount\t/proc/77/status\t/\ttmpfs\ttmpfs\n" +
		"hidden\t200\t1000\t" + dir + "/cg/a.slice/my svc:1/cgroup.procs\tsneaky tab\n" +
		"#END\n"
	if got != want {
		t.Errorf("got:\n%q\nwant:\n%q", got, want)
	}
	if got := run(`"pid:[4026532999]"`); !strings.Contains(got, "#SKIP pidns\n") || strings.Contains(got, "hidden\t") {
		t.Errorf("other PID namespace: %q", got)
	}
	write("proc/self/status", "Uid:\t1000\t1000\t1000\t1000\n")
	if got := run(`"pid:[4026531836]"`); !strings.Contains(got, "#SKIP root\n") || strings.Contains(got, "hidden\t") {
		t.Errorf("not root: %q", got)
	}
	write("proc/self/status", "Uid:\t0\t0\t0\t0\n")
	if err := os.RemoveAll(filepath.Join(dir, "cg")); err != nil {
		t.Fatal(err)
	}
	if got := run(`"pid:[4026531836]"`); !strings.Contains(got, "#SKIP nocgroup\n") {
		t.Errorf("no cgroups: %q", got)
	}
}
