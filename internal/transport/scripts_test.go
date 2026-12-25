package transport

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runScript runs a script with its absolute paths moved under root, in every
// POSIX shell this machine has.
func runScript(t *testing.T, script, root string, paths []string, check func(t *testing.T, out string)) {
	t.Helper()
	var moved []string
	for _, p := range paths {
		moved = append(moved, p, root+p)
	}
	script = strings.NewReplacer(moved...).Replace(script)
	for _, sh := range []string{"sh", "dash", "bash", "busybox"} {
		bin, err := exec.LookPath(sh)
		if err != nil {
			continue
		}
		args := []string{"-c", script}
		if sh == "busybox" {
			args = append([]string{"sh"}, args...)
		}
		t.Run(sh, func(t *testing.T) {
			out, err := exec.Command(bin, args...).Output()
			if err != nil {
				t.Fatalf("script failed: %v", err)
			}
			check(t, string(out))
		})
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

const (
	unixHeader = "Num       RefCount Protocol Flags    Type St Inode Path\n"
	tcpHeader  = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
)

func tcpRow(inode int) string {
	return fmt.Sprintf("   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", inode)
}

// fakeProc adds a process whose input is socket fd0.
func fakeProc(t *testing.T, root string, pid int, ns, fd0, unix, tcp, cmdline string) {
	d := fmt.Sprintf("%s/proc/%d", root, pid)
	write(t, d+"/status", "Name:\tx\nPPid:\t1\nUid:\t0\t0\t0\t0\n")
	write(t, d+"/comm", "x\n")
	write(t, d+"/cmdline", cmdline)
	write(t, d+"/net/unix", unixHeader+unix)
	write(t, d+"/net/tcp", tcpHeader+tcp)
	link(t, "/usr/bin/x", d+"/exe")
	link(t, "/", d+"/cwd")
	link(t, fd0, d+"/fd/0")
	link(t, "net:["+ns+"]", d+"/ns/net")
}

func TestProcessesScriptSockets(t *testing.T) {
	root := t.TempDir()
	real := "ffff888100000000: 00000003 00000000 00000000 0001 03 700\n"
	named := "ffff888100000001: 00000002 00000000 00010000 0001 01 900 @a"
	short := named + "\n0 0 0 0 0 0 777\n"
	whole := named + "\nffff888100000002: 00000003 00000000 00000000 0001 03 777\n"
	link(t, "net:[1]", root+"/proc/self/ns/net")
	write(t, root+"/proc/self/net/tcp", tcpHeader+tcpRow(777))
	fakeProc(t, root, 10, "1", "socket:[700]", real, tcpRow(777), "log")
	fakeProc(t, root, 11, "1", "socket:[777]", real+short, tcpRow(777), "short")
	fakeProc(t, root, 12, "1", "socket:[777]", real+whole, tcpRow(777), "whole")
	// Another network namespace, with its own connection.
	fakeProc(t, root, 13, "2", "socket:[888]", real+strings.ReplaceAll(whole, "777", "888"), tcpRow(888), "other")
	// The connection belongs to our namespace, the process moved to another.
	fakeProc(t, root, 14, "3", "socket:[777]", real+whole, "", "moved")

	runScript(t, processesScript, root, []string{"/proc"}, func(t *testing.T, out string) {
		inet := map[string]bool{}
		fd0 := map[string]string{}
		done := false
		for _, l := range strings.Split(out, "\n") {
			if n, ok := strings.CutPrefix(l, "#INET "); ok {
				inet[n] = true
			}
			done = done || l == "#INETOK"
			if f := strings.Split(l, "\t"); len(f) == 10 {
				fd0[f[9]] = f[6]
			}
		}
		if !done || !inet["777"] || !inet["888"] || inet["700"] {
			t.Errorf("network sockets = %v, done = %v:\n%s", inet, done, out)
		}
		if fd0["log"] != "unix:[700]" || fd0["short"] != "socket:[777]" || len(fd0) != 5 {
			t.Errorf("fd0 = %v", fd0)
		}
		if !strings.HasSuffix(out, "#END\n") {
			t.Errorf("no end marker:\n%s", out)
		}
	})
}

func TestProcessesScriptCutsFields(t *testing.T) {
	root := t.TempDir()
	fakeProc(t, root, 10, "1", "/"+strings.Repeat("f", 900), "", "", "sh\x00-c\x00"+strings.Repeat("a", 9000)+"end")
	fakeProc(t, root, 11, "1", "/dev/null", "", "", "sh\x00-c\x00"+strings.Repeat("b", 4090))
	runScript(t, processesScript, root, []string{"/proc"}, func(t *testing.T, out string) {
		lines := strings.Split(out, "\n")
		if len(lines) != 4 {
			t.Fatalf("got %d lines", len(lines))
		}
		f := strings.Split(lines[0], "\t")
		if len(f) != 10 || len(f[6]) != 515 || !strings.HasSuffix(f[6], "...") || len(f[9]) > 4096 || !strings.Contains(f[9], " [cut, sha256 ") {
			t.Errorf("long fields: %d fields, fd0 %d bytes, command %d bytes", len(f), len(f[6]), len(f[9]))
		}
		if g := strings.Split(lines[1], "\t"); len(g) != 10 || strings.Contains(g[9], "[cut") || len(g[9]) != 4096 {
			t.Errorf("a command at the limit was changed: %d bytes", len(g[9]))
		}
	})
}

func TestFileScriptsReportCutFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/proc/sys/kernel/random/uuid", "u\n")
	write(t, root+"/etc/crontab", "* * * * * root id\n"+strings.Repeat("# pad\n", 50_000))
	write(t, root+"/etc/cron.d/small", "* * * * * root small\n")
	runScript(t, cronScript, root, []string{"/proc", "/etc/", "/var/"}, func(t *testing.T, out string) {
		if strings.Count(out, "\nDKu CUT\n") != 1 || strings.Index(out, "DKu CUT") > strings.Index(out, "cron.d/small") {
			t.Errorf("the cut file is not marked once, after its text")
		}
	})

	write(t, root+"/home/a/.ssh/authorized_keys", strings.Repeat("# pad\n", 100_000))
	write(t, root+"/home/b/.ssh/authorized_keys", "key-of-b\n")
	// No new line at the end: the last account still counts.
	write(t, root+"/etc/passwd", "a:x:1:1::"+root+"/home/a:/bin/sh\nb:x:2:2::"+root+"/home/b:/bin/sh")
	runScript(t, authorizedKeysScript, root, []string{"/proc", "/etc/"}, func(t *testing.T, out string) {
		if strings.Count(out, "\nDKu CUT\n") != 1 || !strings.Contains(out, "key-of-b") {
			t.Errorf("cut marks: %d, last account read: %v", strings.Count(out, "\nDKu CUT\n"), strings.Contains(out, "key-of-b"))
		}
	})
}

var suidRoots = []string{"/proc/mounts", "/usr ", "/bin ", "/sbin ", "/opt ", "/srv ", "/home ", "/root ", "/tmp ", "/var ", "/dev/shm ", "/etc", "/run", "/boot", "/mnt", "/media"}

func suidFile(t *testing.T, path string) {
	t.Helper()
	write(t, path, "x")
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Skip("this file system does not keep the set-user-id bit")
	}
}

func TestSUIDScriptPlaces(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"/usr/bin/a", "/etc/b", "/run/c", "/boot/d", "/mnt/e", "/media/f"} {
		suidFile(t, root+p)
	}
	write(t, root+"/etc/plain", "x")
	write(t, root+"/proc/mounts", "/dev/a / ext4 rw 0 0\nserver:/x "+root+"/mnt nfs4 rw 0 0\n")
	runScript(t, suidScript, root, suidRoots, func(t *testing.T, out string) {
		for _, p := range []string{"/usr/bin/a", "/etc/b", "/run/c", "/boot/d", "/media/f"} {
			if strings.Count(out, root+p+"\t") != 1 {
				t.Errorf("%s is not listed once:\n%s", p, out)
			}
		}
		if strings.Contains(out, "/mnt/e") || strings.Contains(out, "plain") {
			t.Errorf("a network mount or a plain file is listed:\n%s", out)
		}
		if !strings.HasSuffix(out, "\n#END\n") || strings.Contains(out, "#MORE") || strings.Contains(out, "#SLOW") {
			t.Errorf("markers:\n%s", out)
		}
	})
}

// Mounts below the new folders are chosen by type and options. The network
// mount on top keeps the main search away, so only the mount list decides.
func TestSUIDScriptMounts(t *testing.T) {
	root := t.TempDir()
	mounts := "server:/x " + root + "/mnt nfs4 rw 0 0\n"
	for name, m := range map[string]string{
		"disk":      "ext4 rw,relatime",
		"a\\040b":   "xfs rw",
		"share":     "nfs4 rw",
		"layer":     "overlay rw",
		"stick":     "ext4 rw,nosuid,nodev",
		"user-fuse": "fuse.sshfs rw",
	} {
		suidFile(t, root+"/mnt/"+strings.ReplaceAll(name, "\\040", " ")+"/f")
		mounts += "/dev/x " + root + "/mnt/" + name + " " + m + " 0 0\n"
	}
	write(t, root+"/usr/x", "x")
	write(t, root+"/proc/mounts", mounts)
	runScript(t, suidScript, root, suidRoots, func(t *testing.T, out string) {
		var got []string
		for _, l := range strings.Split(out, "\n") {
			if p, _, ok := strings.Cut(l, "\t"); ok {
				got = append(got, strings.TrimPrefix(p, root))
			}
		}
		want := "/mnt/a b/f /mnt/disk/f"
		if s := strings.Join(got, " "); s != want && s != "/mnt/disk/f /mnt/a b/f" {
			t.Errorf("got %q, want %q", s, want)
		}
	})
}

func TestSUIDScriptReportsTheLimit(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/proc/mounts", "")
	for i := 0; i < 2001; i++ {
		suidFile(t, fmt.Sprintf("%s/opt/f%d", root, i))
	}
	// Starting stat 2000 times in each shell is slow, and beside the point.
	script := strings.Replace(suidScript, `v=$(stat -c %U:%a "$f" 2>/dev/null); c`, "v=", 1)
	runScript(t, script, root, suidRoots, func(t *testing.T, out string) {
		if n := strings.Count(out, "\t"); n != 2000 || !strings.HasSuffix(out, "\n#MORE\n#END\n") {
			t.Errorf("%d files, end %q", n, out[max(0, len(out)-20):])
		}
	})
}

func TestWatchedFilesScriptPlaces(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"/root/.bashrc", "/root/.bash_aliases", "/home/a/.bash_aliases", "/home/a/.bash_logout", "/home/a/.ssh/rc", "/etc/ssh/sshrc"} {
		write(t, root+p, "# comment\n: "+p+"\n")
	}
	write(t, root+"/home/a/.ssh/id_ed25519", "secret\n")
	runScript(t, watchedFilesScript, root, []string{"/proc", "/etc/", "/root/", "/home/"}, func(t *testing.T, out string) {
		for _, p := range []string{"/root/.bashrc", "/root/.bash_aliases", "/home/a/.bash_aliases", "/home/a/.bash_logout", "/home/a/.ssh/rc", "/etc/ssh/sshrc"} {
			if strings.Count(out, " FILE "+root+p+"\n") != 1 || !strings.Contains(out, "\n: "+p+"\n") {
				t.Errorf("%s is not listed once:\n%s", p, out)
			}
		}
		if strings.Contains(out, "secret") || strings.Contains(out, "comment") {
			t.Errorf("too much is printed:\n%s", out)
		}
	})
}

func TestProcessesScriptMarksArguments(t *testing.T) {
	root := t.TempDir()
	fakeProc(t, root, 10, "1", "/dev/null", "", "", "sh\x00/tmp/a b\t\n\x1f\x7f.sh\x00\x00")
	runScript(t, processesScript, root, []string{"/proc"}, func(t *testing.T, out string) {
		if f := strings.Split(strings.Split(out, "\n")[0], "\t"); len(f) != 10 || f[9] != "sh\x1f/tmp/a b    .sh\x1f\x1f" {
			t.Errorf("%q", out)
		}
	})
}
