package transport

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// packageRoot is a made-up system to run the script on.
type packageRoot struct {
	t    *testing.T
	root string
}

func (r packageRoot) write(p, content string) {
	r.t.Helper()
	full := filepath.Join(r.root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

func (r packageRoot) run(extra ...string) string {
	r.t.Helper()
	return r.runScript(packagesScript, extra...)
}

func (r packageRoot) runScript(script string, extra ...string) string {
	r.t.Helper()
	for _, tool := range []string{"md5sum", "sha1sum", "sha256sum", "awk", "stat", "od"} {
		if _, err := exec.LookPath(tool); err != nil {
			r.t.Skip("no " + tool)
		}
	}
	if out, err := exec.Command("stat", "-c", "%s", "/").CombinedOutput(); err != nil {
		r.t.Skipf("stat is not the Linux one: %s", out)
	}
	body := strings.Replace(script, "\nH=\n", "\nH="+r.root+"\n", 1)
	if body == script {
		r.t.Fatal("the script's root was not set")
	}
	for i := 0; i+1 < len(extra); i += 2 {
		body = strings.ReplaceAll(body, extra[i], extra[i+1])
	}
	out, err := exec.Command("sh", "-c", body).CombinedOutput()
	if err != nil {
		r.t.Fatalf("%v: %s", err, out)
	}
	return strings.ReplaceAll(string(out), r.root, "")
}

func md5hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func changedPaths(out string) string {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(line, "\t"); f[0] == "changed" {
			paths = append(paths, f[1])
		}
	}
	return strings.Join(paths, " ")
}

func TestPackagesScriptDpkg(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("var/lib/dpkg/status", "x\n")
	r.write("usr/bin/good", "good")
	r.write("usr/bin/bad", "\x7fELF evil")
	r.write("usr/bin/tool", "#!/bin/sh\nlocal edit\n")
	r.write("usr/bin/taken", "from b")
	r.write("usr/bin/wrapped", "wrapper")
	r.write("usr/bin/wrapped.distrib", "original")
	r.write("usr/bin/by-hand", "mine")
	r.write("usr/bin/by-hand.real", "theirs")
	r.write("usr/share/doc/a", "changed, but not a program")
	r.write("usr/lib/x/security/pam_unix.so", "backdoor")
	r.write("usr/lib/cargo/bin/coreutils/ls", "evil ls")
	r.write("var/lib/dpkg/info/a:arm64.md5sums",
		md5hex("good")+"  usr/bin/good\n"+
			md5hex("bad")+"  usr/bin/bad\n"+
			md5hex("tool")+"  usr/bin/tool\n"+
			md5hex("from a")+"  usr/bin/taken\n"+
			md5hex("original")+"  usr/bin/wrapped\n"+
			md5hex("theirs")+"  usr/bin/by-hand\n"+
			md5hex("gone")+"  usr/bin/missing\n"+
			md5hex("doc")+"  usr/share/doc/a\n"+
			md5hex("pam")+"  usr/lib/x/security/pam_unix.so\n"+
			md5hex("ls")+"  usr/lib/cargo/bin/coreutils/ls\n"+
			"nonsense\n"+strings.Repeat("z", 32)+"  usr/bin/good\n"+
			md5hex("x")+"  usr/bin/back\\slash\n")
	r.write("var/lib/dpkg/info/b.md5sums", md5hex("from b")+"  usr/bin/taken\n"+md5hex("wrapper")+"  usr/bin/wrapped\n")
	r.write("var/lib/dpkg/diversions", "/usr/bin/wrapped\n/usr/bin/wrapped.distrib\nb\n/usr/bin/by-hand\n/usr/bin/by-hand.real\n:\n")

	out := r.run()
	want := "/usr/lib/cargo/bin/coreutils/ls /usr/lib/x/security/pam_unix.so /usr/bin/bad /usr/bin/by-hand /usr/bin/tool"
	if got := changedPaths(out); got != want {
		t.Errorf("changed:\n got %s\nwant %s\n%s", got, want, out)
	}
	for _, s := range []string{"\ta\t\t9\t", "\telf\n", "\tscript\n", "/usr/bin/by-hand.real\t", "#OK 5\n", "\n#END\n"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}

	// While packages are installed, a difference means nothing.
	out = r.run("W=; busy;", "W=db;")
	if strings.Contains(out, "changed\t") || !strings.Contains(out, "#CAP busy\n") {
		t.Errorf("new files during an install:\n%s", out)
	}
	// But only for what was just written. An hour later it is reported.
	out = r.run("W=; busy;", "W=db;", "now=$(date +%s)", "now=$(($(date +%s) + 3600))")
	if got := changedPaths(out); got != want {
		t.Errorf("older files during an install: %s\n%s", got, out)
	}
}

func TestPackagesScriptApk(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	sum := func(s string) string {
		h := sha1.Sum([]byte(s))
		return "Z:Q1" + base64.StdEncoding.EncodeToString(h[:]) + "\n"
	}
	r.write("usr/sbin/sshd", "evil")
	r.write("bin/busybox", "busybox")
	r.write("usr/lib/libz.so.1.3", "zlib")
	r.write("usr/lib/evil.so", "evil library")
	for name, target := range map[string]string{"libz.so.1": "libz.so.1.3", "libq.so.1": "evil.so"} {
		if err := os.Symlink(target, filepath.Join(r.root, "usr/lib", name)); err != nil {
			t.Fatal(err)
		}
	}
	r.write("lib/apk/db/installed",
		"P:busybox\nF:bin\nR:busybox\n"+sum("busybox")+"\n"+
			"P:openssh-server\nF:usr/sbin\nM:0:0:755\nR:sshd\na:0:0:755\n"+sum("sshd")+"\n"+
			"P:zlib\nF:usr/lib\nR:libz.so.1\n"+sum("libz.so.1.3")+"R:libz.so.1.3\n"+sum("zlib")+"R:libq.so.1\n"+sum("libq.so.1.0")+"\n")
	out := r.run()
	if got := changedPaths(out); got != "/usr/sbin/sshd /usr/lib/libq.so.1" || !strings.Contains(out, "\topenssh-server\t") {
		t.Errorf("got %q\n%s", got, out)
	}
}

func TestPackagesScriptNoDatabase(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	if out := r.run("command -v rpm", "false"); out != "#SKIP nodb\n#END\n" {
		t.Errorf("no database: %q", out)
	}
	r.write("lib/apk/db/installed", "garbage\n")
	if out := r.run("command -v rpm", "false"); out != "#SKIP format\n#END\n" {
		t.Errorf("unreadable database: %q", out)
	}
}

// dpkgHost makes a host with one package that holds these files as given.
func dpkgHost(t *testing.T, files map[string]string) packageRoot {
	r := packageRoot{t, t.TempDir()}
	r.write("var/lib/dpkg/status", "x\n")
	var sums strings.Builder
	for p, content := range files {
		r.write(p, content)
		sums.WriteString(md5hex(content) + "  " + p + "\n")
	}
	r.write("var/lib/dpkg/info/pkg.md5sums", sums.String())
	return r
}

// A user's program called dpkg must not silence anything.
func TestPackagesScriptFakeDpkgProcess(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd"})
	r.write("usr/sbin/sshd", "evil")
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	if out, _ := filepath.EvalSymlinks(sleep); filepath.Base(out) != "sleep" || os.Getuid() == 0 {
		t.Skip("needs its own sleep program and a user that is not root")
	}
	bin, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	r.write("tmp/dpkg", string(bin))
	cmd := exec.Command(filepath.Join(r.root, "tmp/dpkg"), "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if out := r.run(); changedPaths(out) != "/usr/sbin/sshd" {
		t.Errorf("a fake dpkg hides sshd:\n%s", out)
	}
}

// A file that only root can read is not a changed one, whatever the hash tool
// says about it.
func TestPackagesScriptUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	r := dpkgHost(t, map[string]string{"usr/bin/su": "su", "usr/bin/ls": "ls"})
	if err := os.Chmod(filepath.Join(r.root, "usr/bin/su"), 0o111); err != nil {
		t.Fatal(err)
	}
	if out := r.run(); changedPaths(out) != "" || !strings.Contains(out, "#CAP noroot\n") {
		t.Errorf("got:\n%s", out)
	}
}

// However many other files differ, those that guard the host are listed.
func TestPackagesScriptFlood(t *testing.T) {
	files := map[string]string{"usr/sbin/sshd": "sshd"}
	for i := range 130 {
		files["usr/bin/a"+strconv.Itoa(i)] = "tool"
	}
	r := dpkgHost(t, files)
	for p := range files {
		r.write(p, "changed")
	}
	out := r.run()
	if got := strings.Fields(changedPaths(out)); len(got) != 101 || got[0] != "/usr/sbin/sshd" {
		t.Errorf("%d listed, first %v", len(got), got[:min(len(got), 3)])
	}
	if !strings.Contains(out, "#CAP changed\n") || !strings.Contains(out, "#SET 130 ") {
		t.Errorf("the rest are not mentioned:\n%s", out)
	}
}

// Things that cannot be hashed are reported, and hold nothing up.
func TestPackagesScriptOddFiles(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd", "usr/bin/tac": "tac", "usr/bin/big": "big", "usr/bin/ok": "ok"})
	r.write("usr/sbin/sshd", "evil")
	for _, p := range []string{"usr/bin/tac", "usr/bin/big"} {
		if err := os.Remove(filepath.Join(r.root, p)); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("mkfifo", filepath.Join(r.root, "usr/bin/tac")).CombinedOutput(); err != nil {
		t.Skipf("mkfifo: %s", out)
	}
	f, err := os.Create(filepath.Join(r.root, "usr/bin/big"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(1<<40), f.Close()); err != nil {
		t.Skip(err)
	}
	start := time.Now()
	out := r.run()
	if got := changedPaths(out); got != "/usr/sbin/sshd /usr/bin/big /usr/bin/tac" || strings.Count(out, "\todd\n") != 1 || strings.Count(out, "\tbig\n") != 1 ||
		!strings.Contains(out, "#OK 1\n") || time.Since(start) > 10*time.Second {
		t.Errorf("%s in %s\n%s", got, time.Since(start), out)
	}
}

// A comparison that did not take place must not look like a clean one.
func TestPackagesScriptBrokenTool(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd"})
	if out := r.run("32:md5sum", "32:false", `u="$(id -u)"`, "u=0"); !strings.Contains(out, "#CAP unread\n") {
		t.Errorf("a failing hash tool: %q", out)
	}
	if out := r.run(); out != "#OK 1\n#END\n" {
		t.Errorf("clean: %q", out)
	}
}

// A root process called dpkg does not hide what guards the host, and a file
// from the future is never left out.
func TestPackagesScriptRunningDpkg(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd", "usr/bin/tool": "tool"})
	r.write("usr/sbin/sshd", "evil")
	r.write("usr/bin/tool", "evil")
	if out := r.run("W=; busy;", "W=run;"); changedPaths(out) != "/usr/sbin/sshd" || !strings.Contains(out, "#CAP busy\n") {
		t.Errorf("while dpkg runs:\n%s", out)
	}
	if out := r.run("W=; busy;", "W=db;", "now=$(date +%s)", "now=$(($(date +%s) - 3600))"); changedPaths(out) != "/usr/sbin/sshd /usr/bin/tool" {
		t.Errorf("a change time in the future:\n%s", out)
	}
}

// Out of time, files are still listed, without a hash of their content.
func TestPackagesScriptOutOfTime(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd"})
	r.write("usr/sbin/sshd", "evil")
	if out := r.run("spent() {", "spent() { return 0; "); changedPaths(out) != "/usr/sbin/sshd" || !strings.Contains(out, "\t\tother\n") {
		t.Errorf("got:\n%s", out)
	}
}

// molly-guard links halt to its own script; its package accounts for that.
func TestPackagesScriptPackagedWrapper(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/halt": "halt", "lib/molly-guard/molly-guard": "#!/bin/sh"})
	r.write("usr/sbin/halt.no-molly-guard", "halt")
	if err := errors.Join(os.Remove(filepath.Join(r.root, "usr/sbin/halt")),
		os.Symlink("../../lib/molly-guard/molly-guard", filepath.Join(r.root, "usr/sbin/halt"))); err != nil {
		t.Fatal(err)
	}
	r.write("var/lib/dpkg/diversions", "/usr/sbin/halt\n/usr/sbin/halt.no-molly-guard\nmolly-guard\n")
	if out := r.run(); changedPaths(out) != "" {
		t.Errorf("a packaged wrapper:\n%s", out)
	}
	r.write("lib/molly-guard/molly-guard", "#!/bin/evil")
	if out := r.run(); changedPaths(out) != "/lib/molly-guard/molly-guard /usr/sbin/halt" {
		t.Errorf("an altered wrapper:\n%s", out)
	}
}

// dpkg can be told that another package's file takes this place. That
// package has to exist and account for the file.
func TestPackagesScriptMadeUpDiversion(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd", "usr/lib/libz.so.1.1.1k": "z"})
	r.write("usr/sbin/sshd.distrib", "sshd")
	r.write("usr/sbin/sshd", "evil")
	r.write("usr/lib/libz.so.1.1.1k", "evil")
	r.write("var/lib/dpkg/diversions", "/usr/sbin/sshd\n/usr/sbin/sshd.distrib\nopenssh-extras\n")
	if out := r.run(); changedPaths(out) != "/usr/sbin/sshd /usr/lib/libz.so.1.1.1k" || !strings.Contains(out, "\t/usr/sbin/sshd.distrib\t") {
		t.Errorf("got:\n%s", out)
	}
}
