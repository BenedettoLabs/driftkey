package transport

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// packageRoot runs the script against made-up package databases. Only the
// databases are moved; paths in them point below the root by themselves.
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
	for _, tool := range []string{"md5sum", "sha1sum", "sha256sum", "awk", "stat", "od"} {
		if _, err := exec.LookPath(tool); err != nil {
			r.t.Skip("no " + tool)
		}
	}
	if out, err := exec.Command("stat", "-c", "%s", "/").CombinedOutput(); err != nil {
		r.t.Skipf("stat is not the Linux one: %s", out)
	}
	body := packagesScript
	for _, d := range []string{"/var/lib/", "/lib/apk/", "/usr/lib/sysimage/"} {
		body = strings.ReplaceAll(body, " "+d, " "+r.root+d)
	}
	// Files are looked up below the root: the lists are rewritten on their
	// way to the hashing tool and back.
	body = strings.ReplaceAll(body, `print \$2 \"  \" \$4`, `print \$2 \"  `+r.root+`\" \$4`)
	body = strings.ReplaceAll(body, `print "bad\t" p`, `print "bad\t" substr(p, `+strconv.Itoa(len(r.root)+1)+`)`)
	body = strings.ReplaceAll(body, `"$p" ]`, `"`+r.root+`$p" ]`)
	for _, cmd := range []string{`readlink "$p"`, `readlink -f "$p"`, `"%s %Y %Z %u %a" "$p"`, `sha256sum < "$p"`, `head -c 4 "$p"`} {
		body = strings.ReplaceAll(body, cmd, strings.Replace(cmd, `"$p"`, `"`+r.root+`$p"`, 1))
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
	want := "/usr/bin/bad /usr/bin/tool /usr/lib/cargo/bin/coreutils/ls /usr/lib/x/security/pam_unix.so /usr/bin/by-hand"
	if got := changedPaths(out); got != want {
		t.Errorf("changed:\n got %s\nwant %s\n%s", got, want, out)
	}
	for _, s := range []string{"\ta\t\t9\t", "\telf\n", "\tscript\n", "/usr/bin/by-hand.real\t", "#OK 5\n", "\n#END\n"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}

	// While packages are installed, a difference means nothing.
	out = r.run("busy() {", "busy() { return 0")
	if strings.Contains(out, "changed\t") || !strings.Contains(out, "#SKIP busy\n") {
		t.Errorf("during an install:\n%s", out)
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
	if got := changedPaths(out); got != "/usr/lib/libq.so.1 /usr/sbin/sshd" || !strings.Contains(out, "\topenssh-server\t") {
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
