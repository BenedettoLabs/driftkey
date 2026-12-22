package transport

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// strays gives "path>real:taken" for every line.
func strays(out string) string {
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(line, "\t"); f[0] == "stray" {
			got = append(got, f[1]+">"+f[2]+":"+f[3])
		}
	}
	return strings.Join(got, " ")
}

func (r packageRoot) link(target, p string) {
	r.t.Helper()
	full := filepath.Join(r.root, p)
	if err := errors.Join(os.MkdirAll(filepath.Dir(full), 0o755), os.Symlink(target, full)); err != nil {
		r.t.Fatal(err)
	}
}

func TestStrayScriptDpkg(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	for _, p := range []string{"usr/bin/ls", "usr/bin/vim.basic", "usr/sbin/sshd", "usr/lib/x86_64-linux-gnu/security/pam_unix.so", "usr/bin/tool.real", "usr/bin/tool",
		"usr/bin/docker-compose", "usr/sbin/two words", "usr/bin/.x", "usr/lib/x86_64-linux-gnu/security/pam_evil.so", "opt/evil", "usr/local/bin/mine", "usr/bin/kept", "usr/bin/planted"} {
		r.write(p, p)
	}
	r.link("usr/bin", "bin")
	r.link("usr/lib", "lib")
	// Made by update-alternatives; leads to a packaged file.
	r.link(r.root+"/etc/alternatives/vi", "usr/bin/vi")
	r.link(r.root+"/usr/bin/vim.basic", "etc/alternatives/vi")
	// A package's own link that now leads elsewhere.
	r.link(r.root+"/opt/evil", "usr/bin/python")
	r.link("nowhere", "usr/bin/dangling")
	r.write("var/lib/dpkg/status", "x\n")
	r.write("var/lib/dpkg/info/a.list", "/.\n/bin\n/bin/ls\n/usr/bin/vim.basic\n/usr/sbin/sshd\n/usr/bin/python\n/usr/bin/tool\n")
	r.write("var/lib/dpkg/info/b:arm64.list", "/lib/x86_64-linux-gnu/security/pam_unix.so\n")
	// A moved file counts as the package's; a made-up move of nothing does not.
	r.write("var/lib/dpkg/diversions", "/usr/bin/tool\n/usr/bin/tool.real\nother\n/usr/bin/nothing\n/usr/bin/planted\nother\n")
	out := r.runScript(strayScript)
	want := "/usr/bin/python>/opt/evil:1 /usr/lib/x86_64-linux-gnu/security/pam_evil.so>/usr/lib/x86_64-linux-gnu/security/pam_evil.so:0 " +
		"/usr/bin/.x>/usr/bin/.x:0 /usr/bin/docker-compose>/usr/bin/docker-compose:0 /usr/bin/kept>/usr/bin/kept:0 /usr/bin/planted>/usr/bin/planted:0 " +
		"/usr/sbin/two words>/usr/sbin/two words:0"
	if got := strays(out); got != want {
		t.Errorf("got  %s\nwant %s\n%s", got, want, out)
	}
	if !strings.HasSuffix(out, "#END\n") || strings.Contains(out, "#CAP") {
		t.Errorf("ending:\n%s", out)
	}
	// New files during an install are left out, but not where people log in.
	out = r.runScript(strayScript, "W=; busy;", "W=run;")
	if got := strays(out); strings.Count(got, ">") != 2 || !strings.Contains(out, "#CAP busy\n") {
		t.Errorf("during an install: %s\n%s", got, out)
	}
}

// Odd names cannot forge lines or hide the file.
func TestStrayScriptNames(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("var/lib/dpkg/status", "x\n")
	r.write("var/lib/dpkg/info/a.list", "/usr/bin/ls\n")
	r.write("usr/bin/ls", "ls")
	for _, p := range []string{"a\tb", "c\n/usr/bin/ls", `d\e'"$(id)`, "=", "-n"} {
		r.write("usr/bin/"+p, "x")
	}
	out := r.runScript(strayScript)
	for _, want := range []string{"/usr/bin/a b", `/usr/bin/d\e'"$(id)`, "/usr/bin/=", "/usr/bin/-n"} {
		if !strings.Contains(out, "stray\t"+want+"\t") {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "\nstray\t"); n != 5 && n != 4 { // the name with a slash is a file in a folder
		t.Errorf("%d lines:\n%s", n, out)
	}
}

func TestStrayScriptApk(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("bin/busybox", "bb")
	r.write("usr/bin/ls", "a second ls, found first")
	r.link(r.root+"/bin/busybox", "bin/true")
	r.write("bin/ls", "ls")
	r.write("lib/apk/db/installed", "P:busybox\nF:bin\nR:busybox\nR:ls\n\n")
	// /bin and /usr/bin are different folders here.
	if got := strays(r.runScript(strayScript)); got != "/usr/bin/ls>/usr/bin/ls:0" {
		t.Errorf("got %s", got)
	}
}

func TestStrayScriptFlood(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("var/lib/dpkg/status", "x\n")
	var list strings.Builder
	for i := range 150 {
		r.write("usr/bin/p"+strconv.Itoa(i), "p")
		list.WriteString("/usr/bin/p" + strconv.Itoa(i) + "\n")
		r.write("usr/bin/a"+strconv.Itoa(i), "a")
	}
	r.write("var/lib/dpkg/info/a.list", list.String())
	r.write("usr/lib/security/pam_evil.so", "x")
	out := r.runScript(strayScript)
	if got := strings.Fields(strays(out)); len(got) != 101 || !strings.HasPrefix(got[0], "/usr/lib/security/pam_evil.so") {
		t.Errorf("%d listed", len(got))
	}
	if !strings.Contains(out, "#CAP changed\n") || !strings.Contains(out, "#SET 151 ") {
		t.Errorf("the rest are not mentioned:\n%s", out)
	}
	// A database without file lists must not make everything a finding.
	r.write("var/lib/dpkg/info/a.list", "")
	if out := r.runScript(strayScript); out != "#SKIP format\n#END\n" {
		t.Errorf("no lists:\n%.300s", out)
	}
}
