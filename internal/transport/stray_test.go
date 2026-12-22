package transport

import (
	"errors"
	"os"
	"os/exec"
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
	r.write("var/lib/dpkg/info/a.md5sums", md5hex("usr/bin/tool")+"  usr/bin/tool\n"+md5hex("usr/bin/vim.basic")+"  usr/bin/vim.basic\n"+md5hex("usr/sbin/sshd")+"  usr/sbin/sshd\n"+md5hex("usr/bin/ls")+"  bin/ls\n")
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

// strayHost has one dpkg package with hashes for its files, and the link
// /usr/bin/python3 to one of them.
func strayHost(t *testing.T) packageRoot {
	r := packageRoot{t, t.TempDir()}
	r.write("var/lib/dpkg/status", "x\n")
	r.write("usr/bin/python3.12", "py")
	r.write("usr/share/doc/x", "doc")
	r.write("usr/lib/security/pam_unix.so", "pam")
	r.link(r.root+"/usr/bin/python3.12", "usr/bin/python3")
	r.write("var/lib/dpkg/info/py:arm64.list", "/usr/bin\n/usr/bin/python3\n/usr/bin/python3.12\n/usr/share/doc/x\n/usr/lib/security/pam_unix.so\n")
	r.write("var/lib/dpkg/info/py:arm64.md5sums", md5hex("py")+"  usr/bin/python3.12\n"+md5hex("doc")+"  usr/share/doc/x\n"+md5hex("pam")+"  usr/lib/security/pam_unix.so\n")
	return r
}

func (r packageRoot) remove(p string) {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.root, p)); err != nil {
		r.t.Fatal(err)
	}
}

// Ways to hide something from the check, each of which must show.
func TestStrayScriptHiding(t *testing.T) {
	fifo := func(r packageRoot, p string) {
		if out, err := exec.Command("mkfifo", filepath.Join(r.root, p)).CombinedOutput(); err != nil {
			t.Skipf("mkfifo: %s", out)
		}
	}
	for name, c := range map[string]struct {
		do   func(packageRoot)
		want string // the end of its line, or the path and more
		kind string
	}{
		"nothing": {func(packageRoot) {}, "", ""},
		"a file for a link": {func(r packageRoot) { r.remove("usr/bin/python3"); r.write("usr/bin/python3", "#!/bin/sh") },
			"/usr/bin/python3>/usr/bin/python3:1", "script"},
		"two dots":        {func(r packageRoot) { r.write("usr/bin/..x", "x") }, "/usr/bin/..x>/usr/bin/..x:0", "other"},
		"three dots":      {func(r packageRoot) { r.write("usr/bin/...", "x") }, "/usr/bin/...>/usr/bin/...:0", "other"},
		"in a folder":     {func(r packageRoot) { r.write("usr/bin/.cache/x", "x") }, "/usr/bin/.cache>/usr/bin/.cache:0", "folder"},
		"any module name": {func(r packageRoot) { r.write("usr/lib/security/auth.so", "x") }, "/usr/lib/security/auth.so>/usr/lib/security/auth.so:0", "other"},
		"a pipe":          {func(r packageRoot) { fifo(r, "usr/bin/tool") }, "/usr/bin/tool>/usr/bin/tool:0", "odd"},
		"a diversion of a link": {func(r packageRoot) {
			r.write("usr/bin/evil", "x")
			r.write("var/lib/dpkg/diversions", "/usr/bin/python3\n/usr/bin/evil\n:\n")
		}, "/usr/bin/evil>/usr/bin/evil:0", "other"},
		"a package's diversion of its own file": {func(r packageRoot) {
			r.write("usr/bin/evil", "x")
			r.write("var/lib/dpkg/diversions", "/usr/share/doc/x\n/usr/bin/evil\npy\n")
		}, "/usr/bin/evil>/usr/bin/evil:0", "other"},
		"sbin led elsewhere": {func(r packageRoot) { r.write("opt/s/evil", "x"); r.link(r.root+"/opt/s", "usr/sbin") },
			"/usr/sbin/evil>/opt/s/evil:0", "other"},
	} {
		t.Run(name, func(t *testing.T) {
			r := strayHost(t)
			c.do(r)
			out := r.runScript(strayScript)
			if got := strays(out); got != c.want || c.kind != "" && !strings.Contains(out, "\t"+c.kind+"\n") {
				t.Errorf("got %q, want %q (%s)\n%s", got, c.want, c.kind, out)
			}
		})
	}
}

// A command's link can lead to a file outside the program folders. That file
// is compared as well.
func TestPackagesScriptLinkTarget(t *testing.T) {
	r := strayHost(t)
	if out := r.run(); changedPaths(out) != "" {
		t.Errorf("clean:\n%s", out)
	}
	r.write("usr/share/doc/x", "evil")
	if out := r.run(); changedPaths(out) != "" {
		t.Errorf("a changed text file nothing runs:\n%s", out)
	}
	r.link(r.root+"/usr/share/doc/x", "usr/bin/tool")
	if out := r.run(); changedPaths(out) != "/usr/share/doc/x" {
		t.Errorf("a changed file that a command leads to:\n%s", out)
	}
}

// An rpm that is cut short must not turn the rest into findings.
func TestStrayScriptRpm(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	for _, p := range []string{"usr/bin/ls", "usr/bin/rest", "usr/bin/was-link", "usr/bin/alt"} {
		r.write(p, p)
	}
	rpm := func(end string) string {
		r.write("rpm", "#!/bin/sh\nprintf '0\\t\\t/usr/bin/ls\\n0\\tls\\t/usr/bin/was-link\\n64\\tx\\t/usr/bin/alt\\n'\n"+end)
		return r.runScript(strayScript, "command -v rpm", "true", "low rpm", r.root+"/rpm")
	}
	if got := strays(rpm("exit 0")); got != "/usr/bin/was-link>/usr/bin/was-link:1 /usr/bin/rest>/usr/bin/rest:0" {
		t.Errorf("complete: %s", got)
	}
	if out := rpm("exit 124"); out != "#SKIP format\n#END\n" {
		t.Errorf("cut short:\n%s", out)
	}
}

// Neither many long links nor an rpm that is cut short hide a changed sshd.
func TestPackagesScriptManyLinks(t *testing.T) {
	r := dpkgHost(t, map[string]string{"usr/sbin/sshd": "sshd"})
	r.write("usr/sbin/sshd", "evil")
	long := "opt/" + strings.Repeat("x", 200)
	for i := range 900 {
		r.write(long+strconv.Itoa(i), "x")
		r.link(r.root+"/"+long+strconv.Itoa(i), "usr/bin/l"+strconv.Itoa(i))
	}
	if out := r.run(); changedPaths(out) != "/usr/sbin/sshd" {
		t.Errorf("got:\n%.500s", out)
	}
}

func TestPackagesScriptRpmCutShort(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("usr/sbin/sshd", "evil")
	r.write("rpm", "#!/bin/sh\nprintf '"+md5hex("sshd")+"\\t1\\t0\\tssh\\t/usr/sbin/sshd\\n'\nexit 124\n")
	out := r.run("command -v rpm", "true", "low rpm", r.root+"/rpm")
	if changedPaths(out) != "/usr/sbin/sshd" || !strings.Contains(out, "#CAP time\n") {
		t.Errorf("got:\n%s", out)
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
	r.write("usr/bin/zz", "x")
	r.write("usr/bin/sshd-auth", "x")
	r.write("usr/bin/.zz", "x")
	out := r.runScript(strayScript)
	if got := strings.Fields(strays(out)); len(got) != 102 || got[0] != "/usr/bin/sshd-auth>/usr/bin/sshd-auth:0" || !strings.HasPrefix(got[1], "/usr/lib/security/pam_evil.so") || got[2] != "/usr/bin/.zz>/usr/bin/.zz:0" {
		t.Errorf("%d listed", len(got))
	}
	if !strings.Contains(out, "#CAP changed\n") || !strings.Contains(out, "#SET 154 ") {
		t.Errorf("the rest are not mentioned:\n%s", out)
	}
	// A database without file lists must not make everything a finding.
	r.write("var/lib/dpkg/info/a.list", "")
	if out := r.runScript(strayScript); out != "#SKIP format\n#END\n" {
		t.Errorf("no lists:\n%.300s", out)
	}
}
