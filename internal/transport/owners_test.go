package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func owned(out string) string {
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(line, "\t"); f[0] == "own" && len(f) == 5 {
			got = append(got, f[1]+"="+f[2]+":"+f[4])
		}
	}
	return strings.Join(got, " ")
}

func TestOwnersScriptDpkg(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.link("usr/lib", "lib")
	const units = "usr/lib/systemd/system/"
	for _, u := range []string{"a.service", "edited.service", "stray.service", "two words.service"} {
		r.write(units+u, u)
	}
	r.write(units+"edited.service", "something else")
	r.write("etc/cron.d/job", "job")
	r.write("etc/cron.d/gone", "gone")
	r.write("etc/profile.d/mine.sh", "mine")
	r.write("usr/bin/tool", "tool")
	r.write("usr/bin/boxed", "boxed")
	r.write("box/boxed", "another")
	r.link(r.root+"/usr/bin/tool", "proc/10/exe")
	r.link(r.root+"/usr/bin/boxed", "proc/11/exe")
	r.write("var/lib/dpkg/info/a:arm64.list", "/.\n")
	r.write("var/lib/dpkg/info/gone.list", "/.\n")
	sums := ""
	for _, u := range []string{"a.service", "edited.service", "two words.service"} {
		sums += md5hex(u) + "  lib/systemd/system/" + u + "\n"
	}
	r.write("var/lib/dpkg/info/a:arm64.md5sums", sums+md5hex("tool")+"  usr/bin/tool\n")
	r.write("var/lib/dpkg/status", "Package: gone\nStatus: deinstall ok config-files\nConffiles:\n /etc/cron.d/gone "+md5hex("gone")+
		"\n\nPackage: a\nStatus: install ok installed\nConffiles:\n /etc/cron.d/job "+md5hex("job")+"\n /etc/profile.d/mine.sh "+md5hex("other")+"\nDescription: x\n")
	// The test's links lead into its root; on a host they show plain paths.
	out := r.runScript(ownersScript, "-user 0 ", "", "$4 == 0 ", "1 ", `r=$(readlink "$p/exe" 2>/dev/null)`, `r=$(readlink "$p/exe" 2>/dev/null); r=${r#"$H"}`)
	want := "/etc/cron.d/job=a: /usr/bin/tool=a: /usr/lib/systemd/system/a.service=a:"
	if got := owned(out); got != want {
		t.Errorf("got  %s\nwant %s\n%s", got, want, out)
	}
	if !strings.Contains(out, "#MERGED lib\n") || !strings.HasSuffix(out, "#END\n") {
		t.Errorf("rest: %s", out)
	}
	// A process that shows the same path but runs another file, as in a container.
	r.remove("proc/10/exe")
	r.link(r.root+"/usr/bin/tool", "proc/10/exe")
	r.write("box/usr/bin/tool", "evil")
	r.link(filepath.Join(r.root, "box/usr/bin/tool"), "proc/12/exe")
	out = r.runScript(ownersScript, "-user 0 ", "", "$4 == 0 ", "1 ", `r=$(readlink "$p/exe" 2>/dev/null)`, `r=$(readlink "$p/exe" 2>/dev/null); r=${r#"$H"}; r=${r#/box}`)
	if got := owned(out); strings.Contains(got, "/usr/bin/tool") {
		t.Errorf("a program in a container passed for the host's: %s", got)
	}
}

// A program that shows a packaged path but cannot be looked at, as one in a
// mount namespace of its own, and a file that others may write to.
func TestOwnersScriptDoubt(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("usr/bin/tool", "tool")
	r.write("etc/cron.d/job", "job")
	if err := os.Chmod(filepath.Join(r.root, "etc/cron.d/job"), 0o666); err != nil {
		t.Fatal(err)
	}
	r.link(r.root+"/usr/bin/tool", "proc/10/exe")
	r.write("var/lib/dpkg/info/a.list", "/.\n")
	r.write("var/lib/dpkg/info/a.md5sums", md5hex("tool")+"  usr/bin/tool\n"+md5hex("job")+"  etc/cron.d/job\n")
	r.write("var/lib/dpkg/status", "Package: a\nStatus: install ok installed\n")
	plain := `r=$(readlink "$p/exe" 2>/dev/null); r=${r#"$H"}`
	if got := owned(r.runScript(ownersScript, "-user 0 ", "", "$4 == 0 ", "1 ", `r=$(readlink "$p/exe" 2>/dev/null)`, plain)); got != "/usr/bin/tool=a:" {
		t.Errorf("got %s", got)
	}
	if err := os.Chmod(filepath.Join(r.root, "usr/bin/tool"), 0o757); err != nil {
		t.Fatal(err)
	}
	if got := owned(r.runScript(ownersScript, "-user 0 ", "", "$4 == 0 ", "1 ", `r=$(readlink "$p/exe" 2>/dev/null)`, plain)); got != "" {
		t.Errorf("a program others may write to passed for the package's: %s", got)
	}
	if err := os.Chmod(filepath.Join(r.root, "usr/bin/tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.link(filepath.Join(r.root, "hidden/usr/bin/tool"), "proc/12/exe") // leads nowhere, so stat fails
	if got := owned(r.runScript(ownersScript, "-user 0 ", "", "$4 == 0 ", "1 ", `r=$(readlink "$p/exe" 2>/dev/null)`, plain+`; r=${r#/hidden}`)); got != "" {
		t.Errorf("a program nobody can look at passed for the package's: %s", got)
	}
}

func TestOwnersScriptOther(t *testing.T) {
	r := packageRoot{t, t.TempDir()}
	r.write("lib/apk/db/installed", "P:x\n")
	if out := r.runScript(ownersScript); !strings.Contains(out, "#SKIP times\n#END\n") {
		t.Errorf("apk: %s", out)
	}
}
