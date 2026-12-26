package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A stand-in for lsattr: the name of a file says how it is locked.
const fakeLsattr = `#!/bin/sh
shift
for f; do
  case $f in
    *nosup*) echo "lsattr: Operation not supported While reading flags on $f" >&2;;
    *imm*) echo "----i---------e------- $f";;
    *app*) echo "-----a--------e------- $f";;
    *both*) echo "----ia---- $f";;
    *) echo "--------------e-I-A---- $f";;
  esac
done
`

func TestImmutableScript(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "lsattr"), []byte(fakeLsattr), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"/etc/cron.d/imm", "/etc/cron.d/plain", "/etc/shadow", "/etc/nosup", "/etc/systemd/system/a.wants/both.service",
		"/root/.ssh/app keys", "/srv/www/.ssh/imm", "/tmp/a/b/imm $(id)", "/tmp/1/2/3/4/5/imm", "/usr/lib/x/security/imm.so", "/tmp/imm\nlocked\ti\troot:644\t1\t/etc/passwd"} {
		write(t, root+f, "x")
	}
	write(t, root+"/etc/passwd", "root:x:0:0::/root:/bin/sh\nwww:x:9:9::/srv/www:/bin/sh")
	if err := os.Symlink("usr/lib", root+"/lib"); err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(immutableScript, "\nH=\n", "\nH="+root+"\n", 1)
	// By its path: the busybox shell would take its own.
	script = strings.ReplaceAll(script, "lsattr", filepath.Join(bin, "lsattr"))
	runScript(t, script, root, nil, func(t *testing.T, out string) {
		var got []string
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Split(l, "\t"); len(f) == 5 {
				got = append(got, f[1]+" "+f[4])
			} else if l != "" {
				got = append(got, l)
			}
		}
		// The part after the new line in the last name is no line of lsattr.
		want := "i /etc/cron.d/imm|ia /etc/systemd/system/a.wants/both.service|i /usr/lib/x/security/imm.so|a /root/.ssh/app keys|i /srv/www/.ssh/imm|i /tmp/a/b/imm $(id)|i /tmp/imm|#END"
		for _, w := range strings.Split(want, "|") {
			if !strings.Contains("|"+strings.Join(got, "|")+"|", "|"+w+"|") {
				t.Errorf("missing %q in %q", w, got)
			}
		}
		if len(got) != 8 {
			t.Errorf("got %q", got)
		}
	})

	// A folder's name must not write a line about another file.
	for _, d := range []string{"/tmp/x\n----i--- ", "/home/bo/.ssh/x\n----i--- "} {
		write(t, root+d+"/etc/ld.so.preload", "x")
	}
	runScript(t, script, root, nil, func(t *testing.T, out string) {
		if strings.Contains(out, "\t/etc/ld.so.preload") {
			t.Errorf("forged: %q", out)
		}
	})

	// Nothing answered: the file system does not support it.
	if err := os.WriteFile(filepath.Join(bin, "lsattr"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runScript(t, script, root, nil, func(t *testing.T, out string) {
		if out != "#SKIP fs\n#END\n" {
			t.Errorf("got %q", out)
		}
	})

	if err := os.WriteFile(filepath.Join(bin, "lsattr"), []byte("#!/bin/sh\nshift\nfor f; do i=0; while [ $i -lt 300 ]; do i=$((i+1)); echo \"----i--- $f$i\"; done; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runScript(t, script, root, nil, func(t *testing.T, out string) {
		if strings.Count(out, "locked\t") != 200 || !strings.HasSuffix(out, "#CAP files\n#END\n") {
			t.Errorf("%d lines, end %q", strings.Count(out, "\n"), out[max(0, len(out)-40):])
		}
	})
}
