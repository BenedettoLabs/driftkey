package transport

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A default ACL on the folder gives other accounts the files made there, and
// umask does not stop it. The script must not write its output then.
func TestCollectScriptSave(t *testing.T) {
	script := CollectScript("v1")
	start, end := strings.Index(script, "\nsave() {"), strings.Index(script, "\n# The names end in random")
	if start < 0 || end < start {
		t.Fatal("the save function is not where the test expects it")
	}
	from := filepath.Join(t.TempDir(), "from")
	if err := os.WriteFile(from, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	save := func(dir string) (string, error) {
		cmd := exec.Command("sh")
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader("umask 077\nfail() { echo \"$1\"; exit 1; }\n" + script[start:end] + "\nsave out \"" + from + "\"\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	dir := t.TempDir()
	if out, err := save(dir); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if fi, err := os.Stat(dir + "/out"); err != nil || fi.Mode() != 0o600 || fi.Size() != 6 {
		t.Errorf("file: %v, %v", fi, err)
	}
	if out, err := save(dir); err == nil || !strings.Contains(out, "cannot write in this folder") {
		t.Errorf("wrote over a file: %v, %s", err, out)
	}

	dir = t.TempDir()
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range [][3]uint32{{1, 7, 1<<32 - 1}, {2, 7, 65534}, {4, 0, 1<<32 - 1}, {16, 7, 1<<32 - 1}, {32, 0, 1<<32 - 1}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(e[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(e[1]))
		acl = binary.LittleEndian.AppendUint32(acl, e[2])
	}
	if err := syscall.Setxattr(dir, "system.posix_acl_default", acl, 0); err != nil {
		t.Skip("no ACLs here:", err)
	}
	if out, err := save(dir); err == nil || !strings.Contains(out, "others could read") {
		t.Errorf("wrote where others can read: %v, %s", err, out)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}
