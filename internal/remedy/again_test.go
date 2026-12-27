package remedy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// An attacker can put a file back at the same path. Moving it away again keeps
// the first one.
func TestMovedAgain(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "evidence")
	if err := os.Mkdir(keep, 0o700); err != nil {
		t.Fatal(err)
	}
	const p = "/etc/x.sh"
	// The same command, in a folder of this test and without root.
	cmd := strings.NewReplacer("sudo ", "", saveDir, keep, "mv -T", "mv", p, filepath.Join(dir, "x.sh")).Replace(moveTo(p))
	for _, text := range []string{"first", "second"} {
		if err := os.WriteFile(filepath.Join(dir, "x.sh"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	files, _ := filepath.Glob(filepath.Join(keep, "removed-*"))
	var got []string
	for _, f := range files {
		b, _ := os.ReadFile(f)
		got = append(got, string(b))
	}
	if strings.Join(got, ",") != "second,first" {
		t.Errorf("kept %q in %v", got, files)
	}
}
