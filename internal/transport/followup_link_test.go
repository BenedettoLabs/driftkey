//go:build !windows

package transport

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A folder on the path that is a link must not lead a check to a file the
// request did not name, such as a secret one.
func TestFileChecksDoNotFollowLinks(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"secret", "plain"} {
		if err := os.MkdirAll(filepath.Join(d, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"secret/environ": "DB_PASS=hunter2", "plain/notes": "hello there", "plain/.env": "DB_PASS=hunter2"} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{"linked": "secret", "filelink": "secret/environ"} {
		if err := os.Symlink(filepath.Join(d, to), filepath.Join(d, link)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(check, name string) string {
		t.Helper()
		c, err := FollowUp(check, filepath.Join(d, name))
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(c.argv[0], c.argv[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v %s", check, name, err, out)
		}
		return string(out)
	}
	// "hunter2" begins 44 42 5f 50 in the first bytes of file_info.
	for _, name := range []string{"linked/environ", "filelink"} {
		if out := run("file_head", name); strings.Contains(out, "hunter2") {
			t.Errorf("file_head %s read it:\n%s", name, out)
		}
		if out := run("file_info", name); strings.Contains(out, "44 42 5f 50") || strings.Contains(out, "sha256=") {
			t.Errorf("file_info %s read it:\n%s", name, out)
		}
	}
	if out := run("file_head", "linked/environ"); !strings.Contains(out, filepath.Join(d, "secret/environ")) {
		t.Errorf("the real path is not named:\n%s", out)
	}
	if out := run("file_info", "plain/.env"); strings.Contains(out, "44 42 5f 50") {
		t.Errorf("file_info showed bytes of a secret file:\n%s", out)
	}
	if out := run("file_head", "plain/notes"); !strings.Contains(out, "hello there") {
		t.Errorf("a plain file was not read:\n%s", out)
	}
	if out := run("file_info", "plain/notes"); !strings.Contains(out, "68 65 6c 6c") || !strings.Contains(out, "sha256=") && hasSha256sum() {
		t.Errorf("a plain file was not described:\n%s", out)
	}
}

func hasSha256sum() bool {
	_, err := exec.LookPath("sha256sum")
	return err == nil
}
