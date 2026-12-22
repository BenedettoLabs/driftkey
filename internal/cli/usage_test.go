package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestBadInputFails(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"baseline", "bogus"},
		{"alerts", "bogus"},
		{"ask", "--query", `{"kind":"listener"} extra`},
		{"ask", "--query", `{"kind":"listener"}{}`},
	} {
		root := newRootCmd()
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{"--config", cfg, "--store", filepath.Join(dir, "dk.db")}, args...))
		if err := root.Execute(); err == nil {
			t.Errorf("%q succeeded", args)
		}
	}
}

func TestBaselineAcceptLeavesHeldItems(t *testing.T) {
	st, _ := triageStore(t)
	held := func() int {
		n := 0
		for _, status := range statusOf(t, st) {
			if status == store.StatusSuspicious {
				n++
			}
		}
		return n
	}
	before := held()
	if before == 0 {
		t.Fatal("nothing is held as suspicious")
	}
	var out bytes.Buffer
	if err := acceptBaseline(context.Background(), st, "web", &out); err != nil {
		t.Fatal(err)
	}
	if held() != before {
		t.Errorf("%d held before, %d after", before, held())
	}
	for _, want := range []string{"Left ", "driftkey triage web"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	for k, status := range statusOf(t, st) {
		if status == store.StatusPending {
			t.Errorf("%s was not accepted", k)
		}
	}
}

func TestBrowserGetsNoToken(t *testing.T) {
	const link = "http://127.0.0.1:8765/#token=s3cr3t-token"
	var opened string
	remove, err := openRedirect(link, func(path string) error { opened = path; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		cmd, err := browserCommand(goos, opened)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Args, " "), "s3cr3t") {
			t.Errorf("%s: the token is in the arguments: %q", goos, cmd.Args)
		}
	}
	for path, mode := range map[string]os.FileMode{opened: 0o600, filepath.Dir(opened): 0o700} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("%s is %v, want %v", path, fi.Mode().Perm(), mode)
		}
	}
	if data, _ := os.ReadFile(opened); !strings.Contains(string(data), "url="+link) {
		t.Errorf("the page does not lead to the dashboard: %s", data)
	}
	remove()
	if _, err := os.Stat(filepath.Dir(opened)); !os.IsNotExist(err) {
		t.Error("the file was not removed")
	}
}
