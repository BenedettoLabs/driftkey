package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestHuntCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	db := filepath.Join(dir, "dk.db")
	st, err := store.Open(context.Background(), db, "")
	if err != nil {
		t.Fatal(err)
	}
	f := collect.Facts{Users: []collect.User{{Name: "backdoor", UID: 1001, Shell: "/bin/sh"}}, Processes: []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x"}}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web-1", StartedAt: time.Now()}, f, nil); err != nil {
		t.Fatal(err)
	}
	st.Close()
	file := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(file, []byte("The attacker runs /tmp/.x and talks to 198.51.100[.]9.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{"hunt", "--store", db}, args...))
		err := cmd.Execute()
		return out.String(), err
	}
	out, err := run("--file", file)
	if err != nil || !strings.Contains(out, "1 of 2 indicators seen on 1 host") || !strings.Contains(out, "198.51.100.9 (address): not seen in stored scans") || !strings.Contains(out, "Not checked on web-1") {
		t.Errorf("hunt: %v\n%s", err, out)
	}
	var code exitCode
	if _, err = run("--file", file, "--fail-on-match"); !errors.As(err, &code) || code != 3 {
		t.Errorf("fail on match: %v", err)
	}
	if out, err = run("--file", file, "--json"); err != nil || !strings.Contains(out, `"not_checked"`) {
		t.Errorf("json: %v %s", err, out)
	}
	if _, err = run(); err == nil {
		t.Error("no file was accepted")
	}
}
