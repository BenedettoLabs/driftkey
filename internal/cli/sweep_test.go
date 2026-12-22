package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestSweepCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	db := filepath.Join(dir, "dk.db")
	st, err := store.Open(context.Background(), db, "")
	if err != nil {
		t.Fatal(err)
	}
	f := collect.Facts{Users: []collect.User{{Name: "backdoor", UID: 1001, Shell: "/bin/sh"}}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web-1"}, f, nil); err != nil {
		t.Fatal(err)
	}
	st.Close()

	run := func(stdin string, args ...string) (string, int, error) {
		cmd := newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader(stdin))
		cmd.SetArgs(append([]string{"sweep", "--store", db}, args...))
		err := cmd.Execute()
		var code exitCode
		if errors.As(err, &code) {
			return out.String(), int(code), nil
		}
		return out.String(), 0, err
	}
	out, code, err := run("", "backdoor", "nobody-here", "evil.com")
	if err != nil || code != 0 || !strings.Contains(out, "web-1") || !strings.Contains(out, "not seen in stored scans") || !strings.Contains(out, "Not searched: evil.com") {
		t.Errorf("sweep: %d %v\n%s", code, err, out)
	}
	if _, code, err = run("", "backdoor", "--fail-on-match"); code != 3 || err != nil {
		t.Errorf("fail on match: %d %v", code, err)
	}
	if _, code, err = run("", "nobody-here", "--fail-on-match"); code != 0 || err != nil {
		t.Errorf("fail on match, no match: %d %v", code, err)
	}
	file := filepath.Join(dir, "iocs")
	if err := os.WriteFile(file, []byte("nobody,backdoor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--file", file, "--csv"}, {"--file", "-", "--csv"}} {
		out, _, err = run("backdoor\n", args...)
		if err != nil || !strings.Contains(out, "backdoor,name,seen,web-1,user,") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	if out, _, err = run("", "backdoor", "--json"); err != nil || !strings.Contains(out, `"hosts_searched":["web-1"]`) {
		t.Errorf("json: %v %s", err, out)
	}
	if _, _, err = run("", "evil.com"); err == nil || !strings.Contains(err.Error(), "domain") {
		t.Errorf("nothing usable: %v", err)
	}
}
