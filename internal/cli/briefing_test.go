package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestBriefingCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	db := filepath.Join(dir, "dk.db")
	st, err := store.Open(context.Background(), db, "")
	if err != nil {
		t.Fatal(err)
	}
	f := collect.Facts{Processes: []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x"}}}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web-1", StartedAt: time.Now()}, f, nil); err != nil {
		t.Fatal(err)
	}
	st.Close()
	run := func(args ...string) (string, error) {
		cmd := newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{"briefing", "--store", db}, args...))
		err := cmd.Execute()
		return out.String(), err
	}
	out, err := run("--mark-read")
	if err != nil || !strings.Contains(out, "/tmp/.x") || !strings.Contains(out, "On web-1") || !strings.Contains(out, "Not checked on web-1") {
		t.Errorf("first: %v\n%s", err, out)
	}
	if out, err = run(); err != nil || !strings.Contains(out, "your last briefing") || strings.Contains(out, "\n1. ") {
		t.Errorf("second: %v\n%s", err, out)
	}
	if out, err = run("--since", "2d", "--json"); err != nil || !strings.Contains(out, `"id":"B1"`) {
		t.Errorf("json: %v\n%s", err, out)
	}
	for _, bad := range []string{"soon", "0"} {
		if _, err := run("--since", bad); err == nil {
			t.Errorf("--since %s was accepted", bad)
		}
	}
}
