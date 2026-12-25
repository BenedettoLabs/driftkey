package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestExportNeverReplacesAFile(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "dk.db"), "90d")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	clean := collect.Facts{Host: collect.Host{Kernel: "Linux"}}
	bad := clean
	bad.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x"}}
	for _, host := range []string{"a", "b"} {
		for i, f := range []collect.Facts{clean, bad} {
			if _, err := scan.Process(ctx, st, scan.Meta{Target: host, StartedAt: time.Now().Add(time.Duration(i-2) * time.Hour)}, f, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil || len(incs) != 1 {
		t.Fatalf("%d incidents, %v", len(incs), err)
	}
	run := func(o incidentsOpts) error { return runIncidents(ctx, st, config.Default(), io.Discard, o) }
	path := filepath.Join(t.TempDir(), "case.zip")
	if err := run(incidentsOpts{export: incs[0].ID[:8], output: path}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Fatalf("%v %v", info, err)
	}
	os.WriteFile(path, []byte("mine"), 0o600)
	if err := run(incidentsOpts{export: incs[0].ID, output: path}); err == nil {
		t.Error("replaced a file")
	}
	if b, _ := os.ReadFile(path); string(b) != "mine" {
		t.Errorf("file changed: %q", b)
	}
	other := filepath.Join(t.TempDir(), "none.zip")
	if err := run(incidentsOpts{export: "nothing", output: other}); err == nil {
		t.Error("exported an unknown ID")
	}
	if _, err := os.Stat(other); err == nil {
		t.Error("left a file behind")
	}
	page := filepath.Join(t.TempDir(), "report.html")
	for _, o := range []incidentsOpts{{html: incs[0].ID[:8], output: page}, {htmlHost: "a", output: page + "2"}} {
		if err := run(o); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(o.output)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%v %v", info, err)
		}
		if b, _ := os.ReadFile(o.output); !strings.HasPrefix(string(b), "<!DOCTYPE html>") {
			t.Errorf("not a page: %.40s", b)
		}
		if err := run(o); err == nil {
			t.Error("replaced a file")
		}
	}
	if err := run(incidentsOpts{html: incs[0].ID, export: incs[0].ID}); err == nil {
		t.Error("--html with --export")
	}
	if err := run(incidentsOpts{full: true}); err == nil {
		t.Error("--full without --export")
	}
}
