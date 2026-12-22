package cli

import (
	"bytes"
	"context"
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

func TestExportHost(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "dk.db"), "90d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clean := collect.Facts{Host: collect.Host{Kernel: "Linux"}}
	bad := clean
	bad.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", Cmdline: "/tmp/.x"}}
	for i, f := range []collect.Facts{clean, bad} {
		if _, err := scan.Process(ctx, st, scan.Meta{Target: "web", StartedAt: time.Now().Add(time.Duration(i-2) * time.Hour)}, f, nil); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{}
	var out bytes.Buffer
	path := filepath.Join(dir, "web.zip")
	o := incidentsOpts{host: "web", output: path}
	if err := runIncidents(ctx, st, cfg, &out, o); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Fatalf("%v %v", info, err)
	}
	if err := runIncidents(ctx, st, cfg, &out, o); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("replaced a file: %v", err)
	}
	for _, bad := range []incidentsOpts{{host: "web", export: "abcd"}, {host: "web", json: true}, {host: "nobody", output: filepath.Join(dir, "no.zip")}} {
		if err := runIncidents(ctx, st, cfg, &out, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "no.zip")); err == nil {
		t.Error("a file was left for an unknown host")
	}
}
