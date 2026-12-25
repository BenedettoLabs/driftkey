package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestInstallIsKeptTogether(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	start := time.Now().Add(-24 * time.Hour)
	scanAt := func(f collect.Facts, at time.Time) *Result {
		t.Helper()
		res, err := Process(ctx, st, Meta{Target: "web", StartedAt: at}, f, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	scanAt(cleanFacts(), start)
	if _, err := AcceptLatest(ctx, st, "web"); err != nil {
		t.Fatal(err)
	}

	f := cleanFacts()
	now := time.Now().Add(-9 * 365 * 24 * time.Hour) // a host whose clock is wrong
	for _, n := range []string{"docker.service", "docker.socket", "planted.service"} {
		f.Units = append(f.Units, collect.Unit{Name: n, Path: "/lib/systemd/system/" + n, ExecStart: "/usr/bin/dockerd", Commands: []string{"ExecStart=/usr/bin/dockerd"}})
	}
	f.Processes = append(f.Processes, collect.Process{PID: 50, Exe: "/usr/bin/dockerd", Comm: "dockerd"}, collect.Process{PID: 51, Exe: "/opt/x", Comm: "x"})
	f.Keys = append(f.Keys, collect.AuthKey{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: "SHA256:bbb"})
	f.Owners = &collect.Owners{Now: now, Merged: []string{"lib"}}
	for _, p := range []string{"/usr/lib/systemd/system/docker.service", "/usr/lib/systemd/system/docker.socket", "/usr/bin/dockerd"} {
		f.Owners.Files = append(f.Owners.Files, collect.OwnedFile{Path: p, Package: "docker-ce", Installed: now.Add(-time.Hour)})
	}
	res := scanAt(f, start.Add(23*time.Hour))
	var in, out []string
	for _, fd := range res.Findings {
		if fd.Evidence[baseline.EvidenceGroup] != "" {
			in = append(in, fd.Key)
		} else {
			out = append(out, fd.Key)
		}
	}
	if len(in) != 3 || len(out) != 3 || strings.Contains(strings.Join(in, " "), "planted") {
		t.Fatalf("with the package: %v\non their own: %v", in, out)
	}

	// The items keep it, also after another scan that finds nothing new.
	h, err := st.HostByTarget(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		items, err := st.ReviewItems(ctx, h.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if i := baseline.ParseInstall(it.Install); i != nil {
				n++
				if i.Package != "docker-ce" || it.Status != store.StatusPending {
					t.Errorf("%s: %+v, %s", it.Key, i, it.Status)
				}
			}
		}
		return n
	}
	if n := count(); n != 3 {
		t.Errorf("%d items came with a package, want 3", n)
	}
	scanAt(f, start.Add(23*time.Hour+30*time.Minute))
	if n := count(); n != 3 {
		t.Errorf("after another scan %d items came with a package, want 3", n)
	}

	// So is one whose file is no longer the package's, though the unit reads
	// the same here.
	keep := f.Owners
	f.Owners = &collect.Owners{Now: now, Merged: keep.Merged, Files: keep.Files[:2]}
	scanAt(f, start.Add(23*time.Hour+35*time.Minute))
	if n := count(); n != 2 {
		t.Errorf("after its program was replaced %d items came with a package, want 2", n)
	}
	f.Owners = keep

	// A unit that someone edits later is on its own again.
	f.Units[1].ExecStart, f.Units[1].Commands = "/opt/x", []string{"ExecStart=/opt/x"}
	f.Owners.Files = f.Owners.Files[1:]
	res = scanAt(f, start.Add(23*time.Hour+40*time.Minute))
	for _, fd := range res.Findings {
		if fd.CheckID == baseline.CheckUnit && fd.Evidence[baseline.EvidenceGroup] != "" {
			t.Errorf("an edited unit still counts as the package's: %+v", fd)
		}
	}
	if n := count(); n != 1 {
		t.Errorf("after an edit %d items came with a package, want 1", n)
	}
}
