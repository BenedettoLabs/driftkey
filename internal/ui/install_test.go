package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/baseline"
	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestInstallDecision(t *testing.T) {
	ctx := context.Background()
	s, h, st := storeServer(t)
	base := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux"}, Processes: []collect.Process{{PID: 1, Exe: "/usr/sbin/sshd"}},
		Units: []collect.Unit{{Name: "ssh.service", Path: "/lib/systemd/system/ssh.service"}}}
	run := func(f collect.Facts, ago time.Duration) {
		t.Helper()
		if _, err := scan.Process(ctx, st, scan.Meta{Target: "web", StartedAt: time.Now().Add(-ago)}, f, nil); err != nil {
			t.Fatal(err)
		}
	}
	run(base, 3*time.Hour)
	if _, err := scan.AcceptLatest(ctx, st, "web"); err != nil {
		t.Fatal(err)
	}
	f := base
	f.Owners = &collect.Owners{Now: time.Now()}
	f.Processes = append(f.Processes[:1:1], collect.Process{PID: 5, Exe: "/opt/other"})
	for i := range 3 {
		n := fmt.Sprintf("app%d.service", i)
		f.Units = append(f.Units[:len(f.Units):len(f.Units)], collect.Unit{Name: n, Path: "/lib/systemd/system/" + n, ExecStart: "/usr/bin/app", Commands: []string{"ExecStart=/usr/bin/app"}})
		f.Owners.Files = append(f.Owners.Files, collect.OwnedFile{Path: "/lib/systemd/system/" + n, Package: "app", Installed: time.Now().Add(-time.Hour)})
	}
	run(f, time.Minute)
	alerts := func() (all []alert) {
		var body struct{ Alerts []alert }
		if err := json.Unmarshal(do(t, h, "GET", "/api/alerts", s.Token(), testAddr, "").Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Alerts
	}
	var groups []string
	install, other := "", ""
	for _, a := range alerts() {
		if g := a.Evidence[baseline.EvidenceGroup]; g != "" {
			install, groups = g, append(groups, a.Group)
		} else {
			other = a.Group
		}
	}
	if len(groups) != 3 || other == "" {
		t.Fatalf("groups %v, other %q", groups, other)
	}
	post := func(target, install string, groups ...string) string {
		b, _ := json.Marshal(map[string]any{"target": target, "install": install, "groups": groups})
		return strings.TrimSpace(do(t, h, "POST", "/api/alerts/install", s.Token(), testAddr, string(b)).Body.String())
	}
	// Not what the person was shown, or not part of the installation.
	if got := post("web", install, other, "made-up"); got != `{"skipped":2,"updated":0}` {
		t.Errorf("others: %s", got)
	}
	if got := post("web", "install-1", groups...); got != `{"skipped":3,"updated":0}` {
		t.Errorf("another installation: %s", got)
	}
	if got := post("nope", install, groups...); !strings.Contains(got, "no such host") {
		t.Errorf("another host: %s", got)
	}
	if got := post("web", install, groups[0], groups[1]); got != `{"skipped":0,"updated":2}` || len(alerts()) != 2 {
		t.Errorf("two of them: %s, %d left", got, len(alerts()))
	}
	// Once a later scan has nothing new to say, the rest waits on Baseline.
	st2 := f
	run(st2, 0)
	var review struct {
		Installs []hostInstall
		Items    int
	}
	json.Unmarshal(do(t, h, "GET", "/api/review", s.Token(), testAddr, "").Body.Bytes(), &review)
	if len(review.Installs) != 0 {
		t.Errorf("one change alone is a group: %+v", review)
	}
}
