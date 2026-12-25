package scan

import (
	"context"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// loginScan saves a scan whose log has an old login and, when broken, a
// guessed password and what the intruder left: a key on the host.
func loginScan(t *testing.T, st *store.Store, at, in time.Time, key bool) {
	t.Helper()
	f := collect.Facts{Host: collect.Host{Hostname: "web", Kernel: "Linux", Root: true},
		Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: 25}},
		Logins: &collect.LoginLog{From: in.Add(-48 * time.Hour), Logins: []collect.Login{
			{User: "ann", Address: "192.0.2.1", Method: "publickey", Key: "SHA256:ann", Count: 2, First: in.Add(-47 * time.Hour), Last: in.Add(-40 * time.Hour)}}}}
	if !at.Before(in) {
		f.Logins.Logins = append(f.Logins.Logins, collect.Login{User: "root", Address: "203.0.113.5", Method: "password", Count: 1, First: in, Last: in})
		try := collect.GuessTry{Failures: 400, Names: 9, Own: 90, At: in, Stamp: "s"}
		f.Logins.Guessed = []collect.GuessedLogin{{User: "root", Address: "203.0.113.5", Method: "password", Times: 1, Days: 1, Least: 400, Worst: try, Latest: try}}
	}
	if key {
		f.Files = []collect.WatchedFile{{Path: "/etc/ld.so.preload", Lines: []string{"/usr/lib/x.so"}}}
	}
	if _, err := Process(context.Background(), st, Meta{Target: "web", StartedAt: at}, f, nil); err != nil {
		t.Fatal(err)
	}
}

func TestIncidentLoginsAndClosing(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	in := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	loginScan(t, st, in.Add(-time.Hour), in, false)
	loginScan(t, st, in.Add(time.Hour), in, true)
	inc := onlyIncident(t, st)

	hosts, err := IncidentLogins(ctx, st, inc)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("%v %+v", err, hosts)
	}
	h := hosts[0]
	if !h.After.Equal(in.Add(-time.Hour)) || len(h.Logins) != 1 || h.Logins[0].User != "root" || h.Logins[0].Why[0] != incident.LoginGuessed {
		t.Errorf("logins: %+v", h)
	}

	// The preload file is still there, so it is not over.
	if err := CloseIncident(ctx, st, inc, store.CaseResolved, "", "test", true); err == nil {
		t.Fatal("resolved while the preload file is there")
	}
	// Cleaned up. The log still has the login, which must not stand in the
	// way, nor come back as new.
	loginScan(t, st, in.Add(2*time.Hour), in, false)
	inc = onlyIncident(t, st)
	for _, e := range inc.Events {
		if e.Gone != (e.Kind != "L1") {
			t.Errorf("%s: gone is %v", e.Title, e.Gone)
		}
	}
	if err := CloseIncident(ctx, st, inc, store.CaseResolved, "", "test", true); err != nil {
		t.Fatal(err)
	}
	loginScan(t, st, in.Add(150*time.Minute), in, false)
	sigs, _, err := Signals(ctx, st)
	if err != nil || len(sigs) != 0 {
		t.Errorf("came back: %v %+v", err, sigs)
	}
}
