package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func importStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "d.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// collectedFile is a small file from host, made at that time.
func collectedFile(at time.Time, host, passwd string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "driftkey-collect 1\nscripts other\ntime %d\npid 9\n", at.Unix())
	for _, s := range [][2]string{{"uname", "Linux " + host + "\n"}, {"user-id", "0\n"}, {"passwd", passwd}} {
		fmt.Fprintf(&b, "step %s 0 %d 0\n%s\n\n", s[0], len(s[1]), s[1])
	}
	fmt.Fprintf(&b, "end 3 %d\n", at.Add(5*time.Second).Unix())
	return b.String()
}

const twoUsers = "root:x:0:0:root:/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n"

func TestImport(t *testing.T) {
	ctx, st := context.Background(), importStore(t)
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	in := func(at time.Time, host, passwd, name string) (*Result, error) {
		res, _, err := Import(ctx, strings.NewReader(collectedFile(at, host, passwd)), ImportOptions{Store: st, Name: name, Now: now})
		return res, err
	}
	first := now.Add(-48 * time.Hour)
	// One that was stopped can be tried again.
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, _, err := Import(stopped, strings.NewReader(collectedFile(first, "web01", twoUsers)), ImportOptions{Now: now}); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
	res, err := in(first, "web01", twoUsers, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Target != "file:web01" || res.DurationMS != 5000 || !res.StartedAt.Equal(first) || len(res.Errors) == 0 {
		t.Errorf("target %q, took %d, at %s, %d errors", res.Target, res.DurationMS, res.StartedAt, len(res.Errors))
	}
	h, err := st.HostByTarget(ctx, "file:web01")
	if err != nil || !h.LastScanAt.Equal(first) {
		t.Errorf("host = %+v, %v", h, err)
	}

	// The same file, an older one and impossible times.
	for _, at := range []time.Time{first, first.Add(-time.Hour), now.Add(time.Hour), time.Unix(0, 0), time.Unix(1<<39, 0)} {
		if _, err := in(at, "web01", twoUsers, ""); err == nil {
			t.Errorf("accepted a file from %s", at)
		}
	}
	// A newer one is compared with the first.
	res, err = in(now, "web01", twoUsers+"eve:x:0:0::/:/bin/sh\n", "web01")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		found = found || strings.Contains(f.Title+f.Key, "eve")
	}
	if !found {
		t.Errorf("the new root account was not reported: %+v", res.Findings)
	}

	for host, name := range map[string]string{"localhost": "", "..": "", "a/b": "", "": "", "web": "a:b", "web1": "../x", "web2": "-x"} {
		if res, err := in(now, host, twoUsers, name); err == nil {
			t.Errorf("host %q with name %q became %q", host, name, res.Target)
		}
	}
	if res, err := in(now, "localhost", twoUsers, "file:db"); err != nil || res.Target != "file:db" {
		t.Errorf("given name: %v", err)
	}
}

// A hacked host picks the host name in its file. It must not get into the
// baseline of another host without the person saying so.
func TestImportNameOfAnotherHost(t *testing.T) {
	ctx, st := context.Background(), importStore(t)
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	in := func(at time.Time, host, name string) ([]string, error) {
		_, notes, err := Import(ctx, strings.NewReader(collectedFile(at, host, twoUsers)), ImportOptions{Store: st, Name: name, Now: now})
		return notes, err
	}
	if _, err := in(now.Add(-time.Hour), "db01", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := in(now.Add(-time.Minute), "db01", ""); !errors.Is(err, ErrNeedName) || !strings.Contains(err.Error(), "db01") {
		t.Errorf("err = %v", err)
	}
	if h, _ := st.HostByTarget(ctx, "file:db01"); !h.LastScanAt.Equal(now.Add(-time.Hour)) {
		t.Error("the file of another host was taken")
	}
	// Said by the person it is fine, with a note when the host names differ.
	if notes, err := in(now.Add(-time.Minute), "db01", "db01"); err != nil || strings.Contains(strings.Join(notes, " "), "host name") {
		t.Errorf("%v, %v", notes, err)
	}
	if notes, err := in(now, "web02", "db01"); err != nil || !strings.Contains(strings.Join(notes, " "), "web02") {
		t.Errorf("%v, %v", notes, err)
	}
}

func TestOpenReservedNames(t *testing.T) {
	ctx, st, cfg := context.Background(), importStore(t), config.Default()
	cfg.SSH.ConfigFiles = nil
	open := func(target string, files ...string) error {
		tr, _, err := Open(ctx, cfg, st, target, files, transport.SSHOptions{})
		if err == nil {
			tr.Close()
		}
		return err
	}
	if err := open("file:web01"); !errors.Is(err, ErrImported) || !strings.Contains(err.Error(), "user@file:web01") {
		t.Errorf("never imported: %v", err)
	}
	// An SSH host with the kept name is neither scanned nor passed over.
	alias := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(alias, []byte("Host this-computer\n  HostName 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := open(transport.LocalName, alias); err == nil || !strings.Contains(err.Error(), "one of your SSH hosts has it too") {
		t.Errorf("alias: %v", err)
	}
	// A failed scan of an imported host leaves no trace.
	if id := RecordFailure(ctx, st, "file:web01", time.Now(), ErrImported); id != 0 {
		t.Error("recorded a failure")
	}
	if hosts, _ := st.Hosts(ctx); len(hosts) != 0 {
		t.Errorf("hosts = %+v", hosts)
	}
}

func TestInvestigationOnImportedHost(t *testing.T) {
	ctx, st := context.Background(), importStore(t)
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	in := strings.NewReader(collectedFile(at, "web01", twoUsers))
	if _, _, err := Import(ctx, in, ImportOptions{Store: st, Now: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewInvestigation(ctx, st, "", "file:web01"); !errors.Is(err, ErrImported) {
		t.Errorf("err = %v", err)
	}
	// In a case that spans hosts, only the others can be looked at.
	inc := incident.Incident{Hosts: []string{"file:web01", "db"}}
	inv := &Investigation{Incident: inc, Allowed: allowedArgs(inc, nil)}
	got, why := inv.acceptWhy([]agent.CheckProposal{{Check: "ssh_log", Host: "file:web01"}, {Check: "ssh_log", Host: "db"}})
	if len(got) != 1 || got[0].Host != "db" {
		t.Errorf("accepted %+v, refused %+v", got, why)
	}
}
