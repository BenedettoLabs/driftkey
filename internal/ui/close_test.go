package ui

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func closeScan(t *testing.T, st *store.Store, host string, at time.Time, keys ...string) {
	t.Helper()
	f := collect.Facts{Host: collect.Host{Hostname: host, Kernel: "Linux", Root: true},
		Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: 25}}}
	for _, k := range keys {
		f.Keys = append(f.Keys, collect.AuthKey{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: k})
	}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: host, StartedAt: at}, f, nil); err != nil {
		t.Error(err)
	}
}

func openIncidents(t *testing.T, st *store.Store) []string {
	t.Helper()
	incs, _, err := scan.Incidents(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, i := range incs {
		ids = append(ids, i.ID)
	}
	return ids
}

func TestCloseNoteTooLongChangesNothing(t *testing.T) {
	s, h, st := storeServer(t)
	at := time.Now().Add(-time.Hour)
	for _, n := range []string{"a", "b"} {
		closeScan(t, st, n, at)
		closeScan(t, st, n, at.Add(time.Minute), "SHA256:attacker")
	}
	id := openIncidents(t, st)[0]
	for _, c := range []struct {
		n, code, open int
	}{{2001, http.StatusBadRequest, 1}, {2000, http.StatusOK, 0}} {
		rec := do(t, h, "POST", "/api/incidents/"+id+"/close", s.Token(), testAddr, `{"status":"false_alarm","note":"`+strings.Repeat("あ", c.n)+`"}`)
		if rec.Code != c.code || len(openIncidents(t, st)) != c.open {
			t.Fatalf("%d characters: %d %s, %d open", c.n, rec.Code, rec.Body, len(openIncidents(t, st)))
		}
	}
}

// A scan of another host running while an incident is resolved.
func TestCloseDuringScan(t *testing.T) {
	for i := 0; i < 8; i++ {
		s, h, st := storeServer(t)
		at := time.Now().Add(-time.Hour)
		var keys []string
		for j := 0; j < 30; j++ {
			keys = append(keys, fmt.Sprint("SHA256:k", j))
		}
		for _, n := range []string{"a", "b"} {
			closeScan(t, st, n, at)
			closeScan(t, st, n, at.Add(time.Minute), keys...)
			closeScan(t, st, n, at.Add(2*time.Minute))
		}
		closeScan(t, st, "c", at)
		id := openIncidents(t, st)[0]
		var wg sync.WaitGroup
		wg.Add(1)
		stop := make(chan struct{})
		go func() {
			defer wg.Done()
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
					closeScan(t, st, "c", at.Add(time.Duration(10+j)*time.Second))
				}
			}
		}()
		time.Sleep(time.Duration(i) * 3 * time.Millisecond)
		rec := do(t, h, "POST", "/api/incidents/"+id+"/close", s.Token(), testAddr, `{"status":"resolved","note":""}`)
		close(stop)
		wg.Wait()
		if open := openIncidents(t, st); rec.Code != http.StatusOK || len(open) != 0 {
			t.Fatalf("try %d: %d %s, open %v", i, rec.Code, rec.Body, open)
		}
	}
}
