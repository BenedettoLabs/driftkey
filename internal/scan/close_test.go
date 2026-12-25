package scan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func keyScan(t *testing.T, st *store.Store, host string, at time.Time, keys ...string) {
	t.Helper()
	f := collect.Facts{Host: collect.Host{Hostname: host, Kernel: "Linux", Root: true},
		Sockets: []collect.Socket{{Proto: "tcp", State: "LISTEN", LocalAddr: "127.0.0.1", LocalPort: 25}}}
	for _, k := range keys {
		f.Keys = append(f.Keys, collect.AuthKey{User: "root", File: "/root/.ssh/authorized_keys", Type: "ssh-ed25519", Fingerprint: k})
	}
	if _, err := Process(context.Background(), st, Meta{Target: host, StartedAt: at}, f, nil); err != nil {
		t.Fatal(err)
	}
}

// keyIncident plants the same keys on hosts a and b after a clean scan.
func keyIncident(t *testing.T, st *store.Store, cleaned bool, keys ...string) incident.Incident {
	t.Helper()
	at := time.Now().Add(-time.Hour)
	for _, host := range []string{"a", "b"} {
		keyScan(t, st, host, at)
		keyScan(t, st, host, at.Add(time.Minute), keys...)
		if cleaned {
			keyScan(t, st, host, at.Add(2*time.Minute))
		}
	}
	return onlyIncident(t, st)
}

func onlyIncident(t *testing.T, st *store.Store) incident.Incident {
	t.Helper()
	incs, _, err := Incidents(context.Background(), st)
	if err != nil || len(incs) != 1 {
		t.Fatalf("want one incident, got %d (%v)", len(incs), err)
	}
	return incs[0]
}

// dump is every row of every table, to show that nothing changed.
func dump(t *testing.T, db *sql.DB) string {
	t.Helper()
	var out []string
	for _, table := range []string{"baseline_items", "findings", "incident_signals", "response_done", "incident_cases", "incident_stories", "investigations"} {
		rows, err := db.Query(`SELECT * FROM ` + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			v := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range v {
				p[i] = &v[i]
			}
			if err := rows.Scan(p...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(table, v))
		}
		rows.Close()
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestCloseIsAllOrNothing(t *testing.T) {
	writes := map[string]string{
		"accept item":  "UPDATE ON baseline_items",
		"update alert": "UPDATE ON findings",
		"drop item":    "DELETE ON baseline_items",
		"signals":      "DELETE ON incident_signals",
		"ticks":        "DELETE ON response_done",
		"open note":    "DELETE ON incident_cases WHEN OLD.status='open'",
		"story":        "DELETE ON incident_stories",
		"checks":       "DELETE ON investigations",
		"record":       "INSERT ON incident_cases",
		"old records":  "DELETE ON incident_cases WHEN OLD.status<>'open'",
	}
	onlyFor := map[string]string{"accept item": store.CaseFalseAlarm, "update alert": store.CaseFalseAlarm, "drop item": store.CaseResolved}
	for name, when := range writes {
		for _, status := range []string{store.CaseFalseAlarm, store.CaseResolved} {
			if s := onlyFor[name]; s != "" && s != status {
				continue
			}
			t.Run(name+"/"+status, func(t *testing.T) {
				ctx := context.Background()
				st := openStore(t)
				inc := keyIncident(t, st, status == store.CaseResolved, "SHA256:one", "SHA256:two")
				db, err := sql.Open("sqlite", st.Path())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				exec := func(q string, args ...any) {
					t.Helper()
					if _, err := db.Exec(q, args...); err != nil {
						t.Fatal(err)
					}
				}
				if status == store.CaseFalseAlarm {
					// An alert about one of the items, so closing updates it.
					e := inc.Events[0]
					exec(`INSERT INTO findings(scan_id, check_id, technique, severity, title, detail, evidence_json, key, baseline_status, item_kind, item_key)
						SELECT MAX(s.id), 'S3', '', 'high', 'alert', '', '{}', 'k', 'new', ?, ? FROM scans s JOIN hosts h ON h.id=s.host_id WHERE h.target=?`,
						e.ItemKind, e.ItemKey, e.Target)
					inc = onlyIncident(t, st)
				}
				if err := remember(ctx, st); err != nil {
					t.Fatal(err)
				}
				for _, e := range inc.Members() {
					if err := st.SetStepDone(ctx, StepID(e), true); err != nil {
						t.Fatal(err)
					}
				}
				if err := st.SetCaseNote(ctx, inc.ID, "looking"); err != nil {
					t.Fatal(err)
				}
				if err := st.SaveIncidentStory(ctx, inc.ID, []byte(`{}`)); err != nil {
					t.Fatal(err)
				}
				if err := st.SaveInvestigation(ctx, "inv", IncidentScope(inc.ID), []byte(`{}`)); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 200; i++ {
					exec(`INSERT INTO incident_cases(incident_id, status, note, data_json, updated_at, by_who) VALUES (?,'resolved','','{}',0,'')`, fmt.Sprint("old", i))
				}
				event, cond, _ := strings.Cut(when, " WHEN ")
				if cond != "" {
					cond = " WHEN " + cond
				}
				exec(`CREATE TRIGGER boom BEFORE ` + event + cond + ` BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
				before := dump(t, db)
				err = CloseIncident(ctx, st, inc, status, "done", "test", false)
				if err == nil || !strings.Contains(err.Error(), "injected failure") {
					t.Fatalf("the write did not happen or its failure was lost: %v", err)
				}
				if after := dump(t, db); after != before {
					t.Errorf("a failed close changed the database:\nbefore:\n%s\nafter:\n%s", before, after)
				}
				exec(`DROP TRIGGER boom`)
				if err := CloseIncident(ctx, st, inc, status, "done", "test", false); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestCloseNoteLimit(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	inc := keyIncident(t, st, false, "SHA256:one")
	if err := CloseIncident(ctx, st, inc, store.CaseFalseAlarm, strings.Repeat("あ", 2001), "test", false); err == nil {
		t.Fatal("2001 characters were accepted")
	}
	if got := onlyIncident(t, st); got.ID != inc.ID || len(got.Events) != len(inc.Events) {
		t.Fatal("a refused close changed the incident")
	}
	if err := CloseIncident(ctx, st, inc, store.CaseFalseAlarm, strings.Repeat("あ", 2000), "test", false); err != nil {
		t.Fatal(err)
	}
}

func manyKeys() []string {
	var keys []string
	for i := 0; i < incident.MaxEvents+50; i++ {
		keys = append(keys, fmt.Sprintf("SHA256:k%03d", i))
	}
	return keys
}

func TestCloseCoversEventsPastTheDisplayLimit(t *testing.T) {
	ctx := context.Background()
	keys := manyKeys()

	t.Run("false alarm", func(t *testing.T) {
		st := openStore(t)
		inc := keyIncident(t, st, false, keys...)
		if inc.Omitted == 0 {
			t.Fatal("the incident is not over the limit")
		}
		if err := CloseIncident(ctx, st, inc, store.CaseFalseAlarm, "", "test", false); err != nil {
			t.Fatal(err)
		}
		hosts, _ := st.Hosts(ctx)
		for _, h := range hosts {
			if h.NeedsReview != 0 || h.Accepted < len(keys) {
				t.Errorf("%s: %d waiting, %d accepted", h.Target, h.NeedsReview, h.Accepted)
			}
		}
		if incs, _, _ := Incidents(ctx, st); len(incs) != 0 {
			t.Errorf("%d incidents still open", len(incs))
		}
	})

	t.Run("resolved", func(t *testing.T) {
		st := openStore(t)
		inc := keyIncident(t, st, false, keys...)
		shown := map[string]bool{}
		for _, e := range inc.Events {
			if e.Target == "a" {
				shown[e.Evidence["fingerprint"]] = true
			}
		}
		var left []string
		for _, k := range keys {
			if !shown[k] {
				left = append(left, k)
			}
		}
		// Only what the page showed for a is removed.
		keyScan(t, st, "a", time.Now(), left...)
		keyScan(t, st, "b", time.Now(), left...)
		err := CloseIncident(ctx, st, onlyIncident(t, st), store.CaseResolved, "", "test", false)
		if !errors.Is(err, ErrStillThere) {
			t.Fatalf("resolved with hidden keys still there: %v", err)
		}
		keyScan(t, st, "a", time.Now())
		keyScan(t, st, "b", time.Now())
		if err := CloseIncident(ctx, st, onlyIncident(t, st), store.CaseResolved, "", "test", false); err != nil {
			t.Fatal(err)
		}
		hosts, _ := st.Hosts(ctx)
		for _, h := range hosts {
			if h.NeedsReview != 0 {
				t.Errorf("%s: %d items left waiting", h.Target, h.NeedsReview)
			}
		}
	})
}

// A scan in another process, such as the command line beside the
// dashboard, must not write a closed incident back.
func TestCloseWhileAnotherProcessRemembers(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 12; i++ {
		path := filepath.Join(t.TempDir(), "dk.db")
		var st [2]*store.Store
		for j := range st {
			s, err := store.Open(ctx, path, "90d")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			st[j] = s
		}
		var keys []string
		for k := 0; k < 30; k++ {
			keys = append(keys, fmt.Sprint("SHA256:k", k))
		}
		inc := keyIncident(t, st[0], true, keys...)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if err := remember(ctx, st[1]); err != nil {
						t.Error(err)
						return
					}
					// A real scan remembers once; without a pause this
					// loop would keep the lock from everyone else.
					time.Sleep(20 * time.Millisecond)
				}
			}
		}()
		time.Sleep(time.Duration(i) * 3 * time.Millisecond)
		err := CloseIncident(ctx, st[0], inc, store.CaseResolved, "", "test", false)
		close(stop)
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
		if incs, _, _ := Incidents(ctx, st[0]); len(incs) != 0 {
			t.Fatalf("try %d: the closed incident came back", i)
		}
	}
}

// Until a lock is off, every step that changes the file fails.
func TestLockedFilesComeFirst(t *testing.T) {
	for _, check := range []string{"P2", "S1", "S3", "A2", "K3"} {
		if responseOrder("S10") >= responseOrder(check) {
			t.Errorf("S10 comes after %s", check)
		}
	}
}
