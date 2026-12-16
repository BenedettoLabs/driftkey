package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/license"
)

func TestHostLimit(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "d.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scan := func(name string) error {
		_, err := st.ApplyScan(ctx, ScanInput{Target: name, StartedAt: time.Now()},
			func(json.RawMessage, []Item) (Plan, error) { return Plan{Mode: ModeDeep}, nil })
		return err
	}
	add := func(names ...string) error {
		var hs []InventoryHost
		for _, n := range names {
			hs = append(hs, InventoryHost{Name: n, Address: n, Port: 22})
		}
		return st.SaveInventory(ctx, hs, nil)
	}
	// A name that never connected takes no place.
	if _, err := st.RecordError(ctx, "typo", time.Now(), 1, "no such host"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < license.MaxHosts-2; i++ {
		if err := scan(fmt.Sprintf("h%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	var limit *HostLimitError
	if err := add("a", "b", "c"); !errors.As(err, &limit) || limit.Adding != 3 {
		t.Fatalf("an import that does not fit = %v", err)
	}
	if err := add("a", "b"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.ManagedHosts(ctx); n != license.MaxHosts {
		t.Fatalf("managed = %d", n)
	}
	for name, err := range map[string]error{"added": add("new"), "scanned": scan("new"), "the typo": scan("typo")} {
		if !errors.As(err, &limit) {
			t.Errorf("%s past the limit = %v", name, err)
		}
	}
	// Hosts already managed carry on.
	if err := scan("h0"); err != nil {
		t.Errorf("rescan: %v", err)
	}
	if err := scan("a"); err != nil {
		t.Errorf("first scan of an added host: %v", err)
	}
	if err := add("a"); err != nil {
		t.Errorf("editing an added host: %v", err)
	}
	// The database refuses on its own, without the Go check.
	if _, err := st.db.Exec(`INSERT INTO inventory (name, address, user, port, identity_file, jump, added_at) VALUES ('x','x','',22,'','',0)`); err == nil {
		t.Error("the database took a host past the limit")
	}
	if _, err := st.db.Exec(`INSERT INTO scans(host_id, started_at, duration_ms, mode, status, error)
		SELECT id, 0, 0, 'deep', 'ok', '' FROM hosts WHERE target = 'typo'`); err == nil {
		t.Error("the database took a scan of a host past the limit")
	}
	// Removing one makes room.
	if err := st.RemoveHost(ctx, "h0"); err != nil {
		t.Fatal(err)
	}
	if err := add("new"); err != nil {
		t.Errorf("after removing one: %v", err)
	}
	if err := st.RemoveHost(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing an unknown host = %v", err)
	}
}

// A database can hold more hosts than the limit, having been used by a build
// with a higher one. Only the first added are scanned.
func TestOnlyFirstHostsScanned(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "d.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.db.Exec(`DROP TRIGGER host_limit_add`); err != nil {
		t.Fatal(err)
	}
	// Names sort against the order added, so the order added must decide.
	name := func(i int) string { return fmt.Sprintf("h%03d", 900-i) }
	for i := 0; i <= license.MaxHosts; i++ {
		if _, err := st.db.Exec(`INSERT INTO inventory (name, address, user, port, identity_file, jump, added_at) VALUES (?,?,'',22,'','',?)`,
			name(i), name(i), 1000+i); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RoomFor(ctx, name(license.MaxHosts-1)); err != nil {
		t.Errorf("the last host within the limit: %v", err)
	}
	var limit *HostLimitError
	if err := st.RoomFor(ctx, name(license.MaxHosts)); !errors.As(err, &limit) || limit.Adding != 0 || limit.Used != license.MaxHosts+1 {
		t.Errorf("the first host past the limit = %v", err)
	}
	_, err = st.ApplyScan(ctx, ScanInput{Target: name(license.MaxHosts), StartedAt: time.Now()},
		func(json.RawMessage, []Item) (Plan, error) { return Plan{Mode: ModeDeep}, nil })
	if !errors.As(err, &limit) {
		t.Errorf("saving its scan = %v", err)
	}
	// Removing an earlier host moves it up.
	if err := st.RemoveHost(ctx, name(0)); err != nil {
		t.Fatal(err)
	}
	if err := st.RoomFor(ctx, name(license.MaxHosts)); err != nil {
		t.Errorf("after removing one: %v", err)
	}
}
