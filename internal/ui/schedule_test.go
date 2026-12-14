package ui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestGroupsAndSchedules(t *testing.T) {
	s, h, st := storeServer(t)
	ctx := context.Background()
	call := func(method, path, body string) (int, string) {
		rec := do(t, h, method, path, s.Token(), testAddr, body)
		return rec.Code, strings.TrimSpace(rec.Body.String())
	}
	// A host scanned by hand, and one never seen.
	if code, body := call("POST", "/api/scans", `{"target":"web"}`); code != 200 {
		t.Fatalf("scan: %d %s", code, body)
	}
	if code, body := call("POST", "/api/groups", `{"name":"prod"}`); code != 200 {
		t.Fatalf("group: %d %s", code, body)
	}
	if code, _ := call("POST", "/api/groups", `{"name":"PROD"}`); code != 409 {
		t.Errorf("duplicate name: %d", code)
	}
	if code, body := call("PUT", "/api/groups/1/members", `{"members":["web","new-host"]}`); code != 200 {
		t.Fatalf("members: %d %s", code, body)
	}
	if code, _ := call("PUT", "/api/groups/1/members", `{"members":["-oProxyCommand=x"]}`); code != 400 {
		t.Errorf("bad target accepted: %d", code)
	}
	for _, bad := range []string{`{"scope":"x","every_minutes":60}`, `{"scope":"all","every_minutes":1}`, `{"scope":"group","group_id":9,"every_minutes":60}`} {
		if code, _ := call("POST", "/api/schedules", bad); code == 200 {
			t.Errorf("accepted %s", bad)
		}
	}
	if code, body := call("POST", "/api/schedules", `{"scope":"group","group_id":1,"every_minutes":60}`); code != 200 {
		t.Fatalf("schedule: %d %s", code, body)
	}

	now := time.Now().Add(time.Second)
	s.runDue(ctx, now)
	s.runDue(ctx, now) // not due again
	s.sched.wg.Wait()
	list, err := st.Schedules(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("schedules: %v %+v", err, list)
	}
	// The unseen host is skipped, never scanned unattended.
	if !strings.HasPrefix(list[0].LastNote, "1 scanned, 0 new finding(s), 1 skipped") {
		t.Errorf("note = %q", list[0].LastNote)
	}
	if d := list[0].NextRun.Sub(now); d < 59*time.Minute || d > 61*time.Minute {
		t.Errorf("next run in %v", d)
	}
	if _, err := st.HostByTarget(ctx, "new-host"); err != store.ErrNotFound {
		t.Errorf("new host was contacted: %v", err)
	}

	// Deleting the group removes its schedule.
	if code, _ := call("DELETE", "/api/groups/1", ""); code != 200 {
		t.Fatalf("delete group: %d", code)
	}
	_, body := call("GET", "/api/groups", "")
	var got struct {
		Groups    []store.Group
		Schedules []store.Schedule
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || len(got.Groups) != 0 || len(got.Schedules) != 0 {
		t.Errorf("after delete: %s", body)
	}
}
