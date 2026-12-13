package ui

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestAlerts(t *testing.T) {
	s, h, st := storeServer(t)
	get := func() []alert {
		rec := do(t, h, "GET", "/api/alerts", s.Token(), testAddr, "")
		var body struct{ Alerts []alert }
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("alerts = %d %s", rec.Code, rec.Body.String())
		}
		return body.Alerts
	}
	if a := get(); len(a) != 0 {
		t.Fatalf("alerts before any scan: %+v", a)
	}
	facts := collect.Facts{
		Host:      collect.Host{Hostname: "web", Kernel: "Linux"},
		Processes: []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x"}},
	}
	if _, err := scan.Process(context.Background(), st, scan.Meta{Target: "web", StartedAt: time.Now(), ReviewAll: true}, facts, nil); err != nil {
		t.Fatal(err)
	}
	a := get()
	if len(a) != 1 || a[0].Target != "web" || a[0].CheckID != "P2" || a[0].ItemKind != "finding" || a[0].FirstSeen.IsZero() {
		t.Fatalf("alerts = %+v", a)
	}
	body, _ := json.Marshal([]map[string]string{{"kind": a[0].ItemKind, "key": a[0].ItemKey, "status": "accepted"}})
	if rec := do(t, h, "POST", "/api/hosts/web/baseline/decisions", s.Token(), testAddr, string(body)); rec.Code != 200 {
		t.Fatalf("decide = %d %s", rec.Code, rec.Body.String())
	}
	if a := get(); len(a) != 0 {
		t.Errorf("accepted finding still alerts: %+v", a)
	}
}
