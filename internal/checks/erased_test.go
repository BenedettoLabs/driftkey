package checks

import (
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestErasedLogins(t *testing.T) {
	s := collect.Track{Kind: "session", User: "root", From: "203.0.113.9", Since: time.Unix(1700000000, 0).UTC(), PID: 42}
	gone := s
	gone.Gone, gone.User = true, "ann"
	later := s
	later.Since = later.Since.Add(time.Hour)
	got := erasedLogins{}.Run(collect.Facts{Tracks: []collect.Track{s, s, later, {Kind: "blank", Path: "/var/log/wtmp", Records: 2, After: 9}, {Kind: "log", Path: "/x"}, gone}})
	if len(got) != 4 || got[3].Severity != Medium || got[0].Severity != High || got[0].Evidence["address"] != "203.0.113.9" || got[0].Evidence["pid"] != "42" || got[0].Key == got[1].Key || got[2].Severity != Medium || got[2].Key != "L3:/var/log/wtmp:9" {
		t.Errorf("%+v", got)
	}
}
