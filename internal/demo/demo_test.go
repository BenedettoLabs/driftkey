package demo

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func TestDemoShowsTheBreakIn(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "demo.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	if err := Fill(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil || len(incs) != 1 || len(incs[0].Hosts) != len(Hosts) {
		t.Fatalf("incidents: %+v, %v", incs, err)
	}
	for _, e := range incs[0].Events {
		if !slices.ContainsFunc(notes, func(n struct{ words, meaning string }) bool { return strings.Contains(e.Title, n.words) }) {
			t.Errorf("the story does not explain %q", e.Title)
		}
	}
	want := map[string][]string{"web-01": {"P5", "P9", "L1", "A1", "S2", "S3"}, "db-01": {"P9", "A1", "S2", "S3"}}
	for _, h := range Hosts {
		res, err := Scan(ctx, nil, h, scan.Options{Store: st})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, f := range res.Findings {
			ids = append(ids, f.CheckID)
			t.Logf("%s %s %s %s", h, f.CheckID, f.Severity, f.Title)
		}
		for _, id := range want[h] {
			if !slices.Contains(ids, id) {
				t.Errorf("%s: no %s in %v", h, id, ids)
			}
		}
		if len(ids) > 12 {
			t.Errorf("%s: %d findings; the demo should show the break-in, not noise", h, len(ids))
		}
	}
	if _, err := Scan(ctx, nil, "myserver", scan.Options{Store: st}); err == nil {
		t.Error("the demo scanned a host it does not have")
	}
	f, err := load("web-01", "attacked", now)
	if err != nil {
		t.Fatal(err)
	}
	if d := now.Sub(f.CollectedAt).Abs(); d > time.Second {
		t.Errorf("recorded at %v, want %v", f.CollectedAt, now)
	}
	if g := f.Logins.Guessed; len(g) != 1 || now.Sub(g[0].Latest.At) > 2*time.Hour {
		t.Errorf("guessed logins: %+v", g)
	}
}

// The recordings come from our own test machines: none of their names, and no
// address outside the ranges for documentation and private networks.
func TestRecordingsHoldNoRealNames(t *testing.T) {
	files, err := data.ReadDir("data")
	if err != nil || len(files) != 2*len(Hosts) {
		t.Fatalf("%d recordings, %v", len(files), err)
	}
	ip := regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	okIP := regexp.MustCompile(`^(0\.|10\.|127\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|192\.0\.2\.|203\.0\.113\.|169\.254\.|255\.|91\.189\.91\.|185\.125\.190\.)`) // the last two are Ubuntu's time servers
	for _, e := range files {
		b, _ := data.ReadFile("data/" + e.Name())
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"nick", "lima", "dk-guess", "dk-team", "dk-busy"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s holds %q", e.Name(), bad)
			}
		}
		for _, a := range ip.FindAllString(string(raw), -1) {
			if !okIP.MatchString(a) {
				t.Errorf("%s holds the address %s", e.Name(), a)
			}
		}
	}
}
