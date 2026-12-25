package ui

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/collect"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

func TestExportDownloadAndLevels(t *testing.T) {
	s, h, st := storeServer(t)
	ctx := context.Background()
	clean := collect.Facts{Host: collect.Host{Hostname: "h", Kernel: "Linux"}}
	bad := clean
	bad.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", User: "nobody", Cmdline: "/tmp/.x --password hunter2secret"}}
	for _, host := range []string{"a", "b"} {
		for i, f := range []collect.Facts{clean, bad} {
			if _, err := scan.Process(ctx, st, scan.Meta{Target: host, StartedAt: time.Now().Add(time.Duration(i-2) * time.Hour)}, f, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	incs, _, err := scan.Incidents(ctx, st)
	if err != nil || len(incs) != 1 {
		t.Fatalf("%d incidents, %v", len(incs), err)
	}
	level := LevelRead
	s.opts.Authenticate = func(*http.Request) (Person, bool) { return Person{Name: "sam", Level: level}, true }
	get := func(path string) *httptest.ResponseRecorder { return do(t, h, "GET", path, "", testAddr, "") }
	text := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), `attachment; filename="case-`) {
			t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body)
		}
		z, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		var all strings.Builder
		for _, f := range z.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(&all, r); err != nil {
				t.Fatal(err)
			}
			r.Close()
		}
		return all.String()
	}
	base := "/api/incidents/" + incs[0].ID
	if strings.Contains(text(get(base+"/export")), "hunter2secret") {
		t.Error("a secret in the masked download")
	}
	if c := get(base + "/export-full").Code; c != http.StatusForbidden {
		t.Errorf("a reader gets the full export: %d", c)
	}
	if c := get("/api/incidents/" + incs[0].ID[:6] + "/export").Code; c != http.StatusNotFound {
		t.Errorf("part of an ID = %d", c)
	}
	for path, name := range map[string]string{base + "/html": "report-", "/api/hosts/a/html": "report-host-a"} {
		rec := get(path)
		hd := rec.Header()
		if rec.Code != 200 || hd.Get("Content-Type") != "text/html; charset=utf-8" || hd.Get("X-Content-Type-Options") != "nosniff" ||
			!strings.HasPrefix(hd.Get("Content-Disposition"), `attachment; filename="`+name) {
			t.Fatalf("%s: %d %v", path, rec.Code, hd)
		}
		if s := rec.Body.String(); !strings.HasPrefix(s, "<!DOCTYPE html>") || strings.Contains(s, "hunter2secret") {
			t.Errorf("%s: %s", path, s)
		}
		if rec := do(t, h, "GET", path, "", "evil.example", ""); rec.Code == 200 {
			t.Errorf("%s served to another host name", path)
		}
	}
	level = LevelRespond
	if !strings.Contains(text(get(base+"/export-full")), "hunter2secret") {
		t.Error("the full download is masked")
	}
	if c := get("/api/closed/99/export").Code; c != http.StatusNotFound {
		t.Errorf("unknown closed case = %d", c)
	}
}

func TestHostExportDownloadAndLevels(t *testing.T) {
	s, h, st := storeServer(t)
	ctx := context.Background()
	clean := collect.Facts{Host: collect.Host{Hostname: "h", Kernel: "Linux"}}
	bad := clean
	bad.Processes = []collect.Process{{PID: 9, Exe: "/tmp/.x", Comm: ".x", Cmdline: "/tmp/.x --password hunter2secret"}}
	for host, facts := range map[string]collect.Facts{"a": bad, "quiet": clean} {
		for i, f := range []collect.Facts{clean, facts} {
			if _, err := scan.Process(ctx, st, scan.Meta{Target: host, StartedAt: time.Now().Add(time.Duration(i-2) * time.Hour)}, f, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	level := LevelRead
	s.opts.Authenticate = func(*http.Request) (Person, bool) { return Person{Name: "sam", Level: level}, true }
	get := func(path string) *httptest.ResponseRecorder { return do(t, h, "GET", path, "", testAddr, "") }
	ok := func(rec *httptest.ResponseRecorder, name string) {
		t.Helper()
		if rec.Code != 200 || rec.Header().Get("Content-Disposition") != `attachment; filename="`+name+`"` {
			t.Errorf("%d %v %s", rec.Code, rec.Header(), rec.Body)
		}
	}
	ok(get("/api/hosts/a/export"), "case-host-a.zip")
	if c := get("/api/hosts/a/export-full").Code; c != http.StatusForbidden {
		t.Errorf("a reader gets the full export: %d", c)
	}
	for path, want := range map[string]string{"/api/hosts/quiet/export": "no current alerts", "/api/hosts/nobody/export": "no scanned host", "/api/hosts/-x/export": "nothing to export"} {
		if rec := get(path); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s = %d %s", path, rec.Code, rec.Body)
		}
	}
	level = LevelRespond
	ok(get("/api/hosts/a/export-full"), "case-host-a-full.zip")
}
