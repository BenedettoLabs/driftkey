package ui

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestAccessLevels(t *testing.T) {
	s, h, st := storeServer(t)
	level := LevelRead
	s.opts.Authenticate = func(*http.Request) (Person, bool) { return Person{Name: "sam", Level: level}, true }

	// Every route states a level, and only reads are open to a reader.
	// Asking, sweeping and hunting are POSTs that change nothing.
	if len(s.access) < 50 {
		t.Fatalf("only %d routes", len(s.access))
	}
	for pattern, need := range s.access {
		if need < LevelRead || need > LevelAdmin {
			t.Errorf("%s has no level", pattern)
		}
		if !strings.HasPrefix(pattern, "GET ") && pattern != "POST /api/ask" && pattern != "POST /api/sweep" && pattern != "POST /api/hunt" && need == LevelRead {
			t.Errorf("%s changes something but only needs to read", pattern)
		}
	}
	code := func(method, path, body string) int {
		return do(t, h, method, path, "", testAddr, body).Code
	}
	if c := code("GET", "/api/hosts", ""); c != 200 {
		t.Errorf("reader lists hosts = %d", c)
	}
	if c := code("POST", "/api/scans", `{"target":"web"}`); c != 403 {
		t.Errorf("reader scans = %d", c)
	}
	level = LevelRespond
	if c := code("PUT", "/api/settings/data", `{"redact":false}`); c != 403 {
		t.Errorf("responder changes settings = %d", c)
	}
	// A responder scans saved hosts only: a new one is adding a host.
	for _, path := range []string{"/api/scans", "/api/check"} {
		if c := code("POST", path, `{"target":"new.example"}`); c != 403 {
			t.Errorf("responder reaches a new host by %s = %d", path, c)
		}
	}
	if _, err := st.Hosts(context.Background()); err != nil {
		t.Fatal(err)
	}
}
