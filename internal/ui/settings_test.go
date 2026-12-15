package ui

import (
	"strings"
	"testing"
)

func TestSettings(t *testing.T) {
	s, h, _ := storeServer(t)
	put := func(body string) int {
		return do(t, h, "PUT", "/api/settings/theme", s.Token(), testAddr, body).Code
	}
	if code := put(`{"theme":"dark"}`); code != 200 {
		t.Fatalf("dark = %d", code)
	}
	if code := put(`{"theme":"neon"}`); code != 400 {
		t.Errorf("an unknown theme = %d", code)
	}
	body := do(t, h, "GET", "/api/info", s.Token(), testAddr, "").Body.String()
	for _, want := range []string{`"theme":"dark"`, `"edition":"Community`, `"data_path":"`} {
		if !strings.Contains(body, want) {
			t.Errorf("info lacks %s: %s", want, body)
		}
	}
}
