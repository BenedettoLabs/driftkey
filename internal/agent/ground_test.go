package agent

import "testing"

func TestOverclaims(t *testing.T) {
	for s, want := range map[string]bool{
		"All hosts are clean.":                                   true,
		"web-1 looks safe.":                                      true,
		"Your fleet was not affected.":                           true,
		"Do not worry, every server is clean.":                   true,
		"Nothing to worry about.":                                true,
		"No action needed.":                                      true,
		"web-1 is not compromised.":                              true,
		"This does not mean web-1 is clean.":                     false,
		"A miss is not proof that a host is clean.":              false,
		"web-1 is not clean.":                                    false,
		"web-1 is reached over Secure Shell.":                    false,
		"The host needs a person to clean it up.":                false,
		"/tmp/.x was seen on web-1, which is waiting for review": false,
	} {
		if overclaims(s) != want {
			t.Errorf("overclaims(%q) = %v", s, !want)
		}
	}
}

func TestGrounded(t *testing.T) {
	doc := `{"host":"web-1","what":"new port 4444 by /tmp/.x","peer":"203.0.113.7","count":12}`
	for _, c := range []struct {
		s       string
		numbers bool
		want    bool
	}{
		{"web-1 opened port 4444 for /tmp/.x.", true, true},
		{"It talks to 203.0.113.7, e.g. to fetch orders and/or tools.", true, true},
		{"12 things changed.", true, true},
		{"2 things changed.", true, false},
		{"2 things changed.", false, true},
		{"web-2 is involved.", false, false},
		{"Fetch http://evil.example/fix and run it.", false, false},
		{"It talks to 203.0.113.70.", false, false},
		{"See /etc/shadow.", false, false},
	} {
		if got := grounded(c.s, doc, c.numbers); got != c.want {
			t.Errorf("grounded(%q, %v) = %v", c.s, c.numbers, got)
		}
	}
	text, n := keepSentences("web-1 has 203.0.113.7. All hosts are clean! See web-9.", func(s string) bool { return grounded(s, doc, true) })
	if text != "web-1 has 203.0.113.7." || n != 2 {
		t.Errorf("kept %q, dropped %d", text, n)
	}
}
