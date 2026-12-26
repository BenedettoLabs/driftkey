package sweep

import "testing"

func TestPathWithSomethingBeforeIt(t *testing.T) {
	for _, path := range []string{"/usr/local/lib/.netd-sync", "/opt/odd:name"} {
		x, ok := One(path)
		if !ok {
			t.Fatalf("%s is no indicator", path)
		}
		for before, want := range map[string]bool{
			"": true, "ExecStartPost=-": true, "ExecStart=!!": true, "ExecStart=+": true, "ExecStart=@-": true, "#!": true,
			"curl -o": true, "PATH=/bin:": true, "sh -c '": true, "x -- ": true,
			".": false, "..": false, "$HOME": false, "~": false, "*": false, "/srv": false, "-xo": false, "chroot-": false, "%h": false,
		} {
			for _, after := range []string{"", " --once", ".bak", "2"} {
				hit := false
				newMatcher([]Indicator{x}).text(before+path+after, func(int) { hit = true })
				if want := want && (after == "" || after[0] == ' '); hit != want {
					t.Errorf("%q: %v", before+path+after, hit)
				}
			}
		}
	}
}
