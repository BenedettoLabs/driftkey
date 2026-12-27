package inventory

import (
	"regexp"
	"strings"
	"testing"
)

func TestWindowsSetupScript(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBXQBeBYRg8r3AWYgkbeSiJTGtQOWbJVUuYcvTf7Bbsh me' ; Remove-Item C:\\"
	s, err := WindowsSetupScript(key, "192.0.2.10, 2001:db8::/64", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`'restrict,from="192.0.2.10,2001:db8::/64" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBXQBeBYRg8r3AWYgkbeSiJTGtQOWbJVUuYcvTf7Bbsh driftkey'`,
		"-RemoteAddress '192.0.2.10', '2001:db8::/64'", "$name = 'driftkey'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	w, err := WindowsSetupScript("", "", "scan_1", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{s, w} {
		if strings.Contains(x, "Remove-Item C:") || regexp.MustCompile("@[A-Z]+@").MatchString(x) || strings.Count(x, "\n") != strings.Count(x, "\r\n") {
			t.Error("the script has something that should not be in it")
		}
		for _, r := range x {
			if r > 126 {
				t.Fatalf("%q would be misread by Windows PowerShell", r)
			}
		}
	}
	for _, bad := range [][2]string{{"a'b", ""}, {"Administrator", ""}, {strings.Repeat("a", 21), ""}, {"", "1.2.3.4'"}, {"", "host"}} {
		if _, err := WindowsSetupScript(key, bad[1], bad[0], true); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := WindowsSetupScript("nonsense", "", "", false); err == nil {
		t.Error("accepted a key that is none")
	}
}
