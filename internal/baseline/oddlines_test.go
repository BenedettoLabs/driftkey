package baseline

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestAccountWithoutAShellIsAskedAbout(t *testing.T) {
	for _, u := range collect.ParsePasswd([]byte("svc:x:500:500::/srv\nsvc2:x:500:500::/srv:\n")) {
		if it := Derive(collect.Facts{Users: []collect.User{u}}, nil)[0]; LowRisk(it) {
			t.Errorf("a first scan would accept %q, which can log in with /bin/sh", it.Label)
		}
	}
}

func TestOddLinesAreAlwaysAskedAbout(t *testing.T) {
	const path = "DKMARK DKa\nDKa FILE "
	f := collect.Facts{
		Users: collect.ParsePasswd([]byte("daemon:x:1:1::/:/usr/sbin/nologin\nevil:x::0::/:/bin/sh\n")),
		Cron:  collect.ParseCron([]byte(path + "/etc/crontab\nSHELL=/bin/sh\nPATH=/usr/bin:/bin\nBASH_ENV=/opt/x\nPATH=/opt/x:/bin\nnot a job\n")),
		Keys:  collect.ParseAuthorizedKeys([]byte(path + "bob\t/home/bob/.ssh/authorized_keys\nnot a key\n")),
	}
	want := map[string]struct {
		id    string
		sev   checks.Severity
		title string
	}{
		"Crontab setting BASH_ENV=/opt/x (in /etc/crontab)":    {"S1", checks.High, "New crontab setting in /etc/crontab: BASH_ENV=/opt/x"},
		"Crontab setting PATH=/opt/x:/bin (in /etc/crontab)":   {"S1", checks.High, "New crontab setting in /etc/crontab: PATH="},
		"Unreadable crontab line: not a job (in /etc/crontab)": {"S1", checks.Medium, "New crontab line that Driftkey cannot read"},
		"Unreadable SSH key line line:":                        {"S3", checks.High, "New line that Driftkey cannot read in the SSH keys of bob"},
		"/etc/passwd: unreadable line ":                        {"A1", checks.Medium, "New line that Driftkey cannot read in /etc/passwd"},
	}
	odd := 0
	for _, it := range Derive(f, nil) {
		if strings.HasPrefix(it.Label, "daemon") {
			if !LowRisk(it) || oddQuestion(it) != "" {
				t.Errorf("ordinary account treated as odd: %+v", it)
			}
			continue
		}
		odd++
		if LowRisk(it) {
			t.Errorf("a first scan would accept %q by itself", it.Label)
		}
		if len(it.Key) > 400 {
			t.Errorf("key too long: %q", it.Key)
		}
		found := false
		for prefix, w := range want {
			if !strings.HasPrefix(it.Label, prefix) {
				continue
			}
			found = true
			fd, ok := DriftFinding(it, nil)
			if !ok || fd.CheckID != w.id || fd.Severity != w.sev || !strings.HasPrefix(fd.Title, w.title) || fd.Key != w.id+":"+it.Key || fd.Technique == "" || fd.Detail == "" {
				t.Errorf("%s: finding = %+v", it.Label, fd)
			}
			if q := Question(it); !strings.HasSuffix(q, "?") && it.Kind != KindSSHKey {
				t.Errorf("question = %q", q)
			}
		}
		if !found {
			t.Errorf("unexpected item %q (stock settings must not become items)", it.Label)
		}
	}
	if odd != len(want) {
		t.Errorf("got %d items, want %d", odd, len(want))
	}
}
