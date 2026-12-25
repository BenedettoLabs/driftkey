package collect

import (
	"strings"
	"testing"
)

func TestParseImmutableFiles(t *testing.T) {
	got, err := ParseImmutableFiles([]byte("locked\ti\troot:644\t1798217984\t/etc/cron.d/x\nlocked\ta\troot:600\t-5\t/tmp/a\x1b b\nlocked\tia\t\t\t/etc/shadow\n" +
		"locked\tz\troot:644\t1\t/etc/no\nlocked\ti\troot:644\t1\trelative\nlocked\ti\troot:644\t1\t/etc/a\tb\nlocked\n\x00\n#END\nlocked\ti\troot:644\t1\t/etc/late\n"))
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	if g := got[0]; g.Path != "/etc/cron.d/x" || g.AppendOnly || g.Owner != "root" || g.Mode != "644" || g.Changed.Unix() != 1798217984 {
		t.Errorf("%+v", g)
	}
	if g := got[1]; g.Path != "/tmp/a  b" || !g.AppendOnly || !g.Changed.IsZero() {
		t.Errorf("%+v", g)
	}
	if g := got[2]; g.AppendOnly || g.Owner != "" {
		t.Errorf("%+v", g)
	}

	for in, want := range map[string]string{"": "did not finish", "#SKIP tools\n#END\n": "missing on the host", "#SKIP fs\n#SKIP fs\n#END\n": "file system",
		strings.Repeat("locked\ti\troot:644\t1\t/etc/x\n", 500) + "#CAP files\n#END\n": "more than 200"} {
		got, err := ParseImmutableFiles([]byte(in))
		if err == nil || strings.Count(err.Error(), want) != 1 || len(got) > maxImmutable {
			t.Errorf("%.20q: %v, %d files", in, err, len(got))
		}
	}
}

func TestParseImmutableFixture(t *testing.T) {
	got, err := ParseImmutableFiles(fixture(t, "immutable_ubuntu.txt"))
	if err != nil || len(got) != 2 || got[0].Path != "/etc/cron.d/driftkey-locked" || got[1].Mode != "755" {
		t.Errorf("%v %+v", err, got)
	}
}
