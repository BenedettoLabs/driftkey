package collect

import "testing"

func TestParseFileOwners(t *testing.T) {
	out := "#NOW 1800000000\n#MERGED bin lib\nown\t/usr/bin/x\tx\t1799999000\t\n" +
		"own\t/usr/bin/y\tbad name\t1799999000\t\nown\trel\tx\t1799999000\t\nown\t/usr/bin/z\tx\tsoon\t\nown\t/short\n" +
		"own\t/usr/lib/modules/6/b.ko\tlinux\t1700000000\tbridge\n#END\nown\t/late\tx\t1799999000\t\n"
	o, err := ParseFileOwners([]byte(out))
	if err != nil || len(o.Files) != 2 || o.Files[1].Module != "bridge" || len(o.Merged) != 2 || o.Now.Unix() != 1800000000 {
		t.Errorf("%+v %v", o, err)
	}
	if o, err := ParseFileOwners([]byte("#SKIP times\n#END\n")); o != nil || err != nil {
		t.Errorf("a host that cannot tell: %+v %v", o, err)
	}
	if o, err := ParseFileOwners([]byte("own\t/usr/bin/x\tx\t1799999000\t\n")); o != nil || err == nil {
		t.Errorf("cut short: %+v %v", o, err)
	}
}
