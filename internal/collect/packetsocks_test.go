package collect

import (
	"strings"
	"testing"
)

func TestParsePacketSockets(t *testing.T) {
	got, err := ParsePacketSockets([]byte("#SKIP root\nsock\tpacket\t88cc\t12\t-\t757\thost\t-\tsystemd-network\t/usr/lib/systemd/systemd-networkd\n" +
		"sock\traw\t3A\t-\t1\t9\tother\t1\tx\x1b\t/tmp/x (deleted)\nsock\tpacket\t0003\t-\t-\t0\thost\t-\t\t\n" +
		"sock\tpacket\t0003\t99999\t-\t-4\thost\t-\t\t\nsock\tpacket\tzz\t-\t-\t4\thost\t-\t\t\nsock\tother\t03\t-\t-\t4\thost\t-\t\t\nsock\n\xff\n#END\nsock\tpacket\t0003\t-\t-\t5\thost\t-\t\t\n"))
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	if s := got[0]; s.Filter != 12 || s.Magic || s.PID != 757 || s.OtherRoot || s.Proto != "88cc" {
		t.Errorf("%+v", s)
	}
	if s := got[1]; s.Proto != "3a" || !s.Magic || !s.OtherRoot || !s.Replaced || s.Comm != "x " {
		t.Errorf("%+v", s)
	}
	for in, want := range map[string]string{"": "incomplete", "#SKIP tools\n#END\n": "awk or ls",
		strings.Repeat("sock\traw\t06\t-\t-\t5\thost\t-\tx\t/x\n", 900) + "#CAP sockets\n#CAP sockets\n#END\n": "only the first"} {
		got, err := ParsePacketSockets([]byte(in))
		if err == nil || strings.Count(err.Error(), want) != 1 || len(got) > maxPacketSocks {
			t.Errorf("%.20q: %v, %d", in, err, len(got))
		}
	}
}

func TestParsePacketSocketsFixture(t *testing.T) {
	got, err := ParsePacketSockets(fixture(t, "packetsocks_ubuntu.txt"))
	if err != nil || len(got) != 5 || got[2].Exe != "/usr/bin/python3.14" || got[2].Proto != "0003" || got[4].Kind != "raw" || got[4].Proto != "3a" {
		t.Errorf("%v %+v", err, got)
	}
}
