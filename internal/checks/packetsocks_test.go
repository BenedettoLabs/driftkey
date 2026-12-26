package checks

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestPacketSockets(t *testing.T) {
	sock := func(kind, proto, exe string) collect.PacketSocket {
		return collect.PacketSocket{Kind: kind, Proto: proto, PID: 7, Comm: "x", Exe: exe}
	}
	with := func(s collect.PacketSocket, fn func(*collect.PacketSocket)) collect.PacketSocket { fn(&s); return s }
	container := func(s *collect.PacketSocket) { s.OtherRoot = true }
	owners := &collect.Owners{Files: []collect.OwnedFile{{Path: "/usr/sbin/agent"}}}
	for _, c := range []struct {
		name string
		f    collect.Facts
		want Severity // empty means nothing
	}{
		{"address service", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "88cc", "/usr/lib/systemd/systemd-networkd"), sock("raw", "3a", "/usr/lib/systemd/systemd-networkd")}}, ""},
		{"dhclient", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0800", "/usr/sbin/dhclient")}, Owners: owners}, ""},
		{"dhclient after an update", collect.Facts{PacketSocks: []collect.PacketSocket{with(sock("packet", "0800", "/usr/sbin/dhclient (deleted)"), func(s *collect.PacketSocket) { s.Replaced = true })}}, ""},
		{"dhclient of no package", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0800", "/usr/sbin/dhclient")}, Stray: []collect.StrayProgram{{Path: "/usr/sbin/dhclient"}}}, High},
		{"something named dhclient", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0800", "/home/u/dhclient")}}, Medium},
		{"keepalived in a container", collect.Facts{PacketSocks: []collect.PacketSocket{with(sock("raw", "70", "/usr/sbin/keepalived"), container)}}, ""},
		{"unknown in a container", collect.Facts{PacketSocks: []collect.PacketSocket{with(sock("packet", "0003", "/app/sniff"), container)}}, Low},
		{"temporary folder in a container", collect.Facts{PacketSocks: []collect.PacketSocket{with(sock("packet", "0003", "/tmp/sniff"), container)}}, High},
		{"ping", collect.Facts{PacketSocks: []collect.PacketSocket{sock("raw", "01", "/usr/bin/ping")}}, ""},
		{"traceroute over TCP", collect.Facts{PacketSocks: []collect.PacketSocket{sock("raw", "06", "/usr/bin/traceroute")}}, ""},
		{"ping that reads everything", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0003", "/usr/bin/ping")}}, Medium},
		{"the same in a container", collect.Facts{PacketSocks: []collect.PacketSocket{with(sock("packet", "0800", "/bin/ping"), container)}}, Medium},
		{"tcpdump", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0003", "/usr/bin/tcpdump")}}, Low},
		{"packaged agent", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0003", "/usr/sbin/agent")}, Owners: owners}, Low},
		{"agent of no package", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0003", "/usr/lib/x/agent")}, Owners: owners}, Medium},
		{"packages not known", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0003", "/usr/lib/x/agent")}}, Low},
		{"own program", collect.Facts{PacketSocks: []collect.PacketSocket{sock("raw", "06", "/usr/local/bin/mon")}}, Medium},
		{"own program that pings", collect.Facts{PacketSocks: []collect.PacketSocket{sock("raw", "01", "/usr/local/bin/mon")}}, Low},
		{"own program, other protocol", collect.Facts{PacketSocks: []collect.PacketSocket{sock("raw", "59", "/usr/local/bin/mon")}}, ""},
		{"in shared memory", collect.Facts{PacketSocks: []collect.PacketSocket{sock("raw", "59", "/dev/shm/kdmtmpflush (deleted)")}}, High},
		{"deleted", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0800", "/srv/x (deleted)")}}, High},
		{"filter of a known backdoor", collect.Facts{PacketSocks: []collect.PacketSocket{with(sock("packet", "0800", "/usr/sbin/dhclient"), func(s *collect.PacketSocket) { s.Magic = true })}}, Critical},
		{"no process", collect.Facts{PacketSocks: []collect.PacketSocket{{Kind: "packet", Proto: "0003"}}}, Medium},
		{"no process, nothing of others", collect.Facts{PacketSocks: []collect.PacketSocket{{Kind: "raw", Proto: "3a"}}}, ""},
		{"script", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "0003", "/usr/bin/python3.12")},
			Processes: []collect.Process{proc(7, 1, "python3", "/usr/bin/python3.12", "python3 /srv/mon.py")}}, Medium},
		{"script in a temporary folder", collect.Facts{PacketSocks: []collect.PacketSocket{sock("packet", "88cc", "/usr/bin/python3.12")},
			Processes: []collect.Process{proc(7, 1, "python3", "/usr/bin/python3.12", "python3 /tmp/mon.py")}}, High},
	} {
		got := runCheck(t, "P10", c.f)
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0].Severity != c.want || got[0].Key == "" || got[0].Technique == "") {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}
}

func TestPacketSocketKeys(t *testing.T) {
	facts := func(pid int, cmd string) collect.Facts {
		return collect.Facts{PacketSocks: []collect.PacketSocket{{Kind: "packet", Proto: "0003", PID: pid, Exe: "/usr/bin/python3.12", Filter: 4}, {Kind: "raw", Proto: "06", PID: pid, Exe: "/usr/bin/python3.12"}},
			Processes: []collect.Process{proc(pid, 1, "python3", "/usr/bin/python3.12", cmd)}}
	}
	a, b, other := runCheck(t, "P10", facts(7, "python3 /srv/a.py")), runCheck(t, "P10", facts(8, "python3 /srv/a.py")), runCheck(t, "P10", facts(9, "python3 /srv/b.py"))
	if len(a) != 1 || a[0].Key != b[0].Key || a[0].Key == other[0].Key {
		t.Errorf("keys %q %q %q", a[0].Key, b[0].Key, other[0].Key)
	}
	if !strings.HasPrefix(a[0].Title, "/usr/bin/python3.12 (running /srv/a.py) can read all network traffic and all incoming TCP traffic") || a[0].Evidence["sockets"] != "packet 0003 (filter of 4 steps), raw 06" {
		t.Errorf("%+v", a[0])
	}
}
