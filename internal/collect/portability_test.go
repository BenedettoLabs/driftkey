package collect

import "testing"

func TestParseSocketsNetstat(t *testing.T) {
	out := `Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd
tcp        0      0 10.0.0.5:22             10.0.0.9:51000          ESTABLISHED 900/sshd: root
tcp6       0      0 :::80                   :::*                    LISTEN      -
udp        0      0 0.0.0.0:68              0.0.0.0:*                           700/udhcpc
`
	s, err := ParseSockets([]byte(out))
	if err != nil || len(s) != 4 {
		t.Fatalf("got %d, %v: %+v", len(s), err, s)
	}
	if s[0].State != "LISTEN" || s[0].LocalPort != 22 || s[0].Procs[0].Name != "sshd" || s[0].Procs[0].PID != 812 {
		t.Errorf("listener = %+v", s[0])
	}
	if s[1].State != "ESTAB" || s[1].PeerPort != 51000 {
		t.Errorf("connection = %+v", s[1])
	}
	if s[2].Proto != "tcp" || s[2].LocalAddr != "::" || s[2].LocalPort != 80 || len(s[2].Procs) != 0 {
		t.Errorf("ipv6 = %+v", s[2])
	}
	if s[3].Proto != "udp" || s[3].State != "UNCONN" || s[3].Procs[0].PID != 700 {
		t.Errorf("udp = %+v", s[3])
	}
}

func TestParseSocketsOldSS(t *testing.T) {
	out := "Netid State      Recv-Q Send-Q Local Address:Port Peer Address:Port\n" +
		"tcp   LISTEN     0      128    *:22 *:* users:((\"sshd\",1203,3))\n"
	s, err := ParseSockets([]byte(out))
	if err != nil || len(s) != 1 || len(s[0].Procs) != 1 || s[0].Procs[0].PID != 1203 || s[0].LocalPort != 22 {
		t.Fatalf("got %v %+v", err, s)
	}
}

func TestParseCronUserDirs(t *testing.T) {
	for _, dir := range []string{"/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/etc/crontabs"} {
		got := ParseCron([]byte("DKMARK DKa\nDKa FILE " + dir + "/bob\n* * * * * id -u\n"))
		if len(got) != 1 || got[0].User != "bob" || got[0].Command != "id -u" {
			t.Errorf("%s: %+v", dir, got)
		}
	}
	got := ParseCron([]byte("DKMARK DKa\nDKa FILE /etc/cron.d/x\n* * * * * root id\n"))
	if len(got) != 1 || got[0].User != "root" || got[0].Command != "id" {
		t.Errorf("cron.d: %+v", got)
	}
}
