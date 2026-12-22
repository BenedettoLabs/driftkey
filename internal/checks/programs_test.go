package checks

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func TestProgramName(t *testing.T) {
	for in, want := range map[string]string{
		"python3": "python3", "python3.11": "python3", "python3.13t": "python3", "python2.7": "python", "python": "python",
		"perl5.36": "perl", "perl5.36.0": "perl", "php8.2": "php", "php": "php", "lua5.4": "lua", "ruby3.1": "ruby",
		"ksh93": "ksh", "bash-5.2": "bash", "nc.openbsd": "nc", "ncat": "ncat", "socat1": "socat", "busybox": "busybox",
		"php-fpm8.2": "", "php-fpm": "", "php-cgi8.2": "", "nginx": "", "sshd": "", "shutdown": "", "bashtop": "", "perlbal": "",
		"python-helper": "", "node": "", "": "", ".": "", "sh ": "",
	} {
		if got := programName(in); got != want {
			t.Errorf("programName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The name a process shows is its own choice; its program file is not.
func TestP5SeesTheProgramFile(t *testing.T) {
	const sock = "socket:[9]"
	for _, tc := range []struct {
		name, comm, exe, cmdline string
		want                     Severity
		key                      string
	}{
		{"shell with a server's name", "nginx", "/usr/bin/bash", "nginx: worker process", Critical, "P5:bash"},
		{"deleted shell", "nginx", "/usr/bin/bash (deleted)", "nginx", Critical, "P5:bash"},
		{"versioned interpreter", "python3.11", "/usr/bin/python3.11", "python3.11 -c x", Critical, "P5:python3"},
		{"renamed versioned interpreter", "kworker/0:1", "/usr/bin/perl5.36.0", "x", Critical, "P5:perl"},
		{"php one-liner", "php8.2", "/usr/bin/php8.2", "php -r x", Critical, "P5:php"},
		{"lua", "x", "/usr/bin/lua5.4", "x", Critical, "P5:lua"},
		{"debian netcat", "x", "/usr/bin/nc.openbsd", "x", Critical, "P5:nc"},
		{"name only, no root", "bash", "", "bash -i", Critical, "P5:bash"},
		{"busybox shell", "sh", "/bin/busybox", "sh -i", Critical, "P5:sh"},
		{"busybox shell with another name", "httpd", "/bin/busybox", "/bin/sh -i", Critical, "P5:sh"},
		{"busybox with a name nobody knows", "x", "/bin/busybox", "x", Critical, "P5:busybox"},
		{"busybox server started by inetd", "ftpd", "/bin/busybox", "ftpd -w /srv", Medium, "P5:busybox"},
		{"php-fpm worker", "php-fpm8.2", "/usr/sbin/php-fpm8.2", "php-fpm: pool www", "", ""},
		{"nginx", "nginx", "/usr/sbin/nginx", "nginx: worker process", "", ""},
		{"sshd", "sshd", "/usr/sbin/sshd", "sshd: a@notty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := proc(10, 1, tc.comm, tc.exe, tc.cmdline)
			p.FD0, p.FD1 = sock, sock
			got := runCheck(t, "P5", facts(p))
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want || got[0].Key != tc.key || got[0].Evidence["comm"] != tc.comm {
				t.Errorf("got %+v, want %s %s", got, tc.want, tc.key)
			}
			p.FD0, p.FD1 = "unix:[9]", "unix:[9]"
			if got := runCheck(t, "P5", facts(p)); len(got) != 0 {
				t.Errorf("a service's line to the system log was reported: %+v", got)
			}
		})
	}
}

func TestP5SocketServiceByFile(t *testing.T) {
	systemd := collect.SocketProc{Name: "systemd", PID: 1}
	socks := []collect.Socket{
		{Proto: "tcp", State: "LISTEN", LocalPort: 9191, Procs: []collect.SocketProc{systemd}},
		{Proto: "tcp", State: "ESTAB", LocalPort: 9191, PeerAddr: "10.0.0.9", PeerPort: 36136, Procs: []collect.SocketProc{{PID: 10}, systemd}},
	}
	for _, tc := range []struct {
		name, comm, exe, cmdline string
		want                     Severity
	}{
		{"script started by its own path", "status.py", "/usr/bin/python3.11", "/usr/bin/python3 /opt/worker/status.py", Low},
		{"versioned interpreter", "python3.11", "/usr/bin/python3.11", "/usr/bin/python3.11 /opt/worker/status.py", Low},
		{"another name", "nginx", "/usr/bin/python3.11", "/usr/bin/python3 /opt/worker/status.py", Critical},
		{"shell that says it is python", "python3", "/usr/bin/bash", "/usr/bin/python3 /opt/worker/status.py", Critical},
		{"shell script", "status.sh", "/usr/bin/bash", "/bin/bash /opt/worker/status.sh", Critical},
	} {
		p := proc(10, 1, tc.comm, tc.exe, tc.cmdline)
		p.FD0, p.FD1 = "socket:[1]", "socket:[1]"
		f := facts(p)
		f.Sockets = socks
		got := runCheck(t, "P5", f)
		if len(got) != 1 || got[0].Severity != tc.want {
			t.Errorf("%s: got %+v, want %s", tc.name, got, tc.want)
		} else if tc.want == Low && got[0].Key != "P5:service:python3:9191" {
			t.Errorf("%s: key %q", tc.name, got[0].Key)
		}
	}
}

func TestP3SeesTheProgramFile(t *testing.T) {
	for _, tc := range []struct {
		name               string
		parComm, parExe    string
		comm, exe, cmdline string
		want               Severity
		title              string
	}{
		{"renamed shell", "nginx", "/usr/sbin/nginx", "nginx", "/usr/bin/dash", "nginx: worker process", High, "nginx started dash (shown as nginx)"},
		{"renamed parent", "x", "/usr/sbin/apache2", "sh", "/usr/bin/dash", "sh -c /usr/sbin/sendmail -t", Medium, "apache2 started sh"},
		{"parent that says it is node", "node", "/usr/sbin/nginx", "sh", "/usr/bin/dash", "sh -c ls", Medium, "node started sh"},
		{"tool that says it is a shell", "java", "/usr/bin/java", "sh", "/usr/bin/curl", "sh -c ls", High, ""},
		{"versioned python", "nginx", "/usr/sbin/nginx", "python3.11", "/usr/bin/python3.11", "python3.11 x", High, ""},
		{"script file behind a server", "postgres", "/usr/lib/postgresql/16/bin/postgres", "archive.sh", "/usr/bin/dash", "/bin/sh /opt/archive.sh 0001", Medium, ""},
		{"strict script file", "postgres", "/usr/lib/postgresql/16/bin/postgres", "archive.sh", "/usr/bin/bash", "/bin/bash -e /opt/archive.sh 0001", Medium, ""},
		{"script file behind a runtime", "node", "/usr/bin/node", "report.py", "/usr/bin/python3.11", "/usr/bin/python3 /srv/app/report.py", Low, ""},
		{"script file in a temporary folder", "node", "/usr/bin/node", "report.py", "/usr/bin/python3.11", "/usr/bin/python3 /tmp/report.py", High, ""},
		{"php task", "php-fpm8.2", "/usr/sbin/php-fpm8.2", "php8.2", "/usr/bin/php8.2", "/usr/bin/php8.2 artisan schedule:run", Medium, ""},
		{"php code", "php-fpm8.2", "/usr/sbin/php-fpm8.2", "php8.2", "/usr/bin/php8.2", "php8.2 -r system(1);", High, ""},
		{"command too long to read", "java", "/usr/bin/java", "sh", "/usr/bin/dash", "sh -c x [cut, sha256 ab]", Medium, ""},
		{"busybox applet", "node", "/usr/bin/node", "cat", "/bin/busybox", "cat /etc/hostname", "", ""},
		{"busybox shell with another name", "node", "/usr/bin/node", "cat", "/bin/busybox", "sh -c id", High, ""},
		{"own worker", "nginx", "/usr/sbin/nginx", "nginx", "/usr/sbin/nginx", "nginx: worker process", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runCheck(t, "P3", facts(proc(100, 1, tc.parComm, tc.parExe, "x"), proc(200, 100, tc.comm, tc.exe, tc.cmdline)))
			if tc.want == "" {
				if len(got) != 0 {
					t.Errorf("unexpected: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want || !strings.HasPrefix(got[0].Title, tc.title) {
				t.Errorf("got %+v, want %s %q", got, tc.want, tc.title)
			}
		})
	}
}

func TestP3KeyCoversTheWholeCommand(t *testing.T) {
	key := func(cmd string) string {
		got := runCheck(t, "P3", facts(proc(100, 1, "node", "/usr/bin/node", "node"), proc(200, 100, "sh", "/usr/bin/dash", cmd)))
		if len(got) != 1 {
			t.Fatalf("got %+v", got)
		}
		return got[0].Key
	}
	if k := key("sh -c ls"); k != "P3:node>sh:sh -c ls" {
		t.Errorf("the key of a short command changed: %q", k)
	}
	long := "sh -c /usr/bin/ffmpeg -i /srv/uploads/" + strings.Repeat("a", 80)
	if key(long) == key(long+"; echo more") {
		t.Error("two long commands with the same start have the same key")
	}
	if key(long) != key(long) || len(key(long)) > 200 {
		t.Errorf("key of a long command is not stable or bounded: %q", key(long))
	}
}
