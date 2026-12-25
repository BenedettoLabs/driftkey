package checks

import (
	"strings"
	"testing"

	"github.com/BenedettoLabs/driftkey/internal/collect"
)

func scriptProc(exe, cwd, cmdline string) collect.Process {
	p := proc(10, 1, "x", exe, cmdline)
	p.Cwd = cwd
	return p
}

func TestP2ScriptInUnusualPlace(t *testing.T) {
	const py, sh, node = "/usr/bin/python3.11", "/usr/bin/bash", "/usr/bin/node"
	for _, tc := range []struct {
		name, exe, cwd, cmdline string
		want                    Severity // empty means no finding
		script                  string
	}{
		{"hidden folder", py, "/", "python3 /home/x/.config/.y/a.py", High, "/home/x/.config/.y/a.py"},
		{"shared memory", sh, "/", "bash /dev/shm/a.sh", High, "/dev/shm/a.sh"},
		{"tmp", "/usr/bin/perl", "/", "perl -w /tmp/a.pl arg", High, "/tmp/a.pl"},
		{"var tmp", "/usr/bin/ruby3.1", "/", "ruby -I lib -W0 /var/tmp/a.rb", High, "/var/tmp/a.rb"},
		{"run user", "/usr/bin/php8.2", "/", "php -d a=b -f /run/user/1000/a.php", High, "/run/user/1000/a.php"},
		{"node", node, "/", "node --require ./x /tmp/a.js", High, "/tmp/a.js"},
		{"versioned node", "/usr/bin/node-22", "/", "node /tmp/a.js", High, "/tmp/a.js"},
		{"lua", "/usr/bin/lua5.4", "/", "lua -l socket /tmp/a.lua", High, "/tmp/a.lua"},
		{"other shells", "/usr/bin/fish", "/", "fish /tmp/a.fish", High, "/tmp/a.fish"},
		{"busybox", "/bin/busybox", "/", "busybox sh /tmp/a.sh", High, "/tmp/a.sh"},
		{"busybox applet", "/bin/busybox", "/", "/bin/sh /tmp/a.sh", High, "/tmp/a.sh"},
		{"deleted interpreter", sh + " (deleted)", "/", "bash /tmp/a.sh", High, "/tmp/a.sh"},
		{"another name in argv", sh, "/", "[kworker/0:1] /tmp/a.sh", High, "/tmp/a.sh"},
		{"no root", "", "", "python3 /tmp/a.py", High, "/tmp/a.py"},
		{"dots", sh, "/", "bash /opt/../tmp/./a.sh", High, "/tmp/a.sh"},
		{"second name of a folder", sh, "/", "bash /var/run/user/0/a.sh", High, "/run/user/0/a.sh"},
		{"options with values", sh, "/", "bash -eo pipefail -O extglob +x /tmp/a.sh", High, "/tmp/a.sh"},
		{"rcfile", sh, "/", "bash --rcfile /tmp/rc -i", High, "/tmp/rc"},
		{"end of options", sh, "/", "bash -- /tmp/a.sh", High, "/tmp/a.sh"},
		{"module names with an e", "/usr/bin/perl", "/", "perl -MTime::HiRes /tmp/a.pl", High, "/tmp/a.pl"},
		{"relative, hidden now", py, "/opt/.y", "python3 a.py", Medium, "/opt/.y/a.py"},
		{"relative, tmp", sh, "/tmp/x", "bash ./a.sh", Medium, "/tmp/x/a.sh"},
		{"relative, hidden itself", py, "/srv", "python3 .y/a.py", High, "/srv/.y/a.py"},
		{"relative, out of tmp", sh, "/tmp/x", "bash ../../opt/a.sh", "", ""},
		{"relative, folder unknown", sh, "", "bash .y/a.sh", "", ""},

		{"ordinary script", py, "/", "python3 /opt/app/main.py --dir /tmp/work", "", ""},
		{"ordinary folder, relative", node, "/srv/app", "node server.js", "", ""},
		{"code", sh, "/tmp", "bash -c /tmp/a.sh", "", ""},
		{"code, joined options", sh, "/tmp", "bash -lc x", "", ""},
		{"code, perl", "/usr/bin/perl", "/tmp", "perl -lne print /tmp/data", "", ""},
		{"code, node", node, "/tmp", "node --eval x /tmp/y", "", ""},
		{"module", py, "/tmp", "python3 -m http.server /tmp/x", "", ""},
		{"standard input", sh, "/tmp", "bash -s /tmp/a", "", ""},
		{"dash", py, "/tmp", "python3 - /tmp/a", "", ""},
		{"interactive", sh, "/tmp", "-bash", "", ""},
		{"only options", sh, "/tmp", "bash -o", "", ""},
		{"rewritten command line", node, "/home/u/.x", "npm run start", "", ""},
		{"other program", "/usr/bin/vim", "/tmp", "vim /tmp/a.sh", "", ""},
		{"name of a shell, other program", "/usr/bin/vim", "/", "bash /tmp/a.sh", "", ""},
		{"php built-in server", "/usr/bin/php", "/srv", "php -S 127.0.0.1:80 -t /tmp", "", ""},
		{"empty", "", "", "", "", ""},

		{"nvm", sh, "/", "bash /home/u/.nvm/nvm-exec node", Low, "/home/u/.nvm/nvm-exec"},
		{"pyenv", sh, "/", "bash /root/.pyenv/libexec/pyenv exec x", Low, "/root/.pyenv/libexec/pyenv"},
		{"rbenv", "/usr/bin/ruby", "/", "ruby /home/u/.rbenv/versions/3.3.0/bin/puma", Low, "/home/u/.rbenv/versions/3.3.0/bin/puma"},
		{"cargo", sh, "/", "sh /home/u/.cargo/registry/x.sh", Low, "/home/u/.cargo/registry/x.sh"},
		{"vscode", "/usr/bin/dash", "/", "sh /home/u/.vscode-server/bin/1/bin/code-server --port 0", Low, "/home/u/.vscode-server/bin/1/bin/code-server"},
		{"npx", node, "/", "node /home/u/.npm/_npx/1a/node_modules/.bin/vite", Low, "/home/u/.npm/_npx/1a/node_modules/.bin/vite"},
		{"pip cache", py, "/", "python3 /home/u/.cache/pip/x.py", Low, "/home/u/.cache/pip/x.py"},
		{"venv", py, "/", "/srv/app/.venv/bin/python /srv/app/.venv/bin/gunicorn app", Low, "/srv/app/.venv/bin/gunicorn"},
		{"venv module file", py, "/", "python /srv/app/.venv/lib/python3.12/site-packages/x/run.py", Low, "/srv/app/.venv/lib/python3.12/site-packages/x/run.py"},
		{"npm bin", node, "/srv/app", "node node_modules/.bin/next start", Low, "/srv/app/node_modules/.bin/next"},
		{"nuxt", node, "/srv/app", "node .output/server/index.mjs", Low, "/srv/app/.output/server/index.mjs"},
		{"ansible", py, "/", "python3 /root/.ansible/tmp/ansible-tmp-1.2-3/AnsiballZ_x.py", Low, "/root/.ansible/tmp/ansible-tmp-1.2-3/AnsiballZ_x.py"},
		{"user's own tools", py, "/", "python3 /home/u/.local/bin/jupyter", Medium, "/home/u/.local/bin/jupyter"},
		{"user's own library", py, "/", "python3 /home/u/.local/lib/python3.12/x.py", Medium, "/home/u/.local/lib/python3.12/x.py"},
		{"rpm", sh, "/", "/bin/sh /var/tmp/rpm-tmp.aB3dEf 1", Medium, "/var/tmp/rpm-tmp.aB3dEf"},
		{"jenkins", sh, "/", "/bin/sh -xe /tmp/jenkins123.sh", Medium, "/tmp/jenkins123.sh"},

		{"hidden inside a tool folder", py, "/", "python3 /home/u/.nvm/.x/a.py", High, "/home/u/.nvm/.x/a.py"},
		{"tool folder name in tmp", py, "/", "python3 /tmp/.nvm/a.py", High, "/tmp/.nvm/a.py"},
		{"tool folder name elsewhere", py, "/", "python3 /opt/.nvm/a.py", High, "/opt/.nvm/a.py"},
		{"npm bin in tmp", node, "/", "node /tmp/node_modules/.bin/x", High, "/tmp/node_modules/.bin/x"},
		{"npm bin in a hidden folder", node, "/", "node /srv/.x/node_modules/.bin/x", High, "/srv/.x/node_modules/.bin/x"},
		{"out of a tool folder", py, "/", "python3 /home/u/.nvm/../.x/a.py", High, "/home/u/.x/a.py"},
		{"hidden in .local", py, "/", "python3 /home/u/.local/.x/a.py", High, "/home/u/.local/.x/a.py"},
		{"almost rpm", sh, "/", "sh /var/tmp/rpm-tmp.aB3dEf/x", High, "/var/tmp/rpm-tmp.aB3dEf/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runCheck(t, "P2", facts(scriptProc(tc.exe, tc.cwd, tc.cmdline)))
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want || got[0].Evidence["script"] != tc.script || got[0].Key != "P2:script:"+tc.script {
				t.Errorf("got %+v, want %s %s", got, tc.want, tc.script)
			}
		})
	}
}

// The finding for the program itself keeps its key, whatever it runs.
func TestP2ProgramAndScript(t *testing.T) {
	keys := func(exe, cmdline string) string {
		var out []string
		for _, f := range runCheck(t, "P2", facts(scriptProc(exe, "/", cmdline))) {
			out = append(out, f.Key+" "+string(f.Severity))
		}
		return strings.Join(out, ", ")
	}
	const own = "/home/u/.nvm/versions/node/v22/bin/node"
	for cmdline, want := range map[string]string{
		"node /srv/app/a.js":                 "P2:" + own + " low",
		"node /home/u/.npm/_npx/1/x.js":      "P2:" + own + " low",
		"node /tmp/a.js":                     "P2:script:/tmp/a.js high, P2:" + own + " low",
		"node /home/u/.config/.y/a.js --x=1": "P2:script:/home/u/.config/.y/a.js high, P2:" + own + " low",
	} {
		if got := keys(own, cmdline); got != want {
			t.Errorf("%s: got %s, want %s", cmdline, got, want)
		}
	}
	if got := keys("/run/user/1000/x", "x"); got != "P2:/run/user/1000/x high" {
		t.Errorf("program in /run/user: %s", got)
	}
	if got := keys("/run/userland/x", "x"); got != "" {
		t.Errorf("another folder: %s", got)
	}
}

// Command lines are the attacker's to choose, through the parser too.
func TestP2HostileCommandLines(t *testing.T) {
	long := strings.Repeat("a", 3900)
	row := func(exe, cmdline string) string {
		return "10\t1\t0\tx\t" + exe + "\t/\t/dev/null\t/dev/null\t/dev/null\t" + cmdline + "\n"
	}
	parse := func(rows string) []Finding {
		ps, err := collect.ParseProcesses([]byte(rows + "#END\n"))
		if err != nil {
			t.Fatal(err)
		}
		return runCheck(t, "P2", collect.Facts{Processes: ps})
	}
	a, b := parse(row("/usr/bin/bash", "bash /tmp/"+long+"1")), parse(row("/usr/bin/bash", "bash /tmp/"+long+"2"))
	if len(a) != 1 || len(b) != 1 || a[0].Key == b[0].Key || len(a[0].Key) > 200 || len(a[0].Title) > 250 {
		t.Errorf("long paths: %+.300v %+.300v", a, b)
	}
	if got := parse(row("/usr/bin/bash", "bash /tmp/a\x1b[31m\u202e.sh")); len(got) != 1 || strings.ContainsAny(got[0].Title+got[0].Key, "\x1b\u202e") {
		t.Errorf("control characters: %+v", got)
	}
	for _, exe := range []string{"/usr/bin/bash", "/usr/bin/python3", "/usr/bin/perl", "/usr/bin/php", "/usr/bin/node", "/usr/bin/lua", "/usr/bin/tclsh", "/bin/busybox", ""} {
		for _, cmdline := range []string{"", " ", "-", "--", "bash", "busybox", "busybox sh", "bash -", "bash --", "bash -o", "bash -oooo x", "php -f", "php --file", "php --file=", "node inspect",
			"node --require", "bash --rcfile", "bash --=", "bash +", "perl -I", "\u00ff\u00fe -\u00ff", "bash -\x00", "bash .. ", "bash ./", strings.Repeat("- ", 2000), strings.Repeat("-o ", 1300)} {
			for _, f := range parse(row(exe, cmdline)) {
				t.Errorf("%s %q: %+v", exe, cmdline, f)
			}
		}
	}
}

func TestP2ScriptWithASpaceInItsName(t *testing.T) {
	for _, x := range []struct{ exe, cmdline, want string }{
		{"/usr/bin/bash", "bash\x1f/tmp/a b.sh\x1f", "/tmp/a b.sh"},
		{"/usr/bin/python3", "python3\x1f-u\x1f/dev/shm/x  y.py\x1f--to\x1fz\x1f", "/dev/shm/x  y.py"},
		{"/usr/bin/bash", "bash\x1f\x1f/tmp/x\x1f", "/tmp/x"},
		{"/usr/bin/bash", "bash\x1f/opt/ok.sh\x1f/tmp/x y\x1f", ""},
		// One long argument does not hide the script in it.
		{"/usr/bin/python3", "python3 /tmp/x.py\x1f", "/tmp/x.py"},
		{"/usr/bin/bash", "bash\x1f/tmp/x.sh\x1f", "/tmp/x.sh"},
		{"/usr/bin/bash", "bash /tmp/x.sh", "/tmp/x.sh"}, // from an older version
	} {
		ps, err := collect.ParseProcesses([]byte("10\t1\t0\tx\t" + x.exe + "\t/\t\t\t\t" + x.cmdline + "\n#END\n"))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, f := range runCheck(t, "P2", collect.Facts{Processes: ps}) {
			got = f.Evidence["script"]
		}
		if got != x.want {
			t.Errorf("%q: %q, want %q", x.cmdline, got, x.want)
		}
	}
}
