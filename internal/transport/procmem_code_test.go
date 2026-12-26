package transport

import "testing"

func TestProcmemCode(t *testing.T) {
	const (
		own  = "aaaa00000000-aaaa00010000 r-xp 00000000 fd:01 100 "
		anon = "ffff80000000-ffff80010000 r-xp 00000000 00:00 0 \n"
		vdso = "ffff90000000-ffff90001000 r-xp 00000000 00:00 0 [vdso]\n"
		data = "aaaa00020000-aaaa00030000 rw-p 00000000 00:00 0 [heap]\n"
	)
	root := t.TempDir()
	for pid, p := range map[string][2]string{
		"11": {"/usr/sbin/sshd", own + "/usr/sbin/sshd\n" + vdso + data},
		"12": {"/usr/sbin/cron", own + "/usr/sbin/cron\n" + anon + vdso},
		"13": {"/usr/bin/grep", own + "/usr/bin/grep\nffff80000000-ffff80001000 rwxp 00000000 00:00 0 \nffff70000000-ffff70010000 r-xp 00000000 fd:01 7 /usr/lib/libpcre2-8.so.0.11.2\n"},
		"14": {"/opt/a b/app", "aaaa00000000-aaaa00001000 r--p 00000000 fd:01 100 /opt/a b/app\n" + anon},
		"15": {"/opt/a b/ok", own + "/opt/a b/ok\n" + anon},
		"16": {"/opt/a$b", anon}, // a name that the script cannot compare
	} {
		write(t, root+"/proc/"+pid+"/status", "Name:\tx\nTracerPid:\t0\n")
		write(t, root+"/proc/"+pid+"/environ", "")
		write(t, root+"/proc/"+pid+"/maps", p[1])
		link(t, p[0], root+"/proc/"+pid+"/exe")
	}
	want := "code\t12\trx\t64\ncode\t13\trwx,engine\t4\ncode\t14\trx,hollow\t64\ncode\t15\trx\t64\ncode\t16\trx\t64\n#END\n"
	runScript(t, procmemScript, root, []string{"/proc/"}, func(t *testing.T, out string) {
		if out != want {
			t.Errorf("got %q, want %q", out, want)
		}
	})
}
