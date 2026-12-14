package transport

import (
	"strings"
	"testing"
)

func TestFollowUp(t *testing.T) {
	ok := []struct{ id, arg string }{
		{"file_info", "/tmp/.x"}, {"file_head", "/etc/cron.d/driftkey-test"}, {"file_head", "/dev/shm/.k"},
		{"dir_list", "/tmp/"}, {"process_detail", "4242"}, {"user_info", "svc-backup"}, {"user_info", "WIN$"},
		{"unit_status", "driftkey-test.service"}, {"unit_log", "getty@tty1.service"}, {"ssh_log", ""},
		{"file_info", "/home/a b/it's"},
	}
	for _, c := range ok {
		cmd, err := FollowUp(c.id, c.arg)
		if err != nil {
			t.Errorf("%s(%q): %v", c.id, c.arg, err)
			continue
		}
		if c.arg != "" && cmd.argv[len(cmd.argv)-1] != c.arg {
			t.Errorf("%s: the argument must be the last argv entry: %q", c.id, cmd.argv)
		}
		if !cmd.needsRoot || !strings.HasPrefix(cmd.ID(), "followup-") {
			t.Errorf("%s: %+v", c.id, cmd)
		}
	}
	bad := []struct{ id, arg string }{
		{"nope", ""}, {"ssh_log", "x"}, {"file_info", "tmp/x"}, {"file_info", ""}, {"file_info", "/tmp/../etc/shadow"},
		{"file_info", "/tmp/x\nrm -rf /"}, {"file_head", "/etc/shadow"}, {"file_head", "/root/.ssh/id_ed25519"},
		{"file_head", "/etc/ssh/ssh_host_rsa_key"}, {"file_head", "/proc/1/environ"}, {"file_head", "/dev/zero"},
		{"file_head", "/home/a/.aws/credentials"}, {"file_head", "/srv/app/.env"}, {"file_head", "/etc/ssl/private/x.crt"},
		{"process_detail", "0"}, {"process_detail", "12;id"}, {"process_detail", "012"}, {"process_detail", "-1"},
		{"user_info", "-rf"}, {"user_info", "a b"}, {"user_info", "$(id)"},
		{"unit_status", "x.service; id"}, {"unit_status", "-x.service"}, {"unit_status", "nginx"}, {"unit_log", `a\x.service`},
	}
	for _, c := range bad {
		if _, err := FollowUp(c.id, c.arg); err == nil {
			t.Errorf("%s(%q) was accepted", c.id, c.arg)
		}
	}
	// A file_info of a secret file is fine: it shows only metadata.
	if _, err := FollowUp("file_info", "/etc/shadow"); err != nil {
		t.Error(err)
	}
}

// The argument reaches the script as $1, shell-quoted, never inside it.
func TestFollowUpQuoting(t *testing.T) {
	cmd, err := FollowUp("file_info", "/tmp/a'b $(id)")
	if err != nil {
		t.Fatal(err)
	}
	s := cmd.String()
	if !strings.HasSuffix(s, ` driftkey-file_info '/tmp/a'\''b $(id)'`) {
		t.Errorf("command line %s", s)
	}
	for _, f := range FollowUps {
		if strings.Contains(f.script, "'") {
			t.Errorf("%s: scripts avoid single quotes", f.ID)
		}
		if f.Title == "" || f.Purpose == "" {
			t.Errorf("%s: no description", f.ID)
		}
	}
}
