package transport

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWindowsFollowUps(t *testing.T) {
	arg := map[string]string{ArgPath: `C:\a\b.exe`, ArgDir: `C:\a`, ArgPID: "4242", ArgUser: "eve", ArgUnit: "Spooler", ArgTask: `\a\b`}
	for _, f := range FollowUps {
		c, err := FollowUpOn(true, f.ID, arg[f.Arg])
		if err != nil {
			t.Errorf("%s: %v", f.ID, err)
			continue
		}
		if f.Arg != "" && c.win.arg != arg[f.Arg] || strings.Contains(c.win.script.text(), arg[f.Arg]) && f.Arg != "" {
			t.Errorf("%s: the argument belongs beside the script", f.ID)
		}
		if _, err := FollowUp(f.ID, arg[f.Arg]); f.OS != "" && !errors.Is(err, errNotWindows) {
			t.Errorf("%s was built for a Linux host: %v", f.ID, err)
		}
		// Every name that a check accepts has to fit, also in letters that
		// take the most room.
		long := *c.win
		if f.Arg == ArgPath || f.Arg == ArgDir {
			long.arg = `C:\` + strings.Repeat("a", 397)
		}
		if n := len(long.line()); n > MaxWinLine {
			t.Errorf("%s takes %d characters", f.ID, n)
		}
	}
}

func TestWindowsFollowUpArguments(t *testing.T) {
	ok := []struct{ id, arg string }{
		{"file_info", `C:\Users\Public\it's $(x) 日本.exe`}, {"file_info", `C:\Windows\System32\config\SAM`}, {"dir_list", `D:\x`}, {"user_info", `HOST\eve smith`},
		{"user_info", `NT AUTHORITY\SYSTEM`}, {"unit_status", "a b$c"}, {"task_info", `\Microsoft\Windows\x y`}, {"process_detail", "1"},
	}
	for _, c := range ok {
		if _, err := FollowUpOn(true, c.id, c.arg); err != nil {
			t.Errorf("%s(%q): %v", c.id, c.arg, err)
		}
	}
	bad := []struct{ id, arg string }{
		{"nope", ""}, {"file_info", ""}, {"file_info", `\\server\share\x`}, {"file_info", `C:\a\..\b`}, {"file_info", `C:\a\.\b`}, {"file_info", `C:\a\b.`}, {"file_info", `C:\a \b`},
		{"file_info", `C:\a:stream`}, {"file_info", `C:\a\\b`}, {"file_info", `C:/a`}, {"file_info", `C:\a*`}, {"file_info", "C:\\a\nb"}, {"file_info", `\\?\C:\a`}, {"file_info", `/etc/passwd`},
		{"file_head", `C:\Windows\System32\config\x`}, {"file_head", `C:\Users\a\.aws\credentials`}, {"file_head", `C:\Users\a\.ssh\id_ed25519`}, {"file_head", `C:\ProgramData\ssh\ssh_host_rsa_key`},
		{"file_head", `C:\Users\A\CREDEN~1`}, {"file_head", `C:\inetpub\Web.config`}, {"user_info", `a"b`}, {"user_info", `a\b\c`}, {"user_info", "a/b"}, {"unit_status", `a\b`}, {"task_info", "x"},
		{"task_info", "\\a\"b"}, {"process_detail", "x"}, {"ssh_log", "x"},
	}
	for _, c := range bad {
		if _, err := FollowUpOn(true, c.id, c.arg); err == nil {
			t.Errorf("%s(%q) was accepted", c.id, c.arg)
		}
	}
	c, err := FollowUpOn(true, "file_info", `C:\Windows\System32\config\SAM`)
	if err != nil || strings.Contains(c.win.script.text(), "Encoding Byte") {
		t.Errorf("file_info shows bytes of a secret file: %v", err)
	}
}

func TestFollowUpOnTheWrongSystem(t *testing.T) {
	s := &session{send: func(context.Context, string, []string, string) (Result, error) { return Result{}, nil }}
	c, _ := FollowUpOn(true, "ssh_log", "")
	if _, err := s.Run(context.Background(), c); !errors.Is(err, errNotWindows) {
		t.Errorf("a Windows check on a Linux host: %v", err)
	}
}

func TestWindowsText(t *testing.T) {
	got := winText(WinOutput{Rows: [][]string{{"parent", "5", "a\r\nparent: 6", ""}, {"text", "x\ty\nz"}, {"empty", ""}}, Problems: []string{"cut\nparent: 7"}})
	if want := "parent: 5 | a  parent: 6\nx\ty z\nnote: cut parent: 7\n"; got != want {
		t.Errorf("%q", got)
	}
}
