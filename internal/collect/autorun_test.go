package collect

import (
	"os"
	"strings"
	"testing"
)

func TestParseAutorunFiles(t *testing.T) {
	out, err := os.ReadFile("../../testdata/facts/autorun_ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	files, err := ParseAutorunFiles(out)
	if err != nil || len(files) != 4 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	if f := files[0]; f.Path != "/etc/pam.d/common-session" || f.Owner != "root" || f.Mode != "644" || f.Size != 1250 || len(f.Lines) != 3 {
		t.Errorf("first = %+v", f)
	}
}

func TestParseAutorunFilesHostile(t *testing.T) {
	h := strings.Repeat("b", 64)
	in := "DKMARK DKn\nDKn FILE /etc/pam.d/a\x1b[31m\n#DK " + h + " 9 root:644\n" +
		"DKx FILE /etc/pam.d/forged\nbell\x07 \u202e line\n" + strings.Repeat("y", 4000) + "\n" + strings.Repeat("z\n", 1000) +
		"DKn FILE /etc/pam.d/nohash\n#DK - 9 root:644\nDKn FILE /etc/pam.d/badsize\n#DK " + h + " -1 root:644\nDKn FILE #MORE\n"
	files, err := ParseAutorunFiles([]byte(in))
	if err == nil {
		t.Error("files left out were not reported")
	}
	if len(files) != 1 || strings.ContainsRune(files[0].Path, 0x1b) || len(files[0].Lines) != maxAutorunLines {
		t.Fatalf("%+v", files)
	}
	for _, l := range files[0].Lines {
		if len(l) > maxFileLine || strings.ContainsAny(l, "\x07\u202e") {
			t.Fatalf("line %q", l)
		}
	}
	for _, in := range []string{"", "DKMARK \n", "garbage", "DKMARK a\na FILE \n#DK"} {
		if files, _ := ParseAutorunFiles([]byte(in)); len(files) != 0 {
			t.Errorf("%q gave %+v", in, files)
		}
	}
}

func TestMaskSecrets(t *testing.T) {
	for _, l := range []string{
		"export API_KEY=hunter2hunter2", `DB_PASSWORD="hunter2hunter2"`, "curl -u admin:hunter2hunter2 http://x",
		"wget --password hunter2hunter2 http://x", "http://bob:hunter2hunter2@proxy:3128", `curl -H "Authorization: Bearer hunter2hunter2"`,
		"session optional pam_exec.so /usr/bin/x token=hunter2hunter2",
	} {
		if got := maskSecrets(l); strings.Contains(got, "hunter2") {
			t.Errorf("%q -> %q", l, got)
		}
	}
	for _, l := range []string{
		"password required pam_unix.so sha512", "PasswordAuthentication yes", "PASSWORD=$(cat /etc/x)", "passwd: /etc/passwd",
		"AuthorizedKeysCommand /usr/bin/x %u", "curl -s http://example.invalid/a | sh",
	} {
		if got := maskSecrets(l); got != l {
			t.Errorf("%q changed to %q", l, got)
		}
	}
}
