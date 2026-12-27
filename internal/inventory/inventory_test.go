package inventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

func byName(t *testing.T, text string) map[string]Row {
	t.Helper()
	rows, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Row{}
	for _, r := range rows {
		if _, ok := m[r.Host.Name]; !ok {
			m[r.Host.Name] = r
		}
	}
	return m
}

func TestParseList(t *testing.T) {
	m := byName(t, "web1\n# comment\nadmin@10.0.0.2:2222\nbad host\n")
	if h := m["web1"].Host; h.Address != "web1" || h.Port != 22 {
		t.Errorf("web1 = %+v", h)
	}
	if h := m["10.0.0.2"].Host; h.User != "admin" || h.Port != 2222 {
		t.Errorf("ip = %+v", h)
	}
	if m["bad host"].Error == "" {
		t.Error("a name with a space was accepted")
	}

	m = byName(t, "name,address,user,port,key,jump,groups\ndb,10.0.0.5,driftkey,22,~/.ssh/k,bastion,prod;db\n"+
		"db,10.0.0.6,,,,,\nx,-oProxyCommand=id,,,,,\ny,h,,99999,,,\n")
	db := m["db"]
	if db.Error != "" || db.Host.Jump != "bastion" || db.Host.IdentityFile != "~/.ssh/k" || len(db.Groups) != 2 {
		t.Errorf("db = %+v", db)
	}
	if m["x"].Error == "" || m["y"].Error == "" {
		t.Errorf("bad rows accepted: %+v %+v", m["x"], m["y"])
	}
	rows, _ := Parse([]byte("a\na\n"))
	if len(rows) != 2 || rows[1].Error == "" {
		t.Errorf("duplicate not flagged: %+v", rows)
	}
}

func TestParseAnsible(t *testing.T) {
	ini := `
[web]
web1 ansible_host=10.0.0.1
web[01:05]

[db]
db1 ansible_host=10.0.0.2 ansible_port=2200 ansible_ssh_common_args="-J bastion"

[prod:children]
web
db

[prod:vars]
ansible_user=ops

[all:vars]
ansible_user=nobody
`
	m := byName(t, ini)
	if h := m["web1"].Host; h.Address != "10.0.0.1" || h.User != "ops" {
		t.Errorf("web1 = %+v", h)
	}
	if h := m["db1"].Host; h.Port != 2200 || h.Jump != "bastion" {
		t.Errorf("db1 = %+v", h)
	}
	if strings.Join(m["web1"].Groups, ",") != "web,prod" {
		t.Errorf("groups = %v", m["web1"].Groups)
	}
	if m["web[01:05]"].Error == "" {
		t.Error("a range was accepted")
	}

	yml := `
all:
  vars:
    ansible_user: ops
  children:
    web:
      hosts:
        web1:
          ansible_host: 10.0.0.1
          ansible_port: 2201
        web2:
`
	m = byName(t, yml)
	if h := m["web1"].Host; h.Address != "10.0.0.1" || h.Port != 2201 || h.User != "ops" {
		t.Errorf("yaml web1 = %+v", h)
	}
	if h := m["web2"].Host; h.Address != "web2" || len(m["web2"].Groups) != 1 {
		t.Errorf("yaml web2 = %+v", m["web2"])
	}
}

// A long chain of parent groups is cut short for every host.
func TestParseAnsibleGroupChain(t *testing.T) {
	var b strings.Builder
	b.WriteString("[g0]\n")
	for i := 0; i < 200; i++ {
		b.WriteString("h" + strconv.Itoa(i) + "\n")
	}
	for i := 1; i < 2000; i++ {
		b.WriteString("[g" + strconv.Itoa(i) + ":children]\ng" + strconv.Itoa(i-1) + "\n")
	}
	rows, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 200 || len(rows[0].Groups) > maxHostGroups {
		t.Errorf("rows %d, groups %d", len(rows), len(rows[0].Groups))
	}
}

func TestNormalize(t *testing.T) {
	for _, h := range []store.InventoryHost{
		{Name: "-x"}, {Name: "a", Address: "b;c"}, {Name: "a", User: "a b"}, {Name: "a", IdentityFile: "relative"},
		{Name: "a", IdentityFile: "~/.ssh/k.pub"}, {Name: "a", Jump: "a"}, {Name: "a", Jump: "-oProxyCommand=x"},
	} {
		if _, err := Normalize(h); err == nil {
			t.Errorf("accepted %+v", h)
		}
	}
	h, err := Normalize(store.InventoryHost{Address: "[2001:db8::1]", Name: "v6"})
	if err != nil || h.Address != "2001:db8::1" || h.Port != 22 {
		t.Errorf("v6 = %+v, %v", h, err)
	}
}

func TestSetupScript(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	out, err := SetupScript(line+" comment'; rm -rf / #\n", "192.0.2.1, 10.0.0.0/8", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "rm -rf /") || !strings.Contains(out, `restrict,from="192.0.2.1,10.0.0.0/8" `+line+" driftkey") {
		t.Errorf("key line wrong:\n%s", out)
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("script does not parse: %s", b)
	}
	if !strings.Contains(out, "NOPASSWD: ALL") || !strings.Contains(out, "rm -f \"/usr/local/sbin/driftkey-read\"") {
		t.Error("the full setup does not allow everything, or keeps the locked program")
	}
	locked, err := SetupScript(line, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(locked, "NOPASSWD: ALL") || !strings.Contains(locked, "NOPASSWD: /usr/local/sbin/driftkey-read\"") ||
		strings.Contains(locked, "@") && regexp.MustCompile(`@[A-Z]+@`).MatchString(locked) {
		t.Errorf("locked setup:\n%s", locked)
	}
	cmd = exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(locked)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("locked script does not parse: %s", b)
	}
	for _, bad := range [][3]string{{"nonsense", "", ""}, {line, `1.1.1.1" x`, ""}, {line, "", "root"}, {line, "", "a;b"}, {line, "", "drift.key"}} {
		if _, err := SetupScript(bad[0], bad[1], bad[2], false); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestWinRMHosts(t *testing.T) {
	for _, tt := range []struct {
		h    store.InventoryHost
		port int // 0 when refused
	}{
		{store.InventoryHost{Name: "pc", Connect: "winrm", User: `CORP\Jörg Smith`, IdentityFile: "~/pw"}, 5986},
		{store.InventoryHost{Name: "pc", Connect: "WinRM-HTTP", User: "admin@corp.example", IdentityFile: "/pw"}, 5985},
		{store.InventoryHost{Name: "pc", Connect: "ssh", User: "admin"}, 22},
		{store.InventoryHost{Name: "pc", Connect: "winrm", User: "admin"}, 0},
		{store.InventoryHost{Name: "pc", Connect: "winrm", IdentityFile: "/pw"}, 0},
		{store.InventoryHost{Name: "pc", Connect: "winrm", User: "a<b", IdentityFile: "/pw"}, 0},
		{store.InventoryHost{Name: "pc", Connect: "winrm", User: "a", IdentityFile: "/pw", Jump: "web"}, 0},
		{store.InventoryHost{Name: "pc", Connect: "telnet", User: "a"}, 0},
		{store.InventoryHost{Name: "pc", User: `CORP\a`}, 0},
	} {
		h, err := Normalize(tt.h)
		if tt.port == 0 && err == nil || tt.port != 0 && (err != nil || h.Port != tt.port) {
			t.Errorf("%+v: %+v, %v", tt.h, h, err)
		}
	}
	rows, err := Parse([]byte("name,address,user,port,password_file,connect\npc,10.0.0.5,admin,,/pw,winrm\n"))
	if err != nil || rows[0].Error != "" || rows[0].Host.Connect != "winrm" || rows[0].Host.Port != 5986 {
		t.Errorf("%+v %v", rows, err)
	}
	rows, err = Parse([]byte("[win]\npc ansible_host=10.0.0.5 ansible_user=admin ansible_connection=winrm ansible_port=5985\n"))
	if err != nil || rows[0].Host.Connect != "winrm-http" || rows[0].Error == "" {
		t.Errorf("%+v %v", rows, err)
	}
}
