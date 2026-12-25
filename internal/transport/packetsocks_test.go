package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPacketSocketsScript(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	tool := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, at string) {
		if err := os.MkdirAll(filepath.Dir(root+at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, root+at); err != nil {
			t.Fatal(err)
		}
	}
	// The filters of three sockets; an unknown one and a made-up line change nothing.
	tool("ss", `printf "Netid Recv-Q\np_raw 0 0 [3]:eth0 * uid:0 ino:50 sk:1\n\tver:0 flags( running )\n\t bpf filter (3):  0x28 0 0 12, 0x15 0 1 21139, 0x06 0 0 0,\n"
printf "p_raw 0 0 [2048]:ino:51 * ino:51 sk:2\n\tbpf filter (2): 0x15 0 1 443, 0x02 0 0 21139,\np_dgr 0 0 x * ino:52\n"`)
	tool("stat", `for a; do :; done; case $a in */8/root) echo 1:9;; *) echo 1:2;; esac`)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	// By its path: the busybox shell would take its own.
	script := strings.ReplaceAll(packetSocketsScript, "stat -L", filepath.Join(bin, "stat")+" -L")

	const packetHead = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n"
	const rawHead = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
	write(t, root+"/proc/self/status", "Name:\tsh\nUid:\t0\t0\t0\t0\n")
	write(t, root+"/proc/self/fd/0", "")
	write(t, root+"/proc/7/net/packet", packetHead+
		"0000000000000000 3      3    0003   2     1 0      0      50 \n0000000000000000 3      3    0800   2     1 0      0      51 \n"+
		"0000000000000000 3      2    0806   2     1 0      0      52 \n0000000000000000 3      2    0806   2     1 0      0      0 \ngarbage\n")
	write(t, root+"/proc/7/net/raw", rawHead+"    6: 00000000:0006 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 60 2 0000000000000000 0\n")
	write(t, root+"/proc/7/net/raw6", rawHead+"  101: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   998        0 61 2 0000000000000000 0\n")
	write(t, root+"/proc/8/net/packet", packetHead+"0000000000000000 3      3    0003   2     1 0      0      70 \n")
	write(t, root+"/proc/8/net/raw", rawHead)
	for pid, comm := range map[string]string{"7": "sni\tff", "8": "other", "9": "liar"} {
		write(t, root+"/proc/"+pid+"/comm", comm+"\n")
	}
	link("/tmp/sniff (deleted)", "/proc/7/exe")
	link("net:[1]", "/proc/7/ns/net")
	link("net:[2]", "/proc/8/ns/net")
	link("net:[1]", "/proc/9/ns/net")
	link("socket:[50]", "/proc/7/fd/3")
	link("socket:[51]", "/proc/7/fd/4")
	link("socket:[60]", "/proc/7/fd/5")
	link("socket:[61]", "/proc/7/fd/6")
	link("socket:[999]", "/proc/7/fd/7")
	link("socket:[70]", "/proc/8/fd/3")
	// A file named to look like another process's socket.
	link("/x\n/proc/8/fd:\nlrwx 1 0 0 64 Dec 25 3 -> socket:[50]", "/proc/9/fd/3")

	write(t, root+"/sys/module/af_packet_diag/refcnt", "0\n")
	runScript(t, script, root, []string{"/proc/", "/sys/", "/lib/modules/"}, func(t *testing.T, out string) {
		for _, w := range []string{
			"sock\tpacket\t0003\t3\t1\t7\thost\t-\tsni ff\t/tmp/sniff (deleted)\n",
			"sock\tpacket\t0800\t2\t-\t7\t", "sock\traw\t06\t-\t-\t7\t", "sock\traw\t3A\t-\t-\t7\t",
			"sock\tpacket\t0003\t-\t-\t8\tother\t-\tother\t\n",
			"sock\tpacket\t0806\t-\t-\t0\thost\t-\t\t\n", // nobody holds it
		} {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in %q", w, out)
			}
		}
		if strings.Count(out, "sock\t") != 6 || !strings.HasSuffix(out, "\n#END\n") {
			t.Errorf("got %q", out)
		}
	})

	// A kernel that would have to load a module is not asked.
	if err := os.RemoveAll(root + "/sys"); err != nil {
		t.Fatal(err)
	}
	runScript(t, script, root, []string{"/proc/", "/sys/", "/lib/modules/"}, func(t *testing.T, out string) {
		if !strings.Contains(out, "sock\tpacket\t0003\t-\t-\t7\t") {
			t.Errorf("got %q", out)
		}
	})

	// Without root, a socket nobody seems to hold says nothing.
	write(t, root+"/proc/self/status", "Name:\tsh\nUid:\t1000\t1000\t1000\t1000\n")
	runScript(t, script, root, []string{"/proc/"}, func(t *testing.T, out string) {
		if !strings.HasPrefix(out, "#SKIP root\n") || strings.Contains(out, "\t0806\t") {
			t.Errorf("got %q", out)
		}
	})
}
