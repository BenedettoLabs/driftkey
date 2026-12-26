package transport

import (
	"os"
	"strings"
	"testing"
)

func TestModuleViewScript(t *testing.T) {
	const live = " 16384 0 - Live 0x0000000000000000"
	root := t.TempDir()
	run := func(want string) {
		t.Helper()
		runScript(t, moduleViewScript, root, []string{"/proc/", "/sys/module/"}, func(t *testing.T, out string) {
			if out != want {
				t.Errorf("got %q, want %q", out, want)
			}
		})
	}
	run("#SKIP modules\n#END\n")
	write(t, root+"/proc/modules", "good"+live+"\nouter"+live+" (OE)\nhalf"+live+"\nstarting 16384 0 - Loading 0x0000000000000000 (O+)\n")
	run("#SKIP sys\n#END\n")

	write(t, root+"/proc/sys/kernel/tainted", "12288\n")
	for name, state := range map[string]string{"good": "live", "outer": "live", "rootkit": "live", "leaving": "going"} {
		write(t, root+"/sys/module/"+name+"/initstate", state+"\n")
	}
	write(t, root+"/sys/module/builtin/version", "1\n") // built into the kernel
	write(t, root+"/proc/kallsyms", "0 t a\t[good]\n0 t b\t[ghost]\n0 t c\t[bpf]\n0 t d\t[__builtin__ftrace]\n0 T [fake]\n0 T plain\n")
	want := map[string]bool{"hidden\tsys\trootkit": true, "hidden\tproc\thalf": true, "hidden\tsym\tghost": true, "taint\t12288\tOEO": true, "#END": true}
	runScript(t, moduleViewScript, root, []string{"/proc/", "/sys/module/"}, func(t *testing.T, out string) {
		lines := strings.Split(strings.TrimSpace(out), "\n")
		for _, l := range lines {
			if !want[l] {
				t.Errorf("unexpected %q", l)
			}
		}
		if len(lines) != len(want) || !strings.HasSuffix(out, "#END\n") {
			t.Errorf("got %q", out)
		}
	})
}

// A module that is being loaded or unloaded differs at the first look only.
func TestModuleViewLooksTwice(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/proc/modules", "good 16384 0 - Live 0x0\n")
	write(t, root+"/sys/module/good/initstate", "live\n")
	script := strings.Replace(moduleViewScript, "  sleep 1\n", "  printf \"late 1 0 - Live 0x0\\n\" >> /proc/modules\n", 1)
	runScript(t, script, root, []string{"/proc/", "/sys/module/"}, func(t *testing.T, out string) {
		if out != "#END\n" {
			t.Errorf("got %q", out)
		}
	})
	write(t, root+"/sys/module/late/initstate", "live\n")
	if err := os.WriteFile(root+"/proc/modules", []byte("good 16384 0 - Live 0x0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runScript(t, script, root, []string{"/proc/", "/sys/module/"}, func(t *testing.T, out string) {
		if strings.Contains(out, "hidden") {
			t.Errorf("got %q", out)
		}
	})
}
