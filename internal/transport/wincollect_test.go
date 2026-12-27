package transport

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestWindowsCollectScript(t *testing.T) {
	s := WindowsCollectScript("v1\n; evil")
	for _, step := range winCollectSteps() {
		if strings.Count(s, "Step '"+step.id+"' {\r\n"+step.body+"\r\n}") != 1 {
			t.Errorf("%s is not in the script once, as a scan runs it", step.id)
		}
	}
	if strings.Contains(s, "@") && strings.Contains(s, "@STEPS@") || strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\n") || !strings.Contains(s, "made by Driftkey v1;evil.") {
		t.Error("the script is not filled in as expected")
	}
	for i, r := range s {
		if r > '~' || r < ' ' && r != '\r' && r != '\n' {
			t.Fatalf("character %q at %d", r, i)
		}
	}
}

func TestReadWindowsCollected(t *testing.T) {
	file := func(steps ...string) string {
		b := "driftkey-collect 1\nscripts " + winCollectSum() + "\ntime 1800000000\npid 4242\n"
		for i := 0; i < len(steps); i += 2 {
			b += fmt.Sprintf("step %s 0 %d 0\n%s\n\n", steps[i], len(steps[i+1]), steps[i+1])
		}
		return b + fmt.Sprintf("end %d 1800000060\n", len(steps)/2)
	}
	c, err := ReadCollected(strings.NewReader(file("win-probe", "windows\tPC1\nintegrity\tS-1-16-12288\nDKEND 2", "win-host", "host\tPC1\nDKEND 1", "win-users", "user\ta\nDKEND 2")))
	if err != nil || c.OtherScripts {
		t.Fatal(err, c)
	}
	tr := c.Transport()
	if o := tr.OS(); o.Kernel != WindowsKernel || o.Hostname != "PC1" || !o.Root {
		t.Errorf("%+v", o)
	}
	steps, err := tr.(interface {
		Windows(context.Context) (map[string]WinStep, error)
	}).Windows(context.Background())
	if err != nil || len(steps) != len(WindowsCollectors()) || steps["win-host"].Err != nil || steps["win-users"].Err == nil || steps["win-tasks"].Err == nil {
		t.Errorf("%+v, %v", steps, err)
	}
	if _, err := tr.Run(context.Background(), Uname()); err == nil {
		t.Error("a Linux command got an answer")
	}
}
