package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func fileWith(steps string, n int) string {
	return fmt.Sprintf("driftkey-collect 1\nscripts %s\ntime 1798200000\npid 77\n%send %d 1798200005\n", collectSum(), steps, n)
}

func step(id string, code int, out, errs string) string {
	return fmt.Sprintf("step %s %d %d %d\n%s\n%s\n", id, code, len(out), len(errs), out, errs)
}

func zipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, s)
	w.Close()
	return b.String()
}

func TestReadCollected(t *testing.T) {
	// Output that imitates the file's own lines is only output.
	forged := "root:x:0:0\nstep user-id 0 1 0\n0\n\nend 1 1\n"
	raw := fileWith(step("uname", 0, "Linux web01\n", "")+step("user-id", 0, "0\n", "")+
		step("passwd", 3, forged, "some error")+step("from-the-future", 0, "x", ""), 4)
	for _, in := range []string{raw, zipped(raw)} {
		c, err := ReadCollected(strings.NewReader(in))
		if err != nil {
			t.Fatal(err)
		}
		tr := c.Transport()
		if os := tr.OS(); os.Hostname != "web01" || os.Kernel != "Linux" || !os.Root || c.OtherScripts {
			t.Errorf("os = %+v, other scripts = %v", os, c.OtherScripts)
		}
		r, err := tr.Run(context.Background(), Passwd())
		if err != nil || string(r.Stdout) != forged || r.ExitCode != 3 || string(r.Stderr) != "some error" {
			t.Errorf("passwd = %+v, %v", r, err)
		}
		if _, err := tr.Run(context.Background(), Processes()); err == nil {
			t.Error("a step that is not in the file answered")
		}
		if len(c.steps) != 3 {
			t.Errorf("kept %d steps, want the 3 known ones", len(c.steps))
		}
	}
}

func TestReadCollectedHostile(t *testing.T) {
	ok := step("uname", 0, "Linux web01\n", "")
	good := fileWith(ok, 1)
	var many strings.Builder
	for i := range maxCollectedStep + 1 {
		many.WriteString(step(fmt.Sprintf("x%d", i), 0, "", ""))
	}
	for name, tc := range map[string]struct{ in, want string }{
		"empty":            {"", "not a file made"},
		"one byte":         {"d", "not a file made"},
		"other file":       {"root:x:0:0:root:/root:/bin/sh\n", "not a file made"},
		"no lines":         {strings.Repeat("a", 1<<20), "not a file made"},
		"newer format":     {strings.Replace(good, "collect 1", "collect 2", 1), "format 2"},
		"format zero":      {strings.Replace(good, "collect 1", "collect 0", 1), "not a file made"},
		"twice":            {fileWith(ok+ok, 2), "twice"},
		"unknown twice":    {fileWith(step("new", 0, "", "")+step("new", 0, "", ""), 2), "twice"},
		"path as name":     {fileWith(step("../etc", 0, "", ""), 1), "not a file made"},
		"negative length":  {fileWith("step uname 0 -1 0\n\n\n", 1), "not a file made"},
		"huge length":      {fileWith("step uname 0 99999999999 0\n\n\n", 1), "too large"},
		"overflow":         {fileWith("step uname 0 99999999999999999999999 0\n\n\n", 1), "not a file made"},
		"exit code":        {fileWith("step uname 999 0 0\n\n\n", 1), "too large"},
		"length too long":  {fileWith("step uname 0 16777217 0\nabc\n\n", 1), "incomplete"},
		"length too short": {fileWith("step uname 0 2 0\nabcdef\n\n", 1), "not a file made"},
		"too many steps":   {fileWith(many.String(), maxCollectedStep+1), "too large"},
		"cut off":          {good[:len(good)-20], "incomplete"},
		"cut off zipped":   {zipped(good)[:60], "incomplete"},
		"wrong count":      {fileWith(ok, 2), "incomplete"},
		"something after":  {good + "x", "not a file made"},
		"no time":          {strings.Replace(good, "time 1798200000", "time soon", 1), "does not say when"},
		"bad pid":          {strings.Replace(good, "pid 77", "pid -1", 1), "not a file made"},
		"bad gzip":         {"\x1f\x8bnonsense that is not gzip", "damaged"},
	} {
		if _, err := ReadCollected(strings.NewReader(tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// A small file must not unpack to more than the limit.
func TestReadCollectedBomb(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	fmt.Fprintf(w, "driftkey-collect 1\nscripts x\ntime 1798200000\npid 77\n")
	for i := range 20 {
		fmt.Fprintf(w, "step unknown%d 0 %d 0\n", i, MaxOutput)
		_, _ = io.CopyN(w, zeros{}, MaxOutput)
		fmt.Fprint(w, "\n\n")
	}
	w.Close()
	if _, err := ReadCollected(&b); err != errCollectedBig {
		t.Errorf("err = %v", err)
	}
	if _, err := ReadCollected(io.MultiReader(strings.NewReader("driftkey-collect 1\n"), zeros{})); err == nil {
		t.Error("an endless file was read")
	}
}

func FuzzReadCollected(f *testing.F) {
	good := fileWith(step("uname", 0, "Linux web01\n", "")+step("user-id", 0, "0\n", "oops"), 2)
	f.Add([]byte(good))
	f.Add([]byte(zipped(good)))
	f.Add([]byte(strings.Replace(good, "uname 0 12", "uname 0 9999999", 1)))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := ReadCollected(bytes.NewReader(in))
		if err != nil {
			return
		}
		tr := c.Transport()
		for _, cmd := range collectCommands() {
			if r, err := tr.Run(context.Background(), cmd); err == nil && len(r.Stdout) > MaxOutput {
				t.Error("a step is over the limit")
			}
		}
	})
}

// A shell reading the collection script must hand each command exactly what a
// scan sends.
func TestCollectScriptMatchesScan(t *testing.T) {
	script := CollectScript("v1\nrm -rf /")
	if strings.Contains(script, "\nrm -rf") {
		t.Error("the version left its comment")
	}
	start := strings.Index(script, "\nrun uname ")
	end := strings.Index(script, "# ------------------------------------------------------- Writing")
	if start < 0 || end < start {
		t.Fatal("the steps are not where the test expects them")
	}
	dir := t.TempDir()
	// The real steps, with run and script replaced by ones that record. No
	// collector runs.
	rec := "dir=" + shellQuote(dir) + "\nrun() { n=$1; shift; printf '%s\\n' \"$*\" > \"$dir/$n.argv\"; cat > \"$dir/$n.in\"; }\n" +
		"script() { cat > \"$dir/$1.in\"; }\n" + script[start:end]
	cmd := exec.Command("sh")
	cmd.Stdin = strings.NewReader(rec)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, c := range collectCommands() {
		argv, stdin := c.sent()
		got, err := os.ReadFile(filepath.Join(dir, c.id+".in"))
		if err != nil {
			t.Error(err)
			continue
		}
		if stdin == "" {
			line, _ := os.ReadFile(filepath.Join(dir, c.id+".argv"))
			if strings.TrimSpace(string(line)) != strings.Join(argv, " ") {
				t.Errorf("%s runs %q", c.id, line)
			}
			continue
		}
		if string(got) != stdin+"\n" { // the here-document ends its last line
			t.Errorf("%s differs from the scan's script", c.id)
		}
		if strings.Contains(stdin, collectEnd) {
			t.Errorf("%s contains the end marker", c.id)
		}
		// run starts it as: sh -c runner driftkey-ID
		if strings.Join(argv, "\x00") != strings.Join([]string{"sh", "-c", runner, "driftkey-" + c.id}, "\x00") {
			t.Errorf("%s is started another way: %q", c.id, argv)
		}
	}
	if !strings.Contains(script, "runner='"+runner+"'") || strings.Contains(runner, "'") {
		t.Error("the runner is not the scan's")
	}
}
