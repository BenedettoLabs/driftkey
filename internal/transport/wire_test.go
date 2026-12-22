package transport

import (
	"os/exec"
	"strings"
	"testing"
)

func runWire(t *testing.T, line, stdin string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", "-c", line)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestScriptsAreNotOnTheCommandLine(t *testing.T) {
	follow, err := FollowUp("file_head", "/tmp/it's here")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Command{Logins(), StrayPrograms(), ProcessMemory(), SUIDFiles(), follow} {
		line, stdin := c.wire()
		if len(line) > 400 || !strings.Contains(line, "driftkey-"+strings.TrimPrefix(c.id, "followup-")) || !strings.HasPrefix(stdin, c.argv[2]) {
			t.Errorf("%s: %d characters: %s", c.id, len(line), line)
		}
	}
	if line, stdin := KernelRelease().wire(); line != "'uname' '-r'" && line != "uname -r" || stdin != "" {
		t.Errorf("a plain command changed: %q %q", line, stdin)
	}
}

func TestRunnerPassesArgumentsAndExitCode(t *testing.T) {
	c := Command{id: "followup-x", argv: []string{"sh", "-c", "a=$(cat <<\"E\"\n$1 \"q\" \\n\nE\n)\nprintf \"%s\\n\" \"$a|$1|$#\"\ncat\nexit 3\n", "driftkey-x", "it's $HOME"}}
	line, stdin := c.wire()
	out, err := runWire(t, line, stdin)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 3 || out != "$1 \"q\" \\n|it's $HOME|1\n" {
		t.Errorf("%v %q", err, out)
	}
}

func TestRunnerRefusesPartOfAScript(t *testing.T) {
	line, stdin := Command{id: "x", argv: []string{"sh", "-c", "echo one\necho two\n"}}.wire()
	for _, n := range []int{0, 9, 12, len(stdin) - 1} {
		out, err := runWire(t, line, stdin[:n])
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 97 || strings.Contains(out, "one") {
			t.Errorf("%d characters: %v %q", n, err, out)
		}
	}
}
