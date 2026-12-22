package store

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Several processes opening a database that does not exist yet must all
// succeed. The test runs itself as those processes.
func TestOpenNewDatabaseFromManyProcesses(t *testing.T) {
	if path := os.Getenv("DRIFTKEY_TEST_OPEN"); path != "" {
		start, err := time.Parse(time.RFC3339Nano, os.Getenv("DRIFTKEY_TEST_AT"))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(start))
		s, err := Open(context.Background(), path, "90d")
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		return
	}
	for try := 0; try < 8; try++ {
		path := filepath.Join(t.TempDir(), "dk.db")
		at := time.Now().Add(400 * time.Millisecond).Format(time.RFC3339Nano)
		cmds := make([]*exec.Cmd, 8)
		outs := make([]chan string, len(cmds))
		for i := range cmds {
			cmds[i] = exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestOpenNewDatabaseFromManyProcesses$")
			cmds[i].Env = append(os.Environ(), "DRIFTKEY_TEST_OPEN="+path, "DRIFTKEY_TEST_AT="+at)
			outs[i] = make(chan string, 1)
			go func() {
				out, err := cmds[i].CombinedOutput()
				if err != nil {
					outs[i] <- string(out)
				} else {
					outs[i] <- ""
				}
			}()
		}
		for _, c := range outs {
			if out := <-c; out != "" {
				t.Fatalf("try %d: a process could not open the new database:\n%s", try, out)
			}
		}
	}
}
