// Command checks runs follow-up checks on lab-local, for the Windows tests.
// Usage: checks <store> <ssh config> <check=argument>...
// With "guides <scan.json>" it prints the response guide of each alert, and
// with "steps" the command line of each part of a scan.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func guides(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var r struct{ Findings []checks.Finding }
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &r); err != nil {
		return err
	}
	out := map[string]*remedy.Guide{}
	for _, f := range r.Findings {
		if g := remedy.For(f); g != nil {
			out[f.Key] = g
		}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// steps prints the command line of each part of a scan, for a host whose SSH
// shell is cmd.
func steps() error {
	for _, s := range transport.WindowsCollectors() {
		line, err := s.Line(transport.WinCmd)
		if err != nil {
			return err
		}
		fmt.Println(s.ID() + "\t" + line)
	}
	return nil
}

func main() {
	if os.Args[1] == "steps" {
		if err := steps(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if os.Args[1] == "guides" {
		if err := guides(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	st, err := store.Open(context.Background(), os.Args[1], "")
	if err != nil {
		fmt.Println("CHECK FAILED store:", err)
		os.Exit(1)
	}
	defer st.Close()
	run := scan.SSHRunner(config.Default(), st, []string{os.Args[2]})
	for _, a := range os.Args[3:] {
		id, arg, _ := strings.Cut(a, "=")
		c, err := transport.FollowUpOn(true, id, arg)
		if err != nil {
			fmt.Printf("CHECK FAILED %s: %v\n", a, err)
			continue
		}
		began := time.Now()
		res, errs := run(context.Background(), "lab-local", []transport.Command{c})
		fmt.Printf("CHECK %s (%.1f s)\n%s", a, time.Since(began).Seconds(), res[0].Stdout)
		if errs[0] != nil {
			fmt.Printf("CHECK FAILED %s: %v %s\n", a, errs[0], res[0].Stderr)
		}
	}
}
