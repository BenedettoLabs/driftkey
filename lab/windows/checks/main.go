// Command checks runs follow-up checks on lab-local, for the Windows tests.
// Usage: checks <store> <ssh config> <check=argument>...
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
	"github.com/BenedettoLabs/driftkey/internal/transport"
)

func main() {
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
