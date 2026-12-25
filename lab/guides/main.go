// Command guides prints the steps of one response guide as JSON. It reads a
// scan (driftkey scan --format json) on standard input and takes the key of a
// finding. lab/guides.sh runs the steps on a lab VM.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/BenedettoLabs/driftkey/internal/checks"
	"github.com/BenedettoLabs/driftkey/internal/remedy"
)

func main() {
	var scan struct {
		Findings []checks.Finding `json:"findings"`
	}
	if len(os.Args) != 2 {
		fail("usage: guides <finding key> < scan.json")
	}
	if err := json.NewDecoder(os.Stdin).Decode(&scan); err != nil {
		fail(err)
	}
	for _, f := range scan.Findings {
		if g := remedy.For(f); f.Key == os.Args[1] && g != nil {
			if err := json.NewEncoder(os.Stdout).Encode(append(g.Investigate, g.Contain...)); err != nil {
				fail(err)
			}
			return
		}
	}
	fail("no guide for " + os.Args[1])
}

func fail(v any) {
	fmt.Fprintln(os.Stderr, "guides:", v)
	os.Exit(1)
}
