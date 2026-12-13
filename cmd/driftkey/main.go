// Command driftkey is an agentless, on-demand host triage tool.
package main

import (
	"os"

	"github.com/BenedettoLabs/driftkey/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
