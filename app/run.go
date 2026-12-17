package app

import (
	"context"
	"errors"
	"strings"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// HostCommand is a fixed script for the embedding program to run on a saved
// host. Script must be a constant the program has reviewed; values go in Args
// and reach it as $1, $2, ... without being spliced into the text.
type HostCommand struct {
	ID        string
	Script    string
	Args      []string
	NeedsRoot bool
}

// HostResult is what the script printed and how it ended.
type HostResult struct {
	Stdout, Stderr string
	ExitCode       int
	Truncated      bool
}

// RunOnHost runs a script on a saved host over SSH. It trusts only host keys
// that are already pinned, so it never meets a host for the first time. The
// dashboard itself never calls it; it exists for programs that embed it and
// decide for themselves who may ask.
func (d *Dashboard) RunOnHost(ctx context.Context, host string, c HostCommand) (HostResult, error) {
	if strings.TrimSpace(host) == "" || c.ID == "" || c.Script == "" {
		return HostResult{}, errors.New("a host, an ID and a script are needed")
	}
	res, errs := d.runner(ctx, host, []transport.Command{transport.Action(c.ID, c.Script, c.Args, c.NeedsRoot)})
	if errs[0] != nil {
		return HostResult{Stdout: string(res[0].Stdout), Stderr: string(res[0].Stderr), ExitCode: res[0].ExitCode}, errs[0]
	}
	r := res[0]
	return HostResult{Stdout: string(r.Stdout), Stderr: string(r.Stderr), ExitCode: r.ExitCode, Truncated: r.Truncated}, nil
}
