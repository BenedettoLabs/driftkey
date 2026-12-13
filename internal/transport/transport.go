// Package transport runs allowlisted, read-only commands on a target host.
package transport

import (
	"context"
	"strings"
)

// Command is a read-only command from Driftkey's fixed allowlist.
// Its fields are unexported so a Command can only be built by the
// constructors in this package; neither the AI nor target data can
// introduce new commands.
type Command struct {
	id   string
	argv []string
	// needsRoot marks commands that see more with root (they still run without it).
	needsRoot bool
}

// ID names the command for logs and audit records.
func (c Command) ID() string { return c.id }

// String renders the command as a shell-quoted string.
func (c Command) String() string {
	parts := make([]string, len(c.argv))
	for i, a := range c.argv {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ")
}

// Result is the output of one command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	// Truncated is true when stdout hit the size limit.
	Truncated bool
}

// OSInfo describes the target.
type OSInfo struct {
	Kernel   string // e.g. "Linux"
	Hostname string
}

// Transport runs allowlisted commands on one target.
type Transport interface {
	Run(ctx context.Context, cmd Command) (Result, error)
	OS() OSInfo
	Close() error
}

// ProcessList lists every process with its parent, owner and full command line.
func ProcessList() Command {
	return Command{id: "ps", argv: []string{"ps", "-eo", "pid=,ppid=,user:32=,args="}, needsRoot: false}
}

// Uname returns the kernel name and hostname.
func Uname() Command {
	return Command{id: "uname", argv: []string{"uname", "-sn"}}
}

// sudoProbe checks for passwordless sudo without prompting.
func sudoProbe() Command {
	return Command{id: "sudo-probe", argv: []string{"sudo", "-n", "true"}}
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=,:", r))
	}) == -1 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
