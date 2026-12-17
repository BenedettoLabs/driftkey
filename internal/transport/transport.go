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
	// Root says whether commands that need root get it.
	Root bool
}

// Transport runs allowlisted commands on one target.
type Transport interface {
	Run(ctx context.Context, cmd Command) (Result, error)
	OS() OSInfo
	Close() error
}

// Processes lists every process with its parent, owner, executable, working
// directory, standard file descriptors and command line, read from /proc.
// Root sees every process; without root some fields come back empty.
func Processes() Command {
	return script("processes", processesScript, true)
}

// Sockets lists TCP and UDP sockets with the processes that own them.
func Sockets() Command {
	return script("sockets", socketsScript, true)
}

// Passwd reads the account database.
func Passwd() Command {
	return Command{id: "passwd", argv: []string{"cat", "/etc/passwd"}}
}

// CronTabs prints every system and user crontab, each under a file header.
func CronTabs() Command {
	return script("cron", cronScript, true)
}

// SystemdUnits lists service and timer unit files, plus the ExecStart lines
// of the admin-managed and per-user ones.
func SystemdUnits() Command {
	return script("systemd", systemdScript, true)
}

// AuthorizedKeys prints every account's authorized_keys files under a file header.
func AuthorizedKeys() Command {
	return script("authorized-keys", authorizedKeysScript, true)
}

// WatchedFiles prints shell startup files, /etc/ld.so.preload and the sudo
// rules with their hash, size, owner and mode.
func WatchedFiles() Command {
	return script("watched-files", watchedFilesScript, true)
}

// ProcessMemory lists processes with a debugger attached, executable
// libraries from odd places, and a preload set in their own environment.
func ProcessMemory() Command {
	return script("procmem", procmemScript, true)
}

// KernelModules reads the loaded kernel modules.
func KernelModules() Command {
	return Command{id: "modules", argv: []string{"cat", "/proc/modules"}}
}

// SUIDFiles lists set-user-id and set-group-id files.
func SUIDFiles() Command {
	return script("suid", suidScript, true)
}

// KernelRelease returns the kernel release, e.g. "6.14.0-27-generic".
func KernelRelease() Command {
	return Command{id: "uname-r", argv: []string{"uname", "-r"}}
}

// script builds a Command that runs a fixed shell script. The script text
// must be a Go constant: no runtime value is ever spliced into it.
func script(id, body string, needsRoot bool) Command {
	return Command{id: id, argv: []string{"sh", "-c", body}, needsRoot: needsRoot}
}

// UserID prints the numeric ID of the user commands run as.
func UserID() Command {
	return Command{id: "user-id", argv: []string{"id", "-u"}}
}

// OSRelease prints the distribution's name and version.
func OSRelease() Command {
	return Command{id: "os-release", argv: []string{"cat", "/etc/os-release"}}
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

// Action builds a Command from a fixed shell script that takes its values as
// positional arguments ($1, $2, ...). The values are quoted, never spliced
// into the script, and the script must be a Go constant.
//
// It is for programs that embed Driftkey and run their own reviewed scripts.
// Driftkey's dashboard, scans, checks and assistant tools never call it; a
// test (TestActionIsOnlyForEmbedders) fails if they do.
func Action(id, body string, args []string, needsRoot bool) Command {
	argv := append([]string{"sh", "-c", body, "sh"}, args...)
	return Command{id: id, argv: argv, needsRoot: needsRoot}
}
