package transport

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// session is what scans over SSH and of this computer share: finding out
// what the host is and how to get root, and running commands that way.
type session struct {
	// send runs one command line with that standard input. A command that ran
	// and failed is a Result with its exit code, not an error.
	send func(ctx context.Context, id string, argv []string, stdin string) (Result, error)
	// sendWin runs a follow-up check of a Windows host; nil on others.
	sendWin func(ctx context.Context, w winCommand) (Result, error)
	useSudo bool
	os      OSInfo
	// locked holds the scripts a locked host runs as root; nil on others.
	locked map[string]bool
}

// probe learns the host's name and kernel and whether root is to be had.
// sudo is "auto", "always" or "never".
func (s *session) probe(ctx context.Context, sudo string) error {
	if sudo == "always" || sudo == "auto" {
		// Asked first: on a locked host, trying sudo with anything else is
		// refused and written to the log on every scan.
		if r, err := s.run(ctx, lockedHere(), false); err == nil && r.ExitCode == 0 {
			if r, err := s.run(ctx, lockedList(), false); err == nil && r.ExitCode == 0 {
				s.useSudo, s.locked = true, parseLockedList(string(r.Stdout))
			}
		}
	}
	switch {
	case s.useSudo:
	case sudo == "always":
		s.useSudo = true
	case sudo == "auto":
		r, err := s.run(ctx, sudoProbe(), false)
		s.useSudo = err == nil && r.ExitCode == 0
	}

	r, err := s.Run(ctx, Uname())
	if err != nil {
		return err
	}
	s.os = unameInfo(r.Stdout)
	s.os.Root = s.useSudo
	if !s.useSudo {
		if r, err := s.run(ctx, UserID(), false); err == nil && strings.TrimSpace(string(r.Stdout)) == "0" {
			s.os.Root = true
		}
	}
	return nil
}

// unameInfo reads the output of Uname.
func unameInfo(out []byte) OSInfo {
	if f := strings.Fields(string(out)); len(f) >= 2 {
		return OSInfo{Kernel: printable(f[0]), Hostname: printable(f[1])}
	}
	return OSInfo{}
}

func (s *session) OS() OSInfo { return s.os }

func (s *session) Run(ctx context.Context, cmd Command) (Result, error) {
	return s.run(ctx, cmd, s.useSudo && cmd.needsRoot)
}

func (s *session) run(ctx context.Context, cmd Command, sudo bool) (Result, error) {
	if cmd.win != nil {
		if s.sendWin == nil {
			return Result{}, fmt.Errorf("%s: %w", cmd.id, errNotWindows)
		}
		return s.sendWin(ctx, *cmd.win)
	}
	argv, stdin := cmd.sent()
	if sudo && s.locked != nil {
		var err error
		if argv, stdin, err = cmd.lockedSent(s.locked); err != nil {
			return Result{}, err
		}
	} else if sudo {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	res, err := s.send(ctx, cmd.id, argv, stdin)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return Result{}, err
	}
	if err != nil {
		return res, fmt.Errorf("%s: %w", cmd.id, err)
	}
	if sudo && s.locked != nil && res.ExitCode == refusedExit {
		return res, fmt.Errorf("%s: the host's locked setup refused it: %s", cmd.id, printable(string(res.Stderr)))
	}
	return res, nil
}
