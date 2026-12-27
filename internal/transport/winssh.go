package transport

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// WindowsKernel is OSInfo.Kernel of a Windows host.
const WindowsKernel = "Windows"

var errOnWindows = errors.New("this check is for Linux hosts")

// isWindowsServer reads the greeting that an SSH server sends to everyone, so
// a Linux host never gets a Windows command, nor the other way round.
func isWindowsServer(version string) bool { return strings.Contains(version, "OpenSSH_for_Windows") }

// winWhichShell prints the folder of PowerShell when that is what reads
// command lines, and itself when cmd does. Neither starts a program for it.
const winWhichShell = "echo $PSHOME"

// probeWindows learns which shell the host has, its name, and whether the login
// has the rights of an administrator.
func (s *sshTransport) probeWindows(ctx context.Context) error {
	r, err := s.sendLine(ctx, winWhichShell, "")
	if err != nil {
		return fmt.Errorf("ask for the default shell: %w", err)
	}
	switch got := strings.TrimSpace(string(r.Stdout)); {
	case got == "$PSHOME":
		s.shell = WinCmd
	case len(got) > 3 && got[1:3] == `:\` && !strings.Contains(got, "\n"):
		s.shell = WinPowerShell
	default:
		return errors.New("this Windows host has an SSH shell that Driftkey does not know: it works with cmd (the default), Windows PowerShell and PowerShell 7")
	}
	line, err := WindowsProbe().Line(s.shell)
	if err != nil {
		return err
	}
	if r, err = s.sendLine(ctx, line, ""); err != nil {
		return fmt.Errorf("start PowerShell: %w", err)
	}
	o, err := ParseWindows(r.Stdout)
	if err != nil {
		if msg := printable(strings.TrimSpace(string(r.Stderr))); msg != "" {
			err = fmt.Errorf("%w: %s", err, msg)
		}
		return fmt.Errorf("PowerShell did not answer as expected: %w", err)
	}
	s.os, s.sendWin = windowsInfo(o), s.runWindows
	return nil
}

// windowsInfo reads the rows of WindowsProbe.
func windowsInfo(o WinOutput) OSInfo {
	info := OSInfo{Kernel: WindowsKernel}
	for _, r := range o.Rows {
		if len(r) < 2 {
			continue
		}
		switch r[0] {
		case "windows":
			info.Hostname = printable(r[1])
		case "integrity":
			// High, or higher as SYSTEM has.
			info.Root = r[1] == "S-1-16-12288" || r[1] == "S-1-16-16384"
		}
	}
	return info
}

// Windows runs the scan of a Windows host. Scripts whose results did not
// arrive have an error.
func (s *sshTransport) Windows(ctx context.Context) (map[string]WinStep, error) {
	lines, err := WindowsLines(s.shell)
	if err != nil {
		return nil, err
	}
	var all []byte
	var errs []error
	for _, l := range lines {
		r, err := s.sendLine(ctx, l, "")
		// A row that was cut off must not run into the next output.
		all = append(append(all, r.Stdout...), '\n')
		if err == nil && r.Truncated {
			err = errors.New("output truncated at the size limit")
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return ParseWindowsSession(all), errors.Join(errs...)
}
