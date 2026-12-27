package transport

import (
	"bytes"
	"errors"
	"fmt"
)

// A Windows scan is as few PowerShell processes as its scripts fit in. Windows
// writes the command line of every PowerShell to its log about eight times, so
// one process per script would push older entries, which an investigation may
// need, out of that log. Sending the scripts over standard input instead,
// which would log less still, hung on every Windows it was tried on.

// winSessionStart sets how long scripts are started at all. With the time each
// script has, it also bounds what keeps running on the host when the
// connection breaks, which nothing there notices.
const winSessionStart = `$stop=(Get-Date).AddMinutes(8);$PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec']=60;`

// step is the script as a part of a longer one. The body has a scope of its
// own, so no variable reaches the next one.
func (s WindowsScript) step() string {
	return `'` + winStep + s.id + `';$n=0;$dl=(Get-Date).AddSeconds(60);` +
		`if((Get-Date) -lt $stop){&{` + s.body + `}}else{W '!' 'cut'};'DKEND '+$n;`
}

// WindowsLines returns the command lines of a scan for a default shell, with
// as many scripts in each as fit. Their outputs, one after the other, are
// what ParseWindowsSession reads.
func WindowsLines(shell WinShell) ([]string, error) {
	var lines []string
	start := winPrelude + winSessionStart
	text, last := start, ""
	for _, s := range WindowsCollectors() {
		line, err := WindowsLine(shell, text+s.step()+"exit 0")
		if err != nil {
			return nil, err
		}
		if len(line) > MaxWinLine {
			if last == "" {
				return nil, fmt.Errorf("%s does not fit on a command line", s.id)
			}
			lines = append(lines, last)
			text = start
			if line, err = WindowsLine(shell, text+s.step()+"exit 0"); err != nil {
				return nil, err
			}
			if len(line) > MaxWinLine {
				return nil, fmt.Errorf("%s does not fit on a command line", s.id)
			}
		}
		text, last = text+s.step(), line
	}
	return append(lines, last), nil
}

const winStep = "DKSTEP "

var errNoStep = errors.New("the scan ended before this step")

// WinStep is the result of one script of a scan. With an error the rows
// that did arrive are kept, but something missing from them may exist.
type WinStep struct {
	WinOutput
	Err error
}

// ParseWindowsSession splits the output of a scan by script. Every script
// is in the result, also one that never ran.
func ParseWindowsSession(out []byte) map[string]WinStep {
	res := map[string]WinStep{}
	for _, s := range WindowsCollectors() {
		res[s.id] = WinStep{Err: errNoStep}
	}
	seen := map[string]bool{}
	id, from := "", 0
	finish := func(to int) {
		if _, known := res[id]; !known {
			return
		}
		if seen[id] {
			res[id] = WinStep{Err: fmt.Errorf("%s came twice", id)}
			return
		}
		seen[id] = true
		o, err := ParseWindows(out[from:to])
		res[id] = WinStep{o, err}
	}
	for at := 0; at < len(out); {
		end := len(out)
		if i := bytes.IndexByte(out[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		line := bytes.TrimRight(bytes.TrimPrefix(out[at:end], utf8BOM), "\r\n")
		// No row can look like this: every row has a tab.
		if name, ok := bytes.CutPrefix(line, []byte(winStep)); ok && !bytes.Contains(name, []byte("\t")) {
			finish(at)
			id, from = string(name), end
		}
		at = end
	}
	finish(len(out))
	return res
}
