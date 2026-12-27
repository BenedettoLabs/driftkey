package transport

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// A Windows scan is one PowerShell that reads its scripts from standard
// input, one per line. Windows writes the command line of every PowerShell to
// its log about eight times, so one process per script would push older
// entries, which an investigation may need, out of that log.
//
// PowerShell runs each line as it arrives and the last one ends it, so it
// never waits for the end of its input, which old SSH servers may not pass on.

// winSessionStart sets how long scripts are started at all. With the time each
// script has, it also bounds what keeps running on the host when the
// connection breaks, which nothing there notices.
const winSessionStart = `$stop=(Get-Date).AddMinutes(8);$PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec']=60;`

// WindowsSession returns the command line of a scan, which is the same under
// every default shell, and what to send to its standard input.
func WindowsSession() (line, stdin string) {
	var b strings.Builder
	b.WriteString(winPrelude + winSessionStart + "\r\n")
	for _, s := range WindowsCollectors() {
		// The body has a scope of its own, so no variable reaches the next one.
		b.WriteString(`'` + winStep + s.id + `';$n=0;$dl=(Get-Date).AddSeconds(60);` +
			`if((Get-Date) -lt $stop){&{` + s.body + `}}else{W '!' 'cut'};'DKEND '+$n` + "\r\n")
	}
	b.WriteString("exit 0\r\n")
	return winPowerShellArgs + " -Command -", b.String()
}

const winStep = "DKSTEP "

var errNoStep = errors.New("the scan ended before this step")

// WinStep is the result of one script of a session. With an error the rows
// that did arrive are kept, but something missing from them may exist.
type WinStep struct {
	WinOutput
	Err error
}

// ParseWindowsSession splits the output of a session by script. Every script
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
