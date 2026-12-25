package transport

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
)

// WinShell is the default shell of a Windows SSH server, which reads the
// command line before the program it names does.
type WinShell string

const (
	WinCmd        WinShell = "cmd"
	WinPowerShell WinShell = "powershell"
)

// winPowerShellExe is Windows PowerShell 5.1, which every supported Windows
// has. The full path keeps a planted powershell.exe elsewhere from running.
const winPowerShellExe = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

const winPowerShellArgs = winPowerShellExe + " -NoLogo -NoProfile -NonInteractive -OutputFormat Text"

// MaxWinLine is the longest rendered command line Driftkey sends. cmd.exe
// stops at 8,191 characters, and sshd puts its own path in front.
const MaxWinLine = 7500

// WindowsLine renders a script as the command line for a host whose default
// shell is shell. It only makes text: running it still takes a Command. It
// refuses what the quoting cannot carry unchanged.
func WindowsLine(shell WinShell, script string) (string, error) {
	if err := checkWinQuotable(script); err != nil {
		return "", err
	}
	switch shell {
	case WinCmd:
		// Between double quotes cmd leaves everything but % and " alone.
		return winPowerShellArgs + ` -Command "` + script + `"`, nil
	case WinPowerShell:
		// A shell that is itself PowerShell turns every failure of its child
		// into exit code 1 unless it is told to pass the code on.
		return winPowerShellArgs + " -Command '" + strings.ReplaceAll(script, "'", "''") + "'; exit $LASTEXITCODE", nil
	}
	return "", fmt.Errorf("no quoting rules for the shell %q", shell)
}

// checkWinQuotable reports the first thing in script that cmd, PowerShell or
// the way Windows splits a command line would change.
func checkWinQuotable(script string) error {
	if script == "" {
		return fmt.Errorf("empty script")
	}
	for i, r := range script {
		if r == '"' || r == '%' || r < ' ' || r > '~' {
			return fmt.Errorf("character %q at %d cannot be sent safely", r, i)
		}
	}
	if strings.HasSuffix(script, `\`) {
		return fmt.Errorf("a script cannot end in a backslash, which would escape the closing quote")
	}
	return nil
}

// WindowsEncodedLine renders a script for a shell that is not known yet: the
// line has no character that any shell treats specially. With args it adds
// them as -EncodedArguments, which the script reads as $args, so a value is
// never part of the script.
func WindowsEncodedLine(script string, args ...string) string {
	line := winPowerShellArgs + " -EncodedCommand " + utf16Base64(script)
	if len(args) > 0 {
		line += " -EncodedArguments " + utf16Base64(cliXML(args))
	}
	return line
}

func utf16Base64(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// cliXML writes args as the serialized list PowerShell expects.
func cliXML(args []string) string {
	var b strings.Builder
	b.WriteString(`<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj RefId="0"><TN RefId="0"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST>`)
	for _, a := range args {
		b.WriteString("<S>")
		writeCLIString(&b, a)
		b.WriteString("</S>")
	}
	b.WriteString("</LST></Obj></Objs>")
	return b.String()
}

// writeCLIString escapes a string for CLIXML. Characters XML cannot hold are
// written _xHHHH_, so a value that already looks like that has its
// underscore escaped.
func writeCLIString(b *strings.Builder, s string) {
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '_' && i+1 < len(rs) && (rs[i+1] == 'x' || rs[i+1] == 'X'):
			b.WriteString("_x005F_")
		case r < ' ' || r >= 0x7f && r <= 0x9f || r == 0xfffe || r == 0xffff:
			fmt.Fprintf(b, "_x%04X_", r)
		default:
			b.WriteRune(r)
		}
	}
}
