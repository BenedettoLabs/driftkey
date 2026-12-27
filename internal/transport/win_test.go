package transport

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

func allWinScripts() []WindowsScript {
	self, _ := WindowsSelfTest()
	return append(WindowsCollectors(), WindowsProbe(), WindowsArgsTest(), self)
}

// winStrings matches PowerShell's single-quoted strings.
var winStrings = regexp.MustCompile(`'(?:[^']|'')*'`)

// Cmdlets a script may use. Each one only reads.
var winCmdlets = []string{
	"ForEach-Object", "Get-Acl", "Get-AuthenticodeSignature", "Get-ChildItem", "Get-CimInstance", "Get-Content",
	"Get-Date", "Get-FileHash", "Get-Item", "Get-ItemProperty", "Get-LocalGroupMember", "Get-LocalUser",
	"Get-Process", "Get-WinEvent", "Sort-Object", "Test-Path",
}

// Types allowed in Constrained Language Mode that the scripts use.
var winTypes = []string{"char", "datetime", "int", "string"}

var winMethods = []string{"AddDays", "AddSeconds", "Replace", "Substring", "ToCharArray", "ToFileTimeUtc"}

func TestWindowsScriptRules(t *testing.T) {
	program := regexp.MustCompile(`& \(\$env:SystemRoot\+'\\System32\\(whoami\.exe'\) /groups /fo csv /nh|net\.exe'\) localgroup \$g\.Name)`)
	cmdlet := regexp.MustCompile(`\b[A-Z][A-Za-z]+-[A-Z][A-Za-z]+\b`)
	typ := regexp.MustCompile(`(?:^|[^\w\)\]\}])\[([A-Za-z][\w.]*)\]`)
	method := regexp.MustCompile(`\.(\w+)\(`)
	env := regexp.MustCompile(`\$env:(\w+)`)
	seen := map[string]bool{}
	for _, s := range allWinScripts() {
		if seen[s.ID()] || !strings.HasPrefix(s.ID(), "win-") {
			t.Errorf("bad or repeated id %q", s.ID())
		}
		seen[s.ID()] = true
		for _, sh := range []WinShell{WinCmd, WinPowerShell} {
			line, err := s.Line(sh)
			if err != nil || len(line) > MaxWinLine {
				t.Errorf("%s for %s: %d characters, %v", s.ID(), sh, len(line), err)
			}
		}
		text := s.text()
		code := program.ReplaceAllString(text, "")
		code = winStrings.ReplaceAllString(code, "''")
		if strings.ContainsAny(code, "&>`#?") {
			t.Errorf("%s calls a program, redirects or uses an alias: %s", s.ID(), code)
		}
		if err := balanced(code); err != nil {
			t.Errorf("%s: %v", s.ID(), err)
		}
		for _, c := range cmdlet.FindAllString(code, -1) {
			if !slices.Contains(winCmdlets, c) {
				t.Errorf("%s uses %s, which is not on the read-only list", s.ID(), c)
			}
		}
		for _, m := range typ.FindAllStringSubmatch(code, -1) {
			if !slices.Contains(winTypes, m[1]) {
				t.Errorf("%s uses the type %s", s.ID(), m[1])
			}
		}
		for _, m := range method.FindAllStringSubmatch(code, -1) {
			if !slices.Contains(winMethods, m[1]) {
				t.Errorf("%s calls the method %s", s.ID(), m[1])
			}
		}
		for _, m := range env.FindAllStringSubmatch(code, -1) {
			if !slices.Contains([]string{"SystemRoot", "ProgramData", "COMPUTERNAME"}, m[1]) {
				t.Errorf("%s reads $env:%s", s.ID(), m[1])
			}
		}
	}
	if n := len(WindowsProbe().EncodedLine()); n > MaxWinLine {
		t.Errorf("the encoded probe has %d characters", n)
	}
}

func balanced(code string) error {
	var open []rune
	pair := map[rune]rune{')': '(', ']': '[', '}': '{'}
	for i, r := range code {
		switch r {
		case '(', '[', '{':
			open = append(open, r)
		case ')', ']', '}':
			if len(open) == 0 || open[len(open)-1] != pair[r] {
				return fmt.Errorf("unexpected %c at ...%s", r, code[max(0, i-60):i+1])
			}
			open = open[:len(open)-1]
		}
	}
	if len(open) > 0 || strings.Count(code, "'")%2 != 0 {
		return fmt.Errorf("something is left open: %q", open)
	}
	return nil
}

// splitWindows splits a command line into arguments the way the C runtime of
// powershell.exe does.
func splitWindows(s string) []string {
	var args []string
	var cur strings.Builder
	in, any := false, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			n := 0
			for i < len(s) && s[i] == '\\' {
				n, i = n+1, i+1
			}
			any = true
			if i < len(s) && s[i] == '"' {
				cur.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					cur.WriteByte('"')
				} else {
					i--
				}
			} else {
				cur.WriteString(strings.Repeat(`\`, n))
				i--
			}
		case c == '"':
			in, any = !in, true
		case c == ' ' && !in:
			if any {
				args = append(args, cur.String())
			}
			cur.Reset()
			any = false
		default:
			cur.WriteByte(c)
			any = true
		}
	}
	if any {
		args = append(args, cur.String())
	}
	return args
}

func TestWindowsQuotingRoundTrip(t *testing.T) {
	scripts := []string{`W 'a b' '\'`, `'it''s';$x='<>|&^()!'`, `'a\'+'b\\'+'c'`}
	for _, s := range allWinScripts() {
		scripts = append(scripts, s.text())
	}
	for _, s := range scripts {
		line, err := WindowsLine(WinCmd, s)
		if err != nil {
			t.Fatal(err)
		}
		// sshd runs cmd.exe /c "<line>", and cmd drops the outer quotes.
		args := splitWindows(line)
		if args[0] != winPowerShellExe || args[len(args)-1] != s || args[len(args)-2] != "-Command" {
			t.Errorf("cmd changed %.80q to %.80q", s, args[len(args)-1])
		}

		line, err = WindowsLine(WinPowerShell, s)
		if err != nil {
			t.Fatal(err)
		}
		// sshd escapes the line for the outer PowerShell, which reads one
		// single-quoted string and passes it on between double quotes.
		q := winStrings.FindString(line)
		if inner := strings.ReplaceAll(q[1:len(q)-1], "''", "'"); inner != s {
			t.Errorf("powershell changed %.80q to %.80q", s, inner)
		}
		if !strings.HasSuffix(line, q+"; exit $LASTEXITCODE") {
			t.Errorf("text after the script: %q", line[len(line)-40:])
		}
	}
	for _, s := range []string{"", `a "b"`, "%PATH%", "a\nb", "a\tb", "é", "‘", `a\`, "a\x00"} {
		if line, err := WindowsLine(WinCmd, s); err == nil {
			t.Errorf("%q was accepted: %s", s, line)
		}
	}
	if _, err := WindowsLine("bash", "a"); err == nil {
		t.Error("an unknown shell was accepted")
	}
}

func TestWindowsEncodedLine(t *testing.T) {
	want := []string{"", `C:\a b\`, `'; exit 9 #`, `$(1+1) %OS% "x" & <y>`, "_x0041_ a\r\nb\x01", "日本 \U0001F600"}
	line := WindowsEncodedLine("$args", want...)
	if strings.ContainsAny(line, "\"'%&|<>^;$`()") {
		t.Errorf("a shell could change %s", line)
	}
	f := strings.Fields(line)
	raw, err := base64.StdEncoding.DecodeString(f[len(f)-1])
	if err != nil {
		t.Fatal(err)
	}
	var units []uint16
	for i := 0; i < len(raw); i += 2 {
		units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	var doc struct {
		Values []string `xml:"Obj>LST>S"`
	}
	if err := xml.Unmarshal([]byte(string(utf16.Decode(units))), &doc); err != nil {
		t.Fatal(err)
	}
	esc := regexp.MustCompile(`_x([0-9A-F]{4})_`)
	for i, v := range doc.Values {
		doc.Values[i] = esc.ReplaceAllStringFunc(v, func(m string) string {
			var r rune
			fmt.Sscanf(m, "_x%04X_", &r)
			return string(r)
		})
	}
	if !slices.Equal(doc.Values, want) {
		t.Errorf("got %q", doc.Values)
	}
}

func TestParseWindows(t *testing.T) {
	evil := "a\r\nDKEND 0\tb\\u0041\x1b[2J\u202e\U0001F600"
	out := "\xef\xbb\xbfproc\t1\t" + EncodeWindowsField(evil) + "\r\nproc\t2\t\r\n!\tNoAccess\tdenied\r\n!\tcut\r\nDKEND 4\r\n"
	o, err := ParseWindows([]byte(out))
	if err != nil || len(o.Rows) != 2 || o.Rows[0][2] != evil || o.Rows[1][2] != "" || !o.Cut || o.Skipped != 0 ||
		!slices.Equal(o.Problems, []string{"NoAccess: denied"}) {
		t.Errorf("%v %+v", err, o)
	}
	if o, err := ParseWindows([]byte("f\t\\ud83d.exe\nDKEND 1\n")); err != nil || o.Rows[0][1] != "\ufffd.exe" {
		t.Errorf("half a pair: %v %+v", err, o)
	}
	for name, c := range map[string]struct {
		out  string
		rows int
	}{
		"empty":           {"", 0},
		"cut off":         {"a\tb\na\tc\n", 2},
		"cut in the end":  {"a\tb\nDKEND", 1},
		"row lost":        {"a\tb\nDKEND 2\n", 1},
		"broken row":      {"a\tb\nx\t\\q\nDKEND 2\n", 1},
		"raw byte":        {"a\t\xe9\nDKEND 1\n", 0},
		"noise":           {"Welcome\na\tb\nDKEND 2\n", 1},
		"after the end":   {"a\tb\nDKEND 1\na\tc\n", 1},
		"negative":        {"DKEND -1\n", 0},
		"end with fields": {"DKEND 1\tx\n", 1},
	} {
		if o, err := ParseWindows([]byte(c.out)); err == nil || len(o.Rows) != c.rows {
			t.Errorf("%s: %v, %d rows", name, err, len(o.Rows))
		}
	}
	// A login message is not a row, and does not hide the real ones.
	if o, err := ParseWindows([]byte("Welcome\na\tb\nDKEND 1\n")); err != nil || o.Skipped != 1 || len(o.Rows) != 1 {
		t.Errorf("banner: %v %+v", err, o)
	}
}

func FuzzWinFieldRoundTrip(f *testing.F) {
	for _, s := range []string{"", `C:\Users\a b`, "\t\r\n\x00", `\u0041`, "é日\U0001F600\u202e"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !utf8.ValidString(s) {
			t.Skip()
		}
		enc := EncodeWindowsField(s)
		if got, ok := decodeWinField(enc); !ok || got != s {
			t.Errorf("%q came back as %q", s, got)
		}
		o, err := ParseWindows([]byte("k\t" + enc + "\nDKEND 1\n"))
		if err != nil || len(o.Rows) != 1 || len(o.Rows[0]) != 2 || o.Rows[0][1] != s {
			t.Errorf("%q broke its row: %v %q", s, err, o.Rows)
		}
	})
}

func FuzzParseWindows(f *testing.F) {
	for _, s := range []string{"a\tb\r\nDKEND 1\r\n", "!\tcut\nDKEND 1", "a\t\\ud83d\\ude00\nDKEND 1", "\\u", "DKEND 9"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		o, _ := ParseWindows(b)
		for _, r := range o.Rows {
			if len(r) < 2 || r[0] == "" {
				t.Errorf("bad row %q", r)
			}
			for _, v := range r {
				if !utf8.ValidString(v) {
					t.Errorf("not UTF-8: %q", v)
				}
			}
		}
	})
}

func TestWindowsSession(t *testing.T) {
	line, in := WindowsSession()
	if strings.ContainsAny(line, "\"'%&|<>^;$`()") || !strings.HasSuffix(line, " -Command -") {
		t.Errorf("a shell could change %s", line)
	}
	lines := strings.Split(strings.TrimSuffix(in, "\r\n"), "\r\n")
	if n := len(WindowsCollectors()); len(lines) != n+2 || lines[n+1] != "exit 0" {
		t.Fatalf("%d lines for %d scripts, the last %q", len(lines), n, lines[len(lines)-1])
	}
	for i, l := range lines {
		// PowerShell waits for more when a line leaves something open.
		if err := balanced(winStrings.ReplaceAllString(l, "''")); err != nil {
			t.Errorf("line %d: %v", i, err)
		}
		if strings.Trim(l, "\t") != l || strings.ContainsFunc(l, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("line %d is not plain text", i)
		}
	}
	if len(in) > 60<<10 {
		t.Errorf("%d characters, more than was tried on standard input", len(in))
	}
}

func TestParseWindowsSession(t *testing.T) {
	ids := WindowsCollectors()
	a, b, c := ids[0].ID(), ids[1].ID(), ids[2].ID()
	out := "Welcome\r\nDKSTEP " + a + "\r\nx\t1\r\nDKSTEP " + b + "\t2\r\nDKEND 2\r\n" + // a row that tries to look like a step
		"DKSTEP " + b + "\r\nx\t1\r\n" + // stopped by an error
		"DKSTEP win-unknown\r\nx\t1\r\nDKEND 1\r\n" +
		"DKSTEP " + c + "\r\nDKEND 0\r\n"
	got := ParseWindowsSession([]byte(out))
	if len(got) != len(ids) {
		t.Errorf("%d results for %d scripts", len(got), len(ids))
	}
	if s := got[a]; s.Err != nil || len(s.Rows) != 2 {
		t.Errorf("%s: %+v", a, s)
	}
	if s := got[b]; s.Err == nil || len(s.Rows) != 1 {
		t.Errorf("a script that did not finish: %+v", s)
	}
	if s := got[c]; s.Err != nil || len(s.Rows) != 0 {
		t.Errorf("an empty result: %+v", s)
	}
	if s := got[ids[3].ID()]; s.Err == nil {
		t.Error("a script that never ran has no error")
	}
	if s := ParseWindowsSession([]byte(out + "DKSTEP " + a + "\nDKEND 0\n"))[a]; s.Err == nil || len(s.Rows) != 0 {
		t.Errorf("a repeated step: %+v", s)
	}
}

func FuzzParseWindowsSession(f *testing.F) {
	f.Add([]byte("DKSTEP win-host\r\nhost\tx\r\nDKEND 1\r\nDKSTEP win-users"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n := len(ParseWindowsSession(b)); n != len(WindowsCollectors()) {
			t.Errorf("%d results", n)
		}
	})
}

func TestWindowsLines(t *testing.T) {
	for _, sh := range []WinShell{WinCmd, WinPowerShell} {
		lines, err := WindowsLines(sh)
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(lines, "\n")
		for _, s := range WindowsCollectors() {
			if n := strings.Count(all, winStep+s.ID()+"'"); n != 1 {
				t.Errorf("%s: %s is there %d times", sh, s.ID(), n)
			}
		}
		for _, l := range lines {
			if len(l) > MaxWinLine {
				t.Errorf("%s: a line of %d characters", sh, len(l))
			}
		}
		if len(lines) > 4 {
			t.Errorf("%s: %d processes for one scan", sh, len(lines))
		}
		t.Logf("%s: %d lines, %d characters", sh, len(lines), len(all))
	}
}
