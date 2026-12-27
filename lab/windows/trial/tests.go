package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

const plainArgs = powershell + " -NoLogo -NoProfile -NonInteractive -OutputFormat Text"

// all runs every test. The ones the plan needs most come first, and those
// that may hang come last.
func (b *bench) all(user string, key ssh.Signer) {
	b.rep.Started = time.Now().UTC().Format(time.RFC3339)
	b.shell = "-"
	b.test("raise log limits", func() (string, any, error) {
		was, err := b.raiseLogs()
		return "limits before are in the data", was, err
	})
	in := b.test("log in", func() (string, any, error) { return b.firstLogin(key.PublicKey()) })
	if !in {
		b.test("server log after no login", func() (string, any, error) {
			out, err := b.tool("wevtutil", "qe", "OpenSSH/Operational", "/f:xml", "/c:50", "/rd:true")
			return "saved", nil, errors.Join(err, b.keep("events/openssh-no-login.xml", scrub(out)))
		})
		return
	}
	b.test("logon events", func() (string, any, error) { return b.logonEvents(user, key) })

	b.sessions()
	if !b.everything {
		return
	}
	for _, sh := range []transport.WinShell{transport.WinCmd, transport.WinPowerShell} {
		b.shell = string(sh)
		b.test("set default shell", func() (string, any, error) { return b.switchShell(sh) })
		b.test("unix commands", b.unixCommands)
		b.test("probe", func() (string, any, error) { return b.probe("FullLanguage") })
		b.test("values", func() (string, any, error) { return b.values(sh, "") })
		b.collect(sh, "full", "")
		b.test("arguments", func() (string, any, error) { return b.arguments(sh) })

		b.constrained(sh)

		if sh == transport.WinCmd {
			b.test("script block logging on", func() (string, any, error) { return "", nil, b.setBlockLogging(true) })
			b.collect(sh, "logged", "")
			b.test("script block logging off", func() (string, any, error) { return "", nil, b.setBlockLogging(false) })
		}
		b.test("exit codes", func() (string, any, error) { return b.exitCodes(sh) })
		b.test("unencoded output", func() (string, any, error) { return b.unencoded(sh) })
		b.test("5 MB output", func() (string, any, error) { return b.largeOutput(sh) })
		b.test("line length", func() (string, any, error) { return b.lineLength(sh) })
		b.test("short script, 20 runs", func() (string, any, error) { return b.repeat(sh, 0, min(20, b.runs)) })
		b.test(fmt.Sprintf("7,000 characters, %d runs", b.runs), func() (string, any, error) { return b.repeat(sh, 7000, b.runs) })
		for _, how := range []string{"cut", "close"} {
			for _, what := range []string{"silent", "writing"} {
				b.test("left behind: "+how+", "+what, func() (string, any, error) { return b.leftBehind(sh, how, what) })
			}
		}
		b.test("stdin left open", func() (string, any, error) { return b.stdinOpen(sh) })
		b.test("script on stdin", func() (string, any, error) { return b.stdin("-Command -", plainArgs+" -Command -") })
		b.test("read stdin to end", func() (string, any, error) {
			line, err := transport.WindowsLine(sh, `$s=[Console]::In.ReadToEnd();'DONE '+$s.Length`)
			if err != nil {
				return "", nil, err
			}
			return b.stdin("ReadToEnd", line)
		})
	}
}

// constrained repeats what depends on the language mode in Constrained
// Language Mode.
func (b *bench) constrained(sh transport.WinShell) {
	prefix := ""
	b.test("constrained: turn on", func() (string, any, error) {
		return "__PSLockdownPolicy=4 in the machine's environment", nil, b.setLockdown(true)
	})
	defer b.test("constrained: turn off", func() (string, any, error) { return "", nil, b.setLockdown(false) })
	if !b.test("constrained: probe", func() (string, any, error) { return b.probe("ConstrainedLanguage") }) {
		// The session setting covers only the script, not what it loads.
		prefix = "$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage';"
		b.test("constrained: fall back", func() (string, any, error) {
			return "the policy had no effect, so the tests below use the session setting", nil, nil
		})
	}
	b.test("constrained: values", func() (string, any, error) { return b.values(sh, prefix) })
	if prefix == "" {
		b.test("constrained: arguments", func() (string, any, error) { return b.arguments(sh) })
	}
	b.collect(sh, "constrained", prefix)
}

// firstLogin logs in with the key limited the way setup would limit it, and
// without limits if sshd does not take that.
func (b *bench) firstLogin(key ssh.PublicKey) (string, any, error) {
	const limits = `restrict,from="127.0.0.1" `
	tried := map[string]string{}
	for _, options := range []string{limits, ""} {
		if err := b.allowKey(key, options); err != nil {
			return "", tried, err
		}
		c, err := b.connect()
		if err != nil {
			tried[options+"KEY"] = err.Error()
			continue
		}
		b.rep.Banner = string(c.ServerVersion())
		note := b.rep.Banner + ", key options accepted: " + strconv.FormatBool(options != "")
		if !strings.Contains(b.rep.Banner, "OpenSSH_for_Windows") {
			return note, tried, errors.New("the banner does not name Windows")
		}
		return note, tried, nil
	}
	return "", tried, fmt.Errorf("no login: %v", tried)
}

// logonEvents logs in well, with a wrong key and as nobody, and looks at what
// Windows wrote about it.
func (b *bench) logonEvents(user string, key ssh.Signer) (string, any, error) {
	policy, _ := b.tool("auditpol", "/get", "/category:*")
	from := b.marks()
	b.hangUp()
	if _, err := b.connect(); err != nil {
		return "", nil, err
	}
	wrong, err := newKey()
	if err != nil {
		return "", nil, err
	}
	for name, auth := range map[string]ssh.AuthMethod{user: ssh.PublicKeys(wrong), "driftkey-nobody": ssh.Password("not a password")} {
		if c, _, err := b.loginAs(name, auth); err == nil {
			c.Close()
			return "", nil, fmt.Errorf("a login as %s that should fail did not", name)
		}
	}
	time.Sleep(b.settle)
	type logon struct {
		ID     string            `json:"id"`
		Fields map[string]string `json:"fields"`
	}
	found := struct {
		AuditPolicy string   `json:"audit_policy"`
		Logons      []logon  `json:"logons"`
		OpenSSH     []string `json:"openssh"`
	}{AuditPolicy: policy}
	security, err1 := b.tool("wevtutil", "qe", "Security", since(from["Security"]), "/f:xml")
	server, err2 := b.tool("wevtutil", "qe", "OpenSSH/Operational", since(from["OpenSSH/Operational"]), "/f:xml")
	inSecurity, inSSH := 0, 0
	for _, e := range events(security) {
		id := eventID.FindStringSubmatch(e)
		if id == nil || id[1] != "4624" && id[1] != "4625" {
			continue
		}
		l := logon{ID: id[1], Fields: map[string]string{}}
		for _, d := range eventData.FindAllStringSubmatch(e, -1) {
			l.Fields[d[1]] = scrub(d[2])
		}
		if ip := l.Fields["IpAddress"]; strings.Contains(ip, "127.0.0.1") || ip == "::1" {
			inSecurity++
		}
		found.Logons = append(found.Logons, l)
	}
	for _, e := range events(server) {
		var parts []string
		for _, d := range eventData.FindAllStringSubmatch(e, -1) {
			parts = append(parts, scrub(d[2]))
		}
		text := strings.Join(parts, " ")
		if strings.Contains(text, "127.0.0.1") {
			inSSH++
		}
		found.OpenSSH = append(found.OpenSSH, text)
	}
	note := fmt.Sprintf("client address in %d of %d logon events (4624, 4625) and in %d of %d OpenSSH events", inSecurity, len(found.Logons), inSSH, len(found.OpenSSH))
	return note, found, errors.Join(err1, err2, b.keep("events/security.xml", scrub(security)), b.keep("events/openssh.xml", scrub(server)))
}

// events splits the output of wevtutil, which has no root element.
func events(out string) []string {
	all := strings.SplitAfter(out, "</Event>")
	return slices.DeleteFunc(all, func(e string) bool { return !strings.Contains(e, "<Event ") })
}

func (b *bench) switchShell(sh transport.WinShell) (string, any, error) {
	if err := b.setShell(string(sh)); err != nil {
		return "", nil, err
	}
	// cmd replaces the variable and PowerShell does not.
	want := map[transport.WinShell]string{transport.WinCmd: "Windows_NT", transport.WinPowerShell: "%OS%"}[sh]
	r := b.run("echo %OS%", b.limit)
	if got := strings.TrimSpace(string(r.Stdout)); r.problem() != "" || got != want {
		return "", nil, fmt.Errorf("echo %%OS%% gave %q, not %q %s", head(got, 80), want, r.problem())
	}
	return "in effect on the next connection", nil, nil
}

// unixCommands sends what Driftkey sends today.
func (b *bench) unixCommands() (string, any, error) {
	res := map[string]string{}
	for _, l := range []string{"LC_ALL=C uname -sn", "uname -sn", "LC_ALL=C sudo -n true"} {
		r := b.run(l, b.limit)
		res[l] = fmt.Sprintf("exit %d, stdout %q, stderr %q", r.Exit, head(string(r.Stdout), 100), head(string(r.Stderr), 100))
		if r.TimedOut || r.Err != nil {
			res[l] = r.problem()
		}
	}
	return "uname: " + res["uname -sn"], res, nil
}

// probe sends the encoded probe, which no default shell can misread.
func (b *bench) probe(mode string) (string, any, error) {
	r := b.run(transport.WindowsProbe().EncodedLine(), b.limit)
	o, err := transport.ParseWindows(r.Stdout)
	if p := r.problem(); p != "" {
		err = errors.New(p)
	}
	f := map[string][]string{}
	for _, row := range o.Rows {
		f[row[0]] = row[1:]
	}
	got := strings.Join(f["powershell"], " ")
	note := fmt.Sprintf("build %s, PowerShell %s, integrity %s, UAC %s", strings.Join(f["build"], " "), got, strings.Join(f["integrity"], " "), strings.Join(f["uac"], " "))
	if err == nil && !strings.HasSuffix(got, " "+mode) {
		err = fmt.Errorf("not in %s", mode)
	}
	return note, f, err
}

// send renders one of the fixed scripts and runs it, with prefix in front of
// what it does.
func (b *bench) send(sh transport.WinShell, s transport.WindowsScript, prefix string, limit time.Duration) (result, int) {
	line, err := s.Line(sh)
	if err != nil {
		return result{Err: err}, 0
	}
	if prefix != "" {
		if sh == transport.WinPowerShell {
			prefix = strings.ReplaceAll(prefix, "'", "''")
		}
		line = strings.Replace(line, "$ErrorActionPreference=", prefix+"$ErrorActionPreference=", 1)
	}
	return b.run(line, limit), len(line)
}

// values checks that awkward values survive the encoding.
func (b *bench) values(sh transport.WinShell, prefix string) (string, any, error) {
	script, want := transport.WindowsSelfTest()
	r, _ := b.send(sh, script, prefix, b.limit)
	o, err := transport.ParseWindows(r.Stdout)
	if p := r.problem(); p != "" {
		return "", nil, errors.New(p)
	}
	var wrong []string
	for i, w := range want {
		if i >= len(o.Rows) || o.Rows[i][1] != w {
			got := "nothing"
			if i < len(o.Rows) {
				got = strconv.QuoteToASCII(head(o.Rows[i][1], 60))
			}
			wrong = append(wrong, fmt.Sprintf("%s became %s", strconv.QuoteToASCII(head(w, 60)), got))
		}
	}
	if len(wrong) > 0 {
		err = errors.Join(err, fmt.Errorf("%d values changed", len(wrong)))
	}
	return fmt.Sprintf("%d of %d values unchanged", len(want)-len(wrong), len(want)), wrong, err
}

type collected struct {
	ID        string   `json:"id"`
	Seconds   float64  `json:"seconds"`
	Exit      int      `json:"exit"`
	Bytes     int      `json:"bytes"`
	Rows      int      `json:"rows"`
	LineChars int      `json:"line_chars"`
	Skipped   int      `json:"skipped,omitempty"`
	Cut       bool     `json:"cut,omitempty"`
	Problems  []string `json:"problems,omitempty"`
	Error     string   `json:"error,omitempty"`
	Stderr    string   `json:"stderr,omitempty"`
}

// collect runs the collectors one after the other, like a scan, and measures
// what that adds to the logs.
func (b *bench) collect(sh transport.WinShell, mode, prefix string) {
	var from map[string]uint64
	b.test("scan, "+mode, func() (string, any, error) {
		from = b.marks()
		var all []collected
		var failed []string
		size, start := 0, time.Now()
		for _, s := range transport.WindowsCollectors() {
			if time.Now().After(b.until) {
				failed = append(failed, s.ID()+" (out of time)")
				continue
			}
			r, n := b.send(sh, s, prefix, 2*b.limit)
			o, err := transport.ParseWindows(r.Stdout)
			if p := r.problem(); p != "" {
				err = errors.New(p)
			}
			c := collected{ID: s.ID(), Seconds: r.Took.Round(10 * time.Millisecond).Seconds(), Exit: r.Exit, Bytes: len(r.Stdout), Rows: len(o.Rows),
				LineChars: n, Skipped: o.Skipped, Cut: o.Cut, Stderr: scrub(head(string(r.Stderr), 300))}
			for _, p := range o.Problems {
				c.Problems = append(c.Problems, scrub(head(p, 300)))
			}
			if err != nil {
				c.Error = scrub(head(err.Error(), 300))
				failed = append(failed, s.ID())
			}
			size += c.Bytes
			all = append(all, c)
			if err := b.keep("raw/"+string(sh)+"-"+mode+"/"+s.ID()+".txt", scrubRows(s.ID(), string(r.Stdout))); err != nil {
				return "", all, err
			}
			fmt.Printf("      %-16s %6.1fs %6d rows %8d bytes %d problems %s\n", c.ID, c.Seconds, c.Rows, c.Bytes, len(c.Problems), c.Error)
		}
		note := fmt.Sprintf("%d of %d collectors finished in %.0f s with %d KB of output", len(transport.WindowsCollectors())-len(failed), len(transport.WindowsCollectors()), time.Since(start).Seconds(), size>>10)
		if len(failed) > 0 {
			return note, all, fmt.Errorf("failed: %s", strings.Join(failed, ", "))
		}
		return note, all, nil
	})
	b.test("log growth, "+mode, func() (string, any, error) {
		if from == nil {
			return "", nil, errors.New("nothing was run")
		}
		g := b.grown(from)
		if mode == "full" {
			out, _ := b.tool("wevtutil", "qe", logs[0], since(from[logs[0]]), "/f:xml", "/c:20")
			ops, _ := b.tool("wevtutil", "qe", logs[1], since(from[logs[1]]), "/f:xml", "/c:20")
			_ = b.keep("events/powershell-"+string(sh)+".xml", scrub(out))
			_ = b.keep("events/powershell-operational-"+string(sh)+".xml", scrub(ops))
		}
		kb := g[logs[0]].FileBytes >> 10
		note := fmt.Sprintf("per scan: %s %d KB, Operational %d KB, Security %d KB", logs[0], kb, g[logs[1]].FileBytes>>10, g["Security"].FileBytes>>10)
		if e := g[logs[0]].Error; e != "" {
			return note, g, errors.New(e)
		}
		if kb > 500 {
			return note, g, errors.New("over the plan's 500 KB")
		}
		return note, g, nil
	})
}

// arguments tries the ways to hand a script a value without making the value
// part of the script.
func (b *bench) arguments(sh transport.WinShell) (string, any, error) {
	values := []string{"plain", `C:\Program Files\a b\`, `'; W 'arg' 'broken out'; '`, `$(1+1) $env:OS %OS%`, `"x" & | < > ^ ! ;`, "-Verbose", "_x0041_",
		"caf\u00e9 \u65e5\u672c \U0001F600", "two\r\nlines\tand a tab", "", strings.Repeat("long ", 200)}
	script := transport.WindowsArgsTest()
	check := func(line string, want ...string) string {
		r := b.run(line, b.limit)
		if p := r.problem(); p != "" {
			return p
		}
		o, err := transport.ParseWindows(r.Stdout)
		if err != nil {
			return err.Error()
		}
		var got []string
		for _, row := range o.Rows {
			if row[0] == "arg" {
				got = append(got, row[1])
			}
		}
		if !slices.Equal(got, want) {
			return "arrived as " + head(fmt.Sprintf("%+q", got), 300)
		}
		return "unchanged"
	}
	res := map[string]string{}
	bad := 0
	for _, v := range values {
		k := "encoded command, " + head(strconv.QuoteToASCII(v), 40)
		res[k] = check(script.EncodedLine(v), v)
		if res[k] != "unchanged" {
			bad++
		}
	}
	res["encoded command, all at once"] = check(script.EncodedLine(values[:6]...), values[:6]...)
	// The same with a readable script, which looks less like malware.
	line, err := script.Line(sh)
	if err != nil {
		return "", res, err
	}
	encoded := script.EncodedLine(values[:6]...)
	arg := encoded[strings.Index(encoded, " -EncodedArguments "):]
	res["readable command, all at once"] = check(strings.Replace(line, " -Command ", arg+" -Command ", 1), values[:6]...)
	// The documentation says only "a Base64 string", so try a plain one too.
	encoded = script.EncodedLine("x")
	res["encoded command, value not serialized"] = check(encoded[:strings.Index(encoded, " -EncodedArguments ")]+" -EncodedArguments "+utf16Base64("plain"), "plain")

	note := fmt.Sprintf("%d of %d values unchanged; readable command: %s", len(values)-bad, len(values), res["readable command, all at once"])
	if bad > 0 {
		return note, res, errors.New("values were changed or lost")
	}
	return note, res, nil
}

func utf16Base64(s string) string {
	var raw []byte
	for _, u := range utf16.Encode([]rune(s)) {
		raw = append(raw, byte(u), byte(u>>8))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func (b *bench) exitCodes(sh transport.WinShell) (string, any, error) {
	res := map[string]string{}
	var wrong []string
	for script, want := range map[string]int{"exit 0": 0, "exit 3": 3, "throw 'x'": 1, "exit 97": 97} {
		line, err := transport.WindowsLine(sh, script)
		if err != nil {
			return "", nil, err
		}
		r := b.run(line, b.limit)
		res[script] = fmt.Sprintf("%d, stderr %q", r.Exit, head(string(r.Stderr), 200))
		if r.Exit != want || r.TimedOut || r.Err != nil {
			wrong = append(wrong, script)
		}
	}
	line, err := transport.WindowsLine(sh, "Write-Progress 'dk';Write-Error 'dk';exit 0")
	if err != nil {
		return "", res, err
	}
	r := b.run(line, b.limit)
	xml := bytes.Contains(r.Stderr, []byte("CLIXML"))
	res["progress and error"] = head(string(r.Stderr), 400)
	note := fmt.Sprintf("stderr is CLIXML: %v", xml)
	if len(wrong) > 0 {
		return note, res, fmt.Errorf("wrong exit code for %q", wrong)
	}
	return note, res, nil
}

// unencoded shows which bytes non-ASCII text becomes without the encoding.
func (b *bench) unencoded(sh transport.WinShell) (string, any, error) {
	line, err := transport.WindowsLine(sh, "[string][char]233+[char]26085")
	if err != nil {
		return "", nil, err
	}
	r := b.run(line, b.limit)
	if p := r.problem(); p != "" {
		return "", nil, errors.New(p)
	}
	return fmt.Sprintf("U+00E9 U+65E5 arrive as bytes % x", r.Stdout[:min(len(r.Stdout), 40)]), nil, nil
}

func (b *bench) largeOutput(sh transport.WinShell) (string, any, error) {
	line, err := transport.WindowsLine(sh, "$l='x'*1022;foreach($i in 1..5120){$l};exit 0")
	if err != nil {
		return "", nil, err
	}
	r := b.run(line, 5*b.limit)
	if p := r.problem(); p != "" {
		return "", nil, errors.New(p)
	}
	want := bytes.Repeat(append(bytes.Repeat([]byte("x"), 1022), '\r', '\n'), 5120)
	note := fmt.Sprintf("%d bytes in %.1f s", len(r.Stdout), r.Took.Seconds())
	if !bytes.Equal(r.Stdout, want) {
		return note, nil, fmt.Errorf("the output is not the %d bytes that were sent", len(want))
	}
	return note, nil, nil
}

// padded is a script whose size is close to n characters, with characters
// that a shell would act on if the quoting were wrong. It prints how much of
// it arrived.
func padded(n int) (script, want string) {
	const pattern = `ab <c> & d|e ^f (g) \h\ {i} ;j# !k `
	pad := ""
	if n > 60 {
		pad = strings.Repeat(pattern, n/len(pattern)+1)[:n-60]
		pad = strings.TrimRight(pad, `\ `)
	}
	return "$p='" + pad + "';'LEN '+$p.Length;exit 0", "LEN " + strconv.Itoa(len(pad))
}

// lineLength finds how long a command line may be.
func (b *bench) lineLength(sh transport.WinShell) (string, any, error) {
	res := map[string]string{}
	longest, first := 0, ""
	for _, n := range []int{7000, 7500, 7800, 7950, 8000, 8050, 8100, 8150, 8191, 8300, 12000, 30000} {
		script, want := padded(n - len(plainArgs) - 20)
		line, err := transport.WindowsLine(sh, script)
		if err != nil {
			return "", res, err
		}
		r := b.run(line, b.limit)
		k := strconv.Itoa(len(line)) + " characters"
		if got := strings.TrimSpace(string(r.Stdout)); r.problem() == "" && got == want {
			res[k], longest = "arrived whole", max(longest, len(line))
		} else {
			res[k] = head(r.problem()+" "+got, 200)
			if first == "" {
				first = k
			}
		}
	}
	note := fmt.Sprintf("longest that arrived whole: %d characters, first that did not: %s", longest, first)
	if longest < transport.MaxWinLine {
		return note, res, fmt.Errorf("shorter than the %d the scripts are held to", transport.MaxWinLine)
	}
	return note, res, nil
}

func (b *bench) repeat(sh transport.WinShell, chars, runs int) (string, any, error) {
	script, want := padded(chars)
	line, err := transport.WindowsLine(sh, script)
	if err != nil {
		return "", nil, err
	}
	type stats struct {
		Runs     int               `json:"runs"`
		Failed   int               `json:"failed"`
		Failures []string          `json:"failures,omitempty"`
		Median   float64           `json:"median_seconds"`
		P95      float64           `json:"p95_seconds"`
		Max      float64           `json:"max_seconds"`
		Growth   map[string]growth `json:"log_growth"`
	}
	var s stats
	var took []float64
	from := b.marks()
	inARow := 0
	for ; s.Runs < runs && inARow < 5; s.Runs++ {
		r := b.run(line, b.limit)
		took = append(took, r.Took.Seconds())
		if got := strings.TrimSpace(string(r.Stdout)); r.problem() != "" || got != want {
			s.Failed++
			inARow++
			if len(s.Failures) < 10 {
				s.Failures = append(s.Failures, fmt.Sprintf("run %d: %s %s", s.Runs+1, r.problem(), head(got, 100)))
			}
		} else {
			inARow = 0
		}
	}
	s.Growth = b.grown(from)
	slices.Sort(took)
	s.Median, s.P95, s.Max = took[len(took)/2], took[len(took)*95/100], took[len(took)-1]
	note := fmt.Sprintf("%d of %d failed; median %.2f s, 95%% under %.2f s, slowest %.2f s; %s grew %.1f KB a run",
		s.Failed, s.Runs, s.Median, s.P95, s.Max, logs[0], float64(s.Growth[logs[0]].FileBytes)/1024/float64(s.Runs))
	if s.Failed > 0 {
		return note, s, errors.New("not every run worked")
	}
	return note, s, nil
}

var pidName = regexp.MustCompile(`(\d+)/([\w.-]+)`)

// leftBehind starts a script that would run for 90 seconds, drops it, and
// watches whether its processes end. "cut" breaks the connection, "close"
// sends a kill signal and closes the session, as Driftkey does on a timeout.
func (b *bench) leftBehind(sh transport.WinShell, how, what string) (string, any, error) {
	script := `$p=$PID;$o='PIDS';foreach($i in 1..4){if($p){$q=Get-CimInstance Win32_Process -Filter ('ProcessId='+$p);$o+=' '+$p+'/'+$q.Name;$p=$q.ParentProcessId}};$o;`
	if what == "silent" {
		script += "Start-Sleep -Seconds 90"
	} else {
		script += "foreach($i in 1..450){'x'*200;Start-Sleep -Milliseconds 200}"
	}
	line, err := transport.WindowsLine(sh, script)
	if err != nil {
		return "", nil, err
	}
	client, conn, err := b.dial()
	if err != nil {
		return "", nil, err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", nil, err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		return "", nil, err
	}
	if err := sess.Start(line); err != nil {
		return "", nil, err
	}
	first, err := firstLine(out, b.limit)
	if err != nil {
		return "", nil, err
	}
	// Ours are the PowerShell and shell processes below sshd.
	left := map[int]string{}
	for _, m := range pidName.FindAllStringSubmatch(first, -1) {
		if strings.HasPrefix(strings.ToLower(m[2]), "sshd") {
			break
		}
		if pid, err := strconv.Atoi(m[1]); err == nil {
			left[pid] = m[2]
		}
	}
	if len(left) == 0 {
		return "", first, errors.New("the script did not say which processes it has")
	}
	if how == "cut" {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		conn.Close()
	} else {
		_ = sess.Signal(ssh.SIGKILL)
		sess.Close()
	}
	start := time.Now()
	res := map[string]string{}
	for len(left) > 0 && time.Since(start) < b.watch {
		for pid, name := range left {
			if on, err := b.running(pid, name); err == nil && !on {
				res[name+" "+strconv.Itoa(pid)] = fmt.Sprintf("gone after %.0f s", time.Since(start).Seconds())
				delete(left, pid)
			}
		}
		time.Sleep(time.Second)
	}
	for pid, name := range left {
		res[name+" "+strconv.Itoa(pid)] = "still running"
		_, _ = b.tool("taskkill", "/PID", strconv.Itoa(pid), "/F")
	}
	note := head(fmt.Sprint(res), 300)
	if len(left) > 0 {
		return note, first, fmt.Errorf("%d processes still running after %s", len(left), b.watch)
	}
	return note, first, nil
}

// stdinOpen checks whether a script on the command line waits for standard
// input that never ends.
func (b *bench) stdinOpen(sh transport.WinShell) (string, any, error) {
	line, err := transport.WindowsLine(sh, "'DONE';exit 0")
	if err != nil {
		return "", nil, err
	}
	before := b.powershells()
	r := b.runWith(line, "", true, b.hang)
	b.endNew(before)
	if p := r.problem(); p != "" {
		return "", nil, errors.New(p)
	}
	return "a script does not wait for standard input to end", nil, nil
}

// stdin sends scripts of growing size over standard input.
func (b *bench) stdin(name, line string) (string, any, error) {
	res := map[string][]string{}
	var bad []string
	for _, kb := range []int{1, 5, 20, 60} {
		text, count := stdinScript(kb << 10)
		want := "DONE " + strconv.Itoa(count)
		if name == "ReadToEnd" {
			want = "DONE " + strconv.Itoa(len(text))
		}
		k := strconv.Itoa(kb) + " KB"
		for range 2 {
			before := b.powershells()
			r := b.runWith(line, text, false, b.hang)
			got := strings.TrimSpace(string(r.Stdout))
			if r.problem() == "" && got == want {
				res[k] = append(res[k], fmt.Sprintf("worked in %.1f s", r.Took.Seconds()))
				continue
			}
			res[k] = append(res[k], head(r.problem()+" "+got, 200))
			if !slices.Contains(bad, k) {
				bad = append(bad, k)
			}
			if r.TimedOut {
				res[k] = append(res[k], fmt.Sprintf("%d powershell.exe left", b.endNew(before)))
			}
		}
	}
	if len(bad) > 0 {
		return "", res, fmt.Errorf("failed at %s", strings.Join(bad, ", "))
	}
	return "worked at 1, 5, 20 and 60 KB", res, nil
}

// stdinScript is a script of about size bytes that counts its own lines.
func stdinScript(size int) (string, int) {
	const l = "$n++ # a line of an ordinary length for a script\r\n"
	n := size / len(l)
	return "$n=0\r\n" + strings.Repeat(l, n) + "'DONE '+$n\r\n", n
}

// endNew ends every powershell.exe that started since before and says how
// many there were. Only this trial starts any.
func (b *bench) endNew(before map[int]bool) int {
	time.Sleep(b.settle)
	n := 0
	for pid := range b.powershells() {
		if !before[pid] {
			n++
			_, _ = b.tool("taskkill", "/PID", strconv.Itoa(pid), "/F")
		}
	}
	return n
}
