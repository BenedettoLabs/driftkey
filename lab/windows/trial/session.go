package main

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/transport"
)

// scans is how many scans in a row the log growth is measured over. Log files
// grow in steps, so one scan says little.
const scans = 3

// sessions measures the scan as Driftkey runs it: one PowerShell that reads
// every script from standard input.
func (b *bench) sessions() {
	for _, sh := range []transport.WinShell{transport.WinCmd, transport.WinPowerShell} {
		b.shell = string(sh)
		b.test("set default shell", func() (string, any, error) { return b.switchShell(sh) })
		b.test("probe", func() (string, any, error) { return b.probe("FullLanguage") })
		if sh == transport.WinCmd {
			b.test("what stops a script on standard input", b.stdinParts)
		}
		b.session("full", scans)
		b.test("constrained: turn on", func() (string, any, error) { return "", nil, b.setLockdown(true) })
		if b.test("constrained: probe", func() (string, any, error) { return b.probe("ConstrainedLanguage") }) {
			b.session("constrained", 1)
		}
		b.test("constrained: turn off", func() (string, any, error) { return "", nil, b.setLockdown(false) })
		if sh == transport.WinCmd {
			b.test("script block logging on", func() (string, any, error) { return "", nil, b.setBlockLogging(true) })
			b.session("logged", 1)
			b.test("script block logging off", func() (string, any, error) { return "", nil, b.setBlockLogging(false) })
		}
	}
}

func (b *bench) session(mode string, times int) {
	var from map[string]uint64
	b.test(fmt.Sprintf("scan, few lines, %s, %d scans", mode, times), func() (string, any, error) {
		from = b.marks()
		lines, err := transport.WindowsLines(transport.WinShell(b.shell))
		if err != nil {
			return "", nil, err
		}
		steps := map[string]string{}
		var failed []string
		var took time.Duration
		size := 0
		for range times {
			var out []byte
			start := time.Now()
			for _, line := range lines {
				r := b.run(line, b.scan)
				out = append(out, r.Stdout...)
				if p := r.problem(); p != "" {
					failed = append(failed, p)
				}
				if len(r.Stderr) > 0 {
					steps["stderr"] = scrub(head(string(r.Stderr), 600))
				}
			}
			took, size = max(took, time.Since(start)), len(out)
			for id, s := range transport.ParseWindowsSession(out) {
				note := fmt.Sprintf("%d rows", len(s.Rows))
				if len(s.Problems) > 0 {
					note += ", problems: " + scrub(head(strings.Join(s.Problems, "; "), 300))
				}
				if s.Cut || s.Skipped > 0 {
					note += fmt.Sprintf(", cut %v, skipped %d", s.Cut, s.Skipped)
				}
				if s.Err != nil {
					note += ", " + s.Err.Error()
					failed = append(failed, id)
				}
				steps[id] = note
				if err := b.keep("raw/session-"+b.shell+"-"+mode+"/"+id+".txt", scrubRows(id, rows(s.Rows))); err != nil {
					return "", steps, err
				}
			}
		}
		note := fmt.Sprintf("slowest scan %.1f s, %d KB of output, %d processes", took.Seconds(), size>>10, len(lines))
		if len(failed) > 0 {
			slices.Sort(failed)
			return note, steps, fmt.Errorf("failed: %s", strings.Join(slices.Compact(failed), ", "))
		}
		return note, steps, nil
	})
	b.test("log growth of a session, "+mode, func() (string, any, error) {
		if from == nil {
			return "", nil, errors.New("nothing was run")
		}
		g := b.grown(from)
		per := func(l string) string {
			return fmt.Sprintf("%s %d KB in %d events", l, g[l].FileBytes>>10/int64(times), g[l].Events/times)
		}
		ops, _ := b.tool("wevtutil", "qe", logs[1], since(from[logs[1]]), "/f:xml")
		note := fmt.Sprintf("per scan: %s, %s, %s", per(logs[0]), per(logs[1]), per(logs[3]))
		data := map[string]any{"growth": g, "logged scripts": blocks(ops)}
		if kb := (g[logs[0]].FileBytes + g[logs[1]].FileBytes) >> 10 / int64(times); kb > 500 {
			return note, data, fmt.Errorf("%d KB in the PowerShell logs, over the plan's 500 KB", kb)
		}
		return note, data, nil
	})
}

// stdinParts sends growing parts of a session, to see which one never ends.
func (b *bench) stdinParts() (string, any, error) {
	line, whole := transport.WindowsSession()
	in := strings.Split(whole, "\r\n")
	res := map[string]string{}
	for name, text := range map[string]string{
		"a word":            "'DONE'\r\nexit 0\r\n",
		"a word, no exit":   "'DONE'\r\n",
		"Get-Date":          "$x=Get-Date;'DONE'\r\nexit 0\r\n",
		"a function":        "function f{'DONE'};f\r\nexit 0\r\n",
		"a block":           "&{'DONE'}\r\nexit 0\r\n",
		"if and else":       "if(1 -lt 2){&{'DONE'}}else{'no'}\r\nexit 0\r\n",
		"Get-CimInstance":   "$x=Get-CimInstance Win32_OperatingSystem;'DONE'\r\nexit 0\r\n",
		"a line of 6000":    "$x='" + strings.Repeat("x", 6000) + "';'DONE'\r\nexit 0\r\n",
		"first line":        in[0] + "\r\n'DONE'\r\nexit 0\r\n",
		"first line, blank": in[0] + "\r\n\r\n'DONE'\r\nexit 0\r\n",
		"one script":        in[0] + "\r\n" + in[1] + "\r\n'DONE'\r\nexit 0\r\n",
		"one script, blank": in[0] + "\r\n\r\n" + in[1] + "\r\n\r\n'DONE'\r\nexit 0\r\n",
	} {
		r := b.runWith(line, text, false, b.hang)
		res[name] = head(fmt.Sprintf("%.1f s, exit %d, timed out %v, %q %q", r.Took.Seconds(), r.Exit, r.TimedOut, head(string(r.Stdout), 60), head(string(r.Stderr), 200)), 400)
	}
	return "see the data", res, nil
}

// rows writes rows the way the scripts do, so scrubRows can read them.
func rows(all [][]string) string {
	var s strings.Builder
	for _, r := range all {
		for i, v := range r {
			if i > 0 {
				s.WriteByte('\t')
			}
			s.WriteString(transport.EncodeWindowsField(v))
		}
		s.WriteString("\r\n")
	}
	fmt.Fprintf(&s, "DKEND %d\r\n", len(all))
	return s.String()
}

var (
	blockID   = regexp.MustCompile(`<Data Name='ScriptBlockId'>([^<]*)<`)
	blockText = regexp.MustCompile(`(?s)<Data Name='ScriptBlockText'>(.*?)</Data>`)
	level     = regexp.MustCompile(`<Level>(\d)</Level>`)
)

// blocks lists the scripts Windows logged in full, longest first.
func blocks(out string) []string {
	type block struct {
		text  string
		chars int
	}
	found := map[string]*block{}
	for _, e := range events(out) {
		id, text := blockID.FindStringSubmatch(e), blockText.FindStringSubmatch(e)
		if id == nil || text == nil {
			continue
		}
		t := html.UnescapeString(text[1])
		x := found[id[1]]
		if x == nil {
			lv := ""
			if m := level.FindStringSubmatch(e); m != nil {
				lv = "level " + m[1] + ": "
			}
			x = &block{text: lv + scrub(head(t, 160))}
			found[id[1]] = x
		}
		x.chars += len(t)
	}
	all := make([]*block, 0, len(found))
	for _, x := range found {
		all = append(all, x)
	}
	slices.SortFunc(all, func(a, b *block) int { return b.chars - a.chars })
	var res []string
	for _, x := range all[:min(40, len(all))] {
		res = append(res, strconv.Itoa(x.chars)+" characters, "+x.text)
	}
	return res
}
