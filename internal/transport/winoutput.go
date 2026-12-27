package transport

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// WinOutput is what a Windows script printed.
type WinOutput struct {
	// Rows are the decoded fields of each row. The first field is the kind of
	// row, which the script sets. The others may come from an attacker and
	// still need clean.
	Rows [][]string
	// Problems are what the script reported about itself, such as a source it
	// could not read.
	Problems []string
	// Cut is true when the script stopped at its own time limit.
	Cut bool
	// Skipped counts lines that are not valid output.
	Skipped int
}

// maxWinRows bounds how many rows are kept from one script.
const maxWinRows = 100_000

var utf8BOM = []byte("\xef\xbb\xbf")

// ParseWindows reads the output of a Windows script: rows of tab-separated
// ASCII fields and a last line "DKEND <rows>". With an error the rows that did
// arrive are still returned, but something missing from them may exist on the
// host.
func ParseWindows(out []byte) (WinOutput, error) {
	var o WinOutput
	seen, want, ended := 0, 0, false
	out = bytes.TrimPrefix(out, utf8BOM)
	for len(out) > 0 {
		var line []byte
		line, out, _ = bytes.Cut(out, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		if ended {
			return o, errors.New("output after the end of the script")
		}
		// Every row has a tab, and no field can hold one, so no value from
		// the host can look like the last line.
		if n, ok := strings.CutPrefix(string(line), "DKEND "); ok && !strings.Contains(n, "\t") {
			v, err := strconv.ParseUint(n, 10, 31)
			if err != nil {
				o.Skipped++
				continue
			}
			want, ended = int(v), true
			continue
		}
		fields, ok := decodeWinRow(line)
		if !ok {
			o.Skipped++
			continue
		}
		seen++
		if fields[0] == "!" {
			if fields[1] == "cut" {
				o.Cut = true
			} else {
				o.Problems = append(o.Problems, strings.Join(fields[1:], ": "))
			}
			continue
		}
		if len(o.Rows) == maxWinRows {
			return o, fmt.Errorf("more than %d rows", maxWinRows)
		}
		o.Rows = append(o.Rows, fields)
	}
	switch {
	case !ended:
		return o, errors.New("the script did not finish")
	case seen != want:
		return o, fmt.Errorf("%d rows arrived of %d", seen, want)
	}
	return o, nil
}

func decodeWinRow(line []byte) ([]string, bool) {
	parts := strings.Split(string(line), "\t")
	if len(parts) < 2 || parts[0] == "" {
		return nil, false
	}
	for i, p := range parts {
		v, ok := decodeWinField(p)
		if !ok {
			return nil, false
		}
		parts[i] = v
	}
	return parts, true
}

// decodeWinField undoes the scripts' \uXXXX encoding. It refuses anything the
// encoder does not write. Half of a surrogate pair, which a Windows file name
// can hold, becomes U+FFFD.
func decodeWinField(s string) (string, bool) {
	var b strings.Builder
	var units []uint16
	flush := func() {
		for _, r := range utf16.Decode(units) {
			b.WriteRune(r)
		}
		units = units[:0]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < ' ' || c > '~' {
			return "", false
		}
		if c != '\\' {
			flush()
			b.WriteByte(c)
			continue
		}
		if len(s)-i < 6 || s[i+1] != 'u' {
			return "", false
		}
		v, ok := hex4(s[i+2 : i+6])
		if !ok {
			return "", false
		}
		units = append(units, v)
		i += 5
	}
	flush()
	return b.String(), true
}

func hex4(s string) (uint16, bool) {
	var v uint16
	for i := 0; i < 4; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint16(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint16(c-'a'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// EncodeWindowsField writes a value the way the scripts do.
func EncodeWindowsField(s string) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		if u < ' ' || u > '~' || u == '\\' {
			fmt.Fprintf(&b, `\u%04x`, u)
		} else {
			b.WriteByte(byte(u))
		}
	}
	return b.String()
}
