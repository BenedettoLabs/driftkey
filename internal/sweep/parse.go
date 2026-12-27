// Package sweep looks for indicators from an alert or report (addresses,
// file hashes, key fingerprints, paths and names) in the scans Driftkey has
// already stored. It only reads the store: nothing runs on a host.
package sweep

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// Types of indicator.
const (
	TypeIP     = "address"
	TypeCIDR   = "address range"
	TypeSHA256 = "SHA-256"
	TypeSSHKey = "SSH key fingerprint"
	TypePath   = "path"
	TypeName   = "name"
)

// Limits on the input.
const (
	MaxIndicators = 200
	MaxInput      = 64 << 10
	// MaxTable and MaxTableIndicators are the limits for a table Driftkey
	// wrote, which repeats each value once for every place it was seen.
	MaxTable           = 8 << 20
	MaxTableIndicators = 1000
	maxToken           = 1024
	// maxUnusable bounds the entries listed as not searched.
	maxUnusable = 200
)

// Indicator is one thing to look for.
type Indicator struct {
	// Value is the normalized form that is searched for.
	Value string `json:"value"`
	// Input is what was typed, when it differs.
	Input string `json:"input,omitempty"`
	Type  string `json:"type"`

	ip     netip.Addr
	prefix netip.Prefix
}

// Unusable is an entry that cannot be searched, and why.
type Unusable struct {
	Input  string `json:"input"`
	Reason string `json:"reason"`
}

// Input is a parsed list of indicators.
type Input struct {
	Indicators []Indicator
	Unusable   []Unusable
}

var (
	hxxp    = regexp.MustCompile(`(?i)^hxxp(s?)`)
	refangs = strings.NewReplacer("[.]", ".", "(.)", ".", "[:]", ":", "[://]", "://")
)

// Parse splits free text on white space, commas and new lines, undoes the
// usual defanging and sorts each entry by type. Nothing is dropped without a
// reason, apart from exact repeats.
func Parse(text string) (Input, error) {
	var in Input
	values, table := csvValues(text)
	limit, most := MaxInput, MaxIndicators
	if table {
		limit, most = MaxTable, MaxTableIndicators
	}
	if len(text) > limit {
		return in, fmt.Errorf("the list is larger than %d KiB; split it", limit>>10)
	}
	if !table {
		paths, rest := takeWinPaths(text)
		values = append(paths, strings.FieldsFunc(rest, func(r rune) bool { return unicode.IsSpace(r) || r == ',' })...)
	}
	seen := map[string]bool{}
	count := 0
	for _, raw := range values {
		ind, reason := classify(raw)
		if reason == "" {
			if key := ind.Type + "\x00" + ind.Value; !seen[key] {
				seen[key] = true
				in.Indicators = append(in.Indicators, ind)
				count++
			}
		} else if reason != skip && !seen["!"+raw] {
			seen["!"+raw] = true
			in.Unusable = append(in.Unusable, Unusable{Input: clean(raw), Reason: reason})
			count++
		}
		if len(in.Indicators) > most || len(in.Unusable) > maxUnusable {
			return Input{}, fmt.Errorf("give at most %d indicators at a time", most)
		}
	}
	if count == 0 {
		return in, errors.New("give at least one indicator")
	}
	return in, nil
}

// skip marks punctuation on its own, such as a list bullet.
const skip = "-"

// classify returns the indicator in raw, or why it cannot be searched.
func classify(raw string) (Indicator, string) {
	if len(raw) > maxToken {
		return Indicator{}, "too long"
	}
	s := strings.Trim(raw, "\"'`<>")
	s = strings.TrimRight(s, ".;")
	if strings.Trim(s, "-*•|:") == "" {
		return Indicator{}, skip
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar
	}) >= 0 {
		return Indicator{}, "contains control or invisible characters"
	}
	done := func(typ, value string) (Indicator, string) {
		ind := Indicator{Type: typ, Value: value}
		if value != raw {
			ind.Input = clean(raw)
		}
		return ind, ""
	}
	// A path is taken as written.
	if strings.HasPrefix(s, "/") {
		p := strings.TrimRight(s, "/")
		if p == "" {
			return Indicator{}, "the root directory alone matches nothing useful"
		}
		return done(TypePath, p)
	}
	if p, reason, known := winPath(s); known {
		if reason != "" {
			return Indicator{}, reason
		}
		return done(TypePath, p)
	}
	s = hxxp.ReplaceAllString(refangs.Replace(s), "http$1")

	if rest, ok := cutFold(s, "sha256:"); ok {
		if isHex(rest, 64) {
			return done(TypeSHA256, strings.ToLower(rest))
		}
		rest = strings.TrimRight(rest, "=")
		if b, err := base64.RawStdEncoding.DecodeString(rest); err == nil && len(b) == 32 {
			return done(TypeSSHKey, "SHA256:"+rest)
		}
		return Indicator{}, "not a complete SHA-256 hash or SSH key fingerprint"
	}
	switch {
	case isHex(s, 64):
		return done(TypeSHA256, strings.ToLower(s))
	case isHex(s, 32):
		return Indicator{}, "looks like an MD5 hash; Driftkey records SHA-256 only"
	case isHex(s, 40):
		return Indicator{}, "looks like a SHA-1 hash; Driftkey records SHA-256 only"
	case isHex(s, 128):
		return Indicator{}, "looks like a SHA-512 hash; Driftkey records SHA-256 only"
	}
	if _, ok := cutFold(s, "md5:"); ok {
		return Indicator{}, "MD5 hashes are not recorded; Driftkey records SHA-256 only"
	}
	if _, ok := cutFold(s, "sha1:"); ok {
		return Indicator{}, "SHA-1 hashes are not recorded; Driftkey records SHA-256 only"
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err == nil {
			if ip, ok := parseIP(u.Hostname()); ok {
				return ipIndicator(ip, done)
			}
		}
		return Indicator{}, "a URL without an IP address; Driftkey does not record domain names or URLs"
	}
	if ip, ok := parseIP(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); ok {
		return ipIndicator(ip, done)
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if ip, ok := parseIP(host); ok {
			return ipIndicator(ip, done)
		}
		return Indicator{}, "a host and port without an IP address; Driftkey does not record domain names"
	}
	if a, b, ok := strings.Cut(s, "/"); ok {
		if p, err := netip.ParsePrefix(s); err == nil {
			addr, bits := p.Addr(), p.Bits()
			if addr.Is4In6() && bits >= 96 {
				addr, bits = addr.Unmap(), bits-96
			}
			p = netip.PrefixFrom(addr, bits).Masked()
			ind, _ := done(TypeCIDR, p.String())
			ind.prefix = p
			return ind, ""
		}
		if ip, ok := parseIP(a); ok && b != "" {
			// An address followed by a URL path.
			return ipIndicator(ip, done)
		}
		return Indicator{}, "give a full path starting with / or C:\\, or an IP address or range"
	}
	return name(s, done)
}

// Endings that make a dotted word a file or unit name rather than a domain.
var fileEndings = map[string]bool{
	"service": true, "timer": true, "socket": true, "mount": true, "path": true, "target": true,
	"sh": true, "py": true, "pl": true, "rb": true, "php": true, "so": true, "ko": true, "elf": true,
	"bin": true, "exe": true, "dll": true, "sys": true, "ps1": true, "bat": true, "vbs": true, "scr": true, "hta": true, "lnk": true, "msi": true, "conf": true, "cfg": true, "dat": true, "tmp": true, "log": true,
}

var (
	nameChars = regexp.MustCompile(`^[\p{L}\p{N}_.@$+~-]+$`)
	domain    = regexp.MustCompile(`^(?i:[a-z0-9_-]+\.)+(?i:[a-z]{2,}|xn--[a-z0-9-]+)$`)
)

func name(s string, done func(string, string) (Indicator, string)) (Indicator, string) {
	if !nameChars.MatchString(s) {
		return Indicator{}, "not an address, hash, fingerprint, full path or plain name"
	}
	if strings.Trim(s, "0123456789.") == "" {
		return Indicator{}, "a number on its own is not searched (not a complete IP address)"
	}
	ending := strings.ToLower(s[strings.LastIndexByte(s, '.')+1:])
	if !fileEndings[ending] {
		if at := strings.LastIndexByte(s, '@'); at >= 0 && domain.MatchString(s[at+1:]) {
			return Indicator{}, "looks like an email address, which is not searched"
		}
		if domain.MatchString(s) {
			return Indicator{}, "looks like a domain name; Driftkey does not record DNS names. For a file of this name, give its full path"
		}
	}
	return done(TypeName, s)
}

func ipIndicator(ip netip.Addr, done func(string, string) (Indicator, string)) (Indicator, string) {
	ind, _ := done(TypeIP, ip.String())
	ind.ip = ip
	return ind, ""
}

// parseIP reads an address without its zone, with IPv4-mapped IPv6 as IPv4.
func parseIP(s string) (netip.Addr, bool) {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func cutFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// One reads a single value, spaces and all, as the indicator a table cell
// would give.
func One(v string) (Indicator, bool) {
	ind, reason := classify(v)
	return ind, reason == ""
}
