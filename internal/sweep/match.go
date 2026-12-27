package sweep

import (
	"net/netip"
	"strings"
)

// matcher finds every indicator in one value with work that depends on the
// value's length, not on how many indicators there are.
type matcher struct {
	ips      map[netip.Addr]int
	prefixes []struct {
		p netip.Prefix
		i int
	}
	names, paths, hashes, keys map[string]int
	// The same command lines and file lines come back in scan after scan,
	// so what each held is remembered, up to cacheBytes of text.
	cache  map[string][]int
	cached int
	// For Windows hosts, in the form of winForm and in small letters.
	winPaths, winNames map[string][]int
	// oddPaths hold a character that also separates words in a command.
	oddPaths []struct {
		p string
		i int
	}
}

func newMatcher(inds []Indicator) *matcher {
	m := &matcher{ips: map[netip.Addr]int{}, names: map[string]int{}, paths: map[string]int{}, hashes: map[string]int{}, keys: map[string]int{},
		cache: map[string][]int{}, winPaths: map[string][]int{}, winNames: map[string][]int{}}
	for i, x := range inds {
		switch x.Type {
		case TypeIP:
			m.ips[x.ip] = i
		case TypeCIDR:
			m.prefixes = append(m.prefixes, struct {
				p netip.Prefix
				i int
			}{x.prefix, i})
		case TypeSHA256:
			m.hashes[x.Value] = i
		case TypeSSHKey:
			m.keys[x.Value] = i
		case TypeName:
			m.names[x.Value] = i
			low := strings.ToLower(x.Value)
			m.winNames[low] = append(m.winNames[low], i)
		case TypePath:
			if !strings.HasPrefix(x.Value, "/") {
				low := winForm(x.Value)
				m.winPaths[low] = append(m.winPaths[low], i)
				continue
			}
			m.paths[x.Value] = i
			if strings.IndexFunc(x.Value, isBreak) >= 0 {
				m.oddPaths = append(m.oddPaths, struct {
					p string
					i int
				}{x.Value, i})
			}
		}
	}
	return m
}

func (m *matcher) wantsAddr() bool { return len(m.ips) > 0 || len(m.prefixes) > 0 }

func (m *matcher) addr(a netip.Addr, hit func(int)) {
	if i, ok := m.ips[a]; ok {
		hit(i)
	}
	for _, p := range m.prefixes {
		if p.p.Contains(a) {
			hit(p.i)
		}
	}
}

// address checks a value that is one address.
func (m *matcher) address(v string, hit func(int)) {
	if m.wantsAddr() {
		if a, ok := parseIP(strings.Trim(v, "[]")); ok {
			m.addr(a, hit)
		}
	}
}

// path checks a value that is one path.
func (m *matcher) path(v string, hit func(int)) {
	if i, ok := m.paths[strings.TrimSuffix(v, " (deleted)")]; ok {
		hit(i)
	}
}

// name checks a value that is one name.
func (m *matcher) name(v string, hit func(int)) {
	if i, ok := m.names[v]; ok {
		hit(i)
	}
}

// base checks the last element of a path as a name.
func (m *matcher) base(v string, hit func(int)) {
	v = strings.TrimSuffix(v, " (deleted)")
	m.name(v[strings.LastIndexByte(v, '/')+1:], hit)
}

func (m *matcher) hash(v string, hit func(int)) {
	if len(m.hashes) > 0 {
		if i, ok := m.hashes[strings.ToLower(v)]; ok {
			hit(i)
		}
	}
}

func (m *matcher) key(v string, hit func(int)) {
	if i, ok := m.keys[v]; ok {
		hit(i)
	}
}

// isBreak separates words in command lines and configuration files.
func isBreak(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', '=', ':', ';', ',', '|', '&', '<', '>', '(', ')', '[', ']', '{', '}':
		return true
	}
	return false
}

// cacheBytes bounds the text remembered, and cacheValue one entry of it.
const (
	cacheBytes = 8 << 20
	cacheValue = 4 << 10
)

// text searches free text (a command line, a file) for whole addresses,
// paths, names, hashes and fingerprints.
func (m *matcher) text(s string, hit func(int)) {
	if s == "" {
		return
	}
	found, ok := m.cache[s]
	if !ok {
		m.scan(s, func(i int) { found = append(found, i) })
		if len(s) <= cacheValue {
			if m.cached > cacheBytes {
				clear(m.cache)
				m.cached = 0
			}
			// A copy, so that the key does not keep a whole scan alive.
			m.cache[strings.Clone(s)] = found
			m.cached += len(s) + 64
		}
	}
	for _, i := range found {
		hit(i)
	}
}

func (m *matcher) scan(s string, hit func(int)) {
	if len(m.names) > 0 || len(m.paths) > 0 {
		start := -1
		word := func(end int) {
			if start < 0 {
				return
			}
			w := s[start:end]
			start = -1
			if i, ok := m.paths[w[glued(w):]]; ok {
				hit(i)
			}
			m.name(w[strings.LastIndexByte(w, '/')+1:], hit)
		}
		for i, r := range s {
			if isBreak(r) {
				word(i)
			} else if start < 0 {
				start = i
			}
		}
		word(len(s))
	}
	for _, p := range m.oddPaths {
		if containsWhole(s, p.p) {
			hit(p.i)
		}
	}
	if len(m.keys) > 0 {
		for rest := s; ; {
			i := strings.Index(rest, "SHA256:")
			if i < 0 {
				break
			}
			rest = rest[i+7:]
			n := 0
			for n < len(rest) && isBase64(rest[n]) {
				n++
			}
			m.key("SHA256:"+rest[:n], hit)
		}
	}
	if len(m.hashes) > 0 {
		runs(s, isHexByte, func(a, b int) {
			if b-a == 64 && !wordByte(s, a-1) && !wordByte(s, b) {
				m.hash(s[a:b], hit)
			}
		})
	}
	if m.wantsAddr() {
		runs(s, isAddrByte, func(a, b int) { m.addrRun(s, a, b, hit) })
	}
}

// addrRun checks a run of characters that can make up addresses, such as
// "1.2.3.4", "1.2.3.4:80", "tcp:1.2.3.4" or "2001:db8::1".
func (m *matcher) addrRun(s string, a, b int, hit func(int)) {
	if b-a < 2 || b-a > 100 {
		return
	}
	// Letters or digits glued to either end make it part of a longer word.
	// A colon at an end separates it, as in "tcp:1.2.3.4".
	if s[a] != ':' && wordByte(s, a-1) || s[b-1] != ':' && wordByte(s, b) {
		return
	}
	run := strings.Trim(s[a:b], ".")
	if ip, ok := parseIP(run); ok {
		m.addr(ip, hit)
		return
	}
	if ip, ok := parseIP(strings.TrimSuffix(run, ":")); ok {
		m.addr(ip, hit)
		return
	}
	if strings.IndexByte(run, '.') >= 0 && strings.IndexByte(run, ':') >= 0 {
		for _, part := range strings.Split(run, ":") {
			if ip, ok := parseIP(strings.Trim(part, ".")); ok && ip.Is4() {
				m.addr(ip, hit)
			}
		}
	}
}

// runs calls fn for every longest stretch of s whose bytes satisfy in.
func runs(s string, in func(byte) bool, fn func(a, b int)) {
	start := -1
	for i := 0; i <= len(s); i++ {
		if i < len(s) && in(s[i]) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			fn(start, i)
			start = -1
		}
	}
}

// glued returns how many bytes before the path in a word belong to what
// uses the path: the signs systemd allows before a command ("-/x", "+/x"),
// the start of a script ("#!/x"), or an option of one letter ("-o/x").
// Anything else, such as "./x" or "$HOME/x", is another path.
func glued(w string) int {
	i := strings.IndexByte(w, '/')
	if i <= 0 {
		return 0
	}
	if i == 2 && w[0] == '-' && wordByte(w, 1) || strings.Trim(w[:i], "-@+!#") == "" {
		return i
	}
	return 0
}

// containsWhole reports whether p is in s with a word break, or an end of s,
// on both sides. The start may have something glued to it.
func containsWhole(s, p string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], p)
		if i < 0 {
			return false
		}
		a := from + i
		b := a + len(p)
		word := a // where the word that p starts in begins
		for word > 0 && a-word < 8 && !isBreak(rune(s[word-1])) {
			word--
		}
		if (word == a || (word == 0 || isBreak(rune(s[word-1]))) && glued(s[word:b]) == a-word) && (b == len(s) || isBreak(rune(s[b]))) {
			return true
		}
		from = a + 1
	}
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isAddrByte(c byte) bool { return isHexByte(c) || c == '.' || c == ':' }

func isBase64(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '+' || c == '/'
}

// wordByte reports whether s[i] exists and is a letter, digit or underscore.
func wordByte(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
