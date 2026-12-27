package sweep

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// Picking indicators out of a threat report. A report is prose, where every
// word would pass as a process or account name, so a name counts only when it
// is a file or unit name, is written as code, or is asked for by itself.

var (
	hxxpAny = regexp.MustCompile(`(?i)\bhxxp(s?)`)
	inCode  = regexp.MustCompile("`([^`\\s]{3,64})`")
	hashRe  = regexp.MustCompile(`^(?i:md5:|sha1:)|^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{128}$`)
)

// Refang undoes the usual defanging in a whole text.
func Refang(text string) string {
	return hxxpAny.ReplaceAllString(refangs.Replace(text), "http$1")
}

// FromReport picks the indicators out of a report. Those past MaxIndicators
// are only counted. The error is for a report that is empty or too large.
func FromReport(text string) (Input, int, error) {
	var in Input
	if strings.TrimSpace(text) == "" {
		return in, 0, errors.New("paste the text of a report")
	}
	if len(text) > MaxInput {
		return in, 0, fmt.Errorf("the report is larger than %d KiB; paste the part that describes the attack", MaxInput>>10)
	}
	code := map[string]bool{}
	for _, m := range inCode.FindAllStringSubmatch(text, -1) {
		code[m[1]] = true
	}
	seen := map[string]bool{}
	more := 0
	paths, rest := takeWinPaths(text)
	for _, raw := range append(paths, strings.FieldsFunc(rest, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",;|<>=\"'`“”‘’", r)
	})...) {
		word := unwrap(raw)
		if word == "" {
			continue
		}
		ind, reason := classify(word)
		if reason == "" && ind.Type == TypeName && !code[word] && !fileEndings[ending(word)] {
			continue
		}
		if reason == "" {
			reason = Ordinary(ind)
			if reason != "" && ind.Type == TypeName {
				continue
			}
		} else if !worthNaming(word) {
			continue
		}
		key := ind.Type + "\x00" + ind.Value
		if reason != "" {
			key = "!" + word
		}
		switch {
		case seen[key]:
		case reason != "":
			if len(in.Unusable) < maxUnusable {
				in.Unusable = append(in.Unusable, Unusable{Input: clean(word), Reason: reason})
			}
		case len(in.Indicators) >= MaxIndicators:
			more++
		default:
			in.Indicators = append(in.Indicators, ind)
		}
		seen[key] = true
	}
	return in, more, nil
}

// unwrap drops the punctuation that prose puts around a word.
func unwrap(s string) string {
	for {
		was := s
		s = strings.Trim(s, "*!?")
		s = strings.TrimRight(s, ".:")
		for _, p := range []string{"()", "[]", "{}"} {
			open, shut := p[:1], p[1:]
			if strings.HasPrefix(s, open) && (strings.HasSuffix(s, shut) || !strings.Contains(s, shut)) {
				s = s[1:]
			}
			if strings.HasSuffix(s, shut) && strings.Count(s, shut) > strings.Count(s, open) {
				s = s[:len(s)-1]
			}
		}
		if s == was {
			return s
		}
	}
}

// ending is what follows the last dot, or "" for a word without one: "so" is
// a word, "libx.so" a file.
func ending(s string) string {
	i := strings.LastIndexByte(s, '.')
	if i < 1 {
		return ""
	}
	return strings.ToLower(s[i+1:])
}

// worthNaming reports a word the report gives as an indicator but Driftkey
// cannot search for, unlike an ordinary word such as "and/or".
func worthNaming(word string) bool {
	s := hxxp.ReplaceAllString(refangs.Replace(word), "http$1")
	if hashRe.MatchString(s) || strings.Contains(s, "://") {
		return true
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	return domain.MatchString(s) || winVar.MatchString(s)
}

// Names and paths found on nearly every Linux host. Finding one says nothing,
// and would bury what does.
var ordinary = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`root admin user users daemon nobody bin sys www-data ubuntu debian linux
		sh bash dash zsh ash busybox env sudo su ssh sshd scp sftp ssh-keygen curl wget nc ncat netcat socat python python2 python3 perl ruby php node java lua
		cat ls ps top id whoami uname hostname grep sed awk find xargs chmod chown chattr rm cp mv ln mkdir touch echo printf base64 openssl tar gzip gunzip unzip dd
		cron crond crontab at atd systemd systemctl journalctl init rsyslog rsyslogd auditd iptables nft ufw ip ss netstat lsof kill pkill killall nohup screen tmux
		useradd usermod passwd shadow group gshadow sudoers hosts resolv.conf ld.so.preload ld.so.conf profile bashrc .bashrc .profile .bash_profile .bash_history .zshrc
		sshd_config authorized_keys known_hosts rc.local environment fstab apt apt-get dpkg yum dnf rpm apk pip npm git docker containerd kubectl nginx apache2 httpd mysqld postgres
		tmp shm etc usr var opt home dev proc null log wtmp btmp utmp lastlog auth.log syslog secure messages cron.d cron.daily cron.hourly cron.weekly cron.monthly system
		localhost localdomain process command file script payload malware password http https tcp udp dns`) {
		ordinary[n] = true
	}
}

var systemRoots = []string{"/bin", "/sbin", "/usr", "/etc", "/var", "/lib", "/lib64", "/dev", "/proc", "/root", "/home", "/tmp", "/opt", "/run", "/sys"}

// Ordinary says why an indicator is left out of a hunt: it is on every host,
// or names no particular machine. It is "" for one worth looking for.
func Ordinary(ind Indicator) string {
	const everywhere = "ordinary on most hosts, so finding it would say nothing"
	switch ind.Type {
	case TypeName:
		if ordinary[strings.ToLower(ind.Value)] || winPlain(ind.Value) {
			return everywhere
		}
	case TypePath:
		if !strings.HasPrefix(ind.Value, "/") {
			if winEveryHost(ind.Value) {
				return everywhere
			}
			return ""
		}
		for _, r := range systemRoots {
			if ind.Value == r || strings.HasPrefix(ind.Value, r+"/") && ordinary[path.Base(ind.Value)] {
				return everywhere
			}
		}
	case TypeIP:
		if ip, err := netip.ParseAddr(ind.Value); err == nil && (ip.IsLoopback() || ip.IsUnspecified()) {
			return "an address every host has"
		}
	case TypeCIDR:
		if p, err := netip.ParsePrefix(ind.Value); err == nil && (p.Bits() < 8 || p.Addr().IsLoopback()) {
			return "too wide to say anything"
		}
	}
	return ""
}

// Occurs reports whether value is in text as a whole word. Both are compared
// with defanging undone; pass text through Refang first.
func Occurs(text, value string) bool {
	value = strings.Trim(Refang(strings.TrimSpace(value)), "\"'`<>")
	if value == "" {
		return false
	}
	if isHex(value, 64) || strings.Contains(value, `\`) || strings.HasSuffix(strings.ToLower(value), ".exe") {
		text, value = strings.ToLower(text), strings.ToLower(value)
	}
	inWord := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-'
	}
	for from := 0; ; {
		i := strings.Index(text[from:], value)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(value)
		before, after := []rune(tail(text[:start])), []rune(head(text[end:]))
		okBefore := len(before) == 0 || !inWord(before[len(before)-1]) && !(before[len(before)-1] == '.' && len(before) > 1 && inWord(before[len(before)-2]))
		okAfter := len(after) == 0 || !inWord(after[0]) && !(after[0] == '.' && len(after) > 1 && inWord(after[1]))
		if okBefore && okAfter {
			return true
		}
		from = start + 1
	}
}

func head(s string) string { return s[:min(len(s), 8)] }
func tail(s string) string { return s[max(0, len(s)-8):] }
